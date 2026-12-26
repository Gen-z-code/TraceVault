//! Streaming authenticated encryption for backup archives.
//!
//! Format (`TVENC1`):
//! ```text
//! magic   "TVENC1\0\0"        8 bytes
//! m_cost  u32 LE (KiB)        4
//! t_cost  u32 LE              4
//! p_cost  u32 LE              4
//! salt    16 bytes            16
//! nonce_prefix 16 bytes       16   (random per file)
//! chunks: [u32 LE ciphertext_len][ciphertext incl. 16-byte tag] ...
//! ```
//! Key = Argon2id(passphrase, salt). Each chunk is XChaCha20-Poly1305 with
//! nonce = nonce_prefix(16) || be32(chunk_index) || ... the last 4 bytes
//! encode the index and a final-chunk flag, and the header is bound as AAD
//! to every chunk. Reordering, truncation, header edits and appended data are
//! all detected. Built from audited RustCrypto primitives; no custom ciphers.

use crate::error::{AppError, AppResult};
use argon2::{Algorithm, Argon2, Params, Version};
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use rand::RngCore;
use std::io::{Read, Write};
use zeroize::Zeroize;

const MAGIC: &[u8; 8] = b"TVENC1\0\0";
const CHUNK: usize = 64 * 1024;
const HEADER_LEN: usize = 8 + 12 + 16 + 16;
const M_COST: u32 = 64 * 1024;
const T_COST: u32 = 3;
const P_COST: u32 = 1;

fn derive_key(pass: &str, salt: &[u8], m: u32, t: u32, p: u32) -> AppResult<[u8; 32]> {
    if m > 1024 * 1024 || t > 20 || p > 16 || m < 8 * 1024 {
        return Err(AppError::Crypto("unsupported key-derivation parameters in header".into()));
    }
    let params = Params::new(m, t, p, Some(32)).map_err(|e| AppError::Crypto(e.to_string()))?;
    let mut key = [0u8; 32];
    Argon2::new(Algorithm::Argon2id, Version::V0x13, params)
        .hash_password_into(pass.as_bytes(), salt, &mut key)
        .map_err(|e| AppError::Crypto(format!("key derivation failed: {e}")))?;
    Ok(key)
}

fn nonce_for(prefix: &[u8; 16], index: u32, last: bool) -> XNonce {
    let mut n = [0u8; 24];
    n[..16].copy_from_slice(prefix);
    n[16..20].copy_from_slice(&index.to_be_bytes());
    n[20] = u8::from(last);
    *XNonce::from_slice(&n)
}

pub fn validate_passphrase(p: &str) -> AppResult<()> {
    let n = p.chars().count();
    if n < 10 {
        return Err(AppError::Invalid("backup passphrase must be at least 10 characters".into()));
    }
    if n > 512 {
        return Err(AppError::Invalid("backup passphrase too long".into()));
    }
    Ok(())
}

/// Encrypt everything from `input` into `output`.
pub fn encrypt_stream<R: Read, W: Write>(mut input: R, mut output: W, passphrase: &str) -> AppResult<()> {
    validate_passphrase(passphrase)?;
    let mut salt = [0u8; 16];
    let mut prefix = [0u8; 16];
    rand::rngs::OsRng.fill_bytes(&mut salt);
    rand::rngs::OsRng.fill_bytes(&mut prefix);
    let mut header = Vec::with_capacity(HEADER_LEN);
    header.extend_from_slice(MAGIC);
    header.extend_from_slice(&M_COST.to_le_bytes());
    header.extend_from_slice(&T_COST.to_le_bytes());
    header.extend_from_slice(&P_COST.to_le_bytes());
    header.extend_from_slice(&salt);
    header.extend_from_slice(&prefix);
    output.write_all(&header)?;

    let mut key = derive_key(passphrase, &salt, M_COST, T_COST, P_COST)?;
    let cipher = XChaCha20Poly1305::new_from_slice(&key).map_err(|e| AppError::Crypto(e.to_string()))?;
    key.zeroize();

    let mut cur = vec![0u8; CHUNK];
    let mut cur_len = read_full(&mut input, &mut cur)?;
    let mut index: u32 = 0;
    loop {
        let mut next = vec![0u8; CHUNK];
        let next_len = if cur_len == CHUNK { read_full(&mut input, &mut next)? } else { 0 };
        let last = next_len == 0;
        let ct = cipher
            .encrypt(&nonce_for(&prefix, index, last), Payload { msg: &cur[..cur_len], aad: &header })
            .map_err(|_| AppError::Crypto("encryption failed".into()))?;
        output.write_all(&(ct.len() as u32).to_le_bytes())?;
        output.write_all(&ct)?;
        if last {
            break;
        }
        index = index.checked_add(1).ok_or_else(|| AppError::Limit("archive too large".into()))?;
        cur = next;
        cur_len = next_len;
    }
    output.flush()?;
    Ok(())
}

/// Decrypt and authenticate. Fails on a wrong passphrase or any tampering.
pub fn decrypt_stream<R: Read, W: Write>(mut input: R, mut output: W, passphrase: &str) -> AppResult<()> {
    let mut header = [0u8; HEADER_LEN];
    input.read_exact(&mut header).map_err(|_| AppError::Integrity("file is too short to be an encrypted backup".into()))?;
    if &header[..8] != MAGIC {
        return Err(AppError::Integrity("not a TraceVault encrypted backup".into()));
    }
    let rd = |o: usize| u32::from_le_bytes(header[o..o + 4].try_into().expect("4 bytes"));
    let (m, t, p) = (rd(8), rd(12), rd(16));
    let salt = &header[20..36];
    let mut prefix = [0u8; 16];
    prefix.copy_from_slice(&header[36..52]);
    let mut key = derive_key(passphrase, salt, m, t, p)?;
    let cipher = XChaCha20Poly1305::new_from_slice(&key).map_err(|e| AppError::Crypto(e.to_string()))?;
    key.zeroize();

    let mut index: u32 = 0;
    loop {
        let mut len_buf = [0u8; 4];
        input.read_exact(&mut len_buf).map_err(|_| AppError::Integrity("encrypted backup is truncated".into()))?;
        let len = u32::from_le_bytes(len_buf) as usize;
        if !(16..=CHUNK + 16).contains(&len) {
            return Err(AppError::Integrity("invalid chunk length (corrupted backup)".into()));
        }
        let mut ct = vec![0u8; len];
        input.read_exact(&mut ct).map_err(|_| AppError::Integrity("encrypted backup is truncated".into()))?;
        // Try as a non-final chunk first, then as the final chunk.
        let pt = match cipher.decrypt(&nonce_for(&prefix, index, false), Payload { msg: &ct, aad: &header }) {
            Ok(pt) => (pt, false),
            Err(_) => match cipher.decrypt(&nonce_for(&prefix, index, true), Payload { msg: &ct, aad: &header }) {
                Ok(pt) => (pt, true),
                Err(_) => {
                    return Err(AppError::Crypto(if index == 0 {
                        "wrong passphrase or corrupted backup".into()
                    } else {
                        format!("backup chunk {index} failed authentication (corrupted or tampered)")
                    }))
                }
            },
        };
        output.write_all(&pt.0)?;
        if pt.1 {
            let mut extra = [0u8; 1];
            if input.read(&mut extra)? != 0 {
                return Err(AppError::Integrity("unexpected data after final chunk".into()));
            }
            break;
        }
        index = index.checked_add(1).ok_or_else(|| AppError::Integrity("too many chunks".into()))?;
    }
    output.flush()?;
    Ok(())
}

pub fn is_encrypted_file(path: &std::path::Path) -> bool {
    let mut buf = [0u8; 8];
    std::fs::File::open(path).and_then(|mut f| f.read_exact(&mut buf)).is_ok() && &buf == MAGIC
}

fn read_full<R: Read>(r: &mut R, buf: &mut [u8]) -> AppResult<usize> {
    let mut filled = 0;
    while filled < buf.len() {
        let n = r.read(&mut buf[filled..])?;
        if n == 0 {
            break;
        }
        filled += n;
    }
    Ok(filled)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn roundtrip(len: usize) {
        let data: Vec<u8> = (0..len).map(|i| (i * 31 % 251) as u8).collect();
        let mut enc = Vec::new();
        encrypt_stream(&data[..], &mut enc, "a long passphrase").unwrap();
        let mut dec = Vec::new();
        decrypt_stream(&enc[..], &mut dec, "a long passphrase").unwrap();
        assert_eq!(dec, data, "len {len}");
    }

    #[test]
    fn roundtrips_various_sizes() {
        for len in [0, 1, CHUNK - 1, CHUNK, CHUNK + 1, 3 * CHUNK + 17] {
            roundtrip(len);
        }
    }

    #[test]
    fn wrong_passphrase_and_tampering_detected() {
        let data = vec![7u8; 2 * CHUNK + 5];
        let mut enc = Vec::new();
        encrypt_stream(&data[..], &mut enc, "a long passphrase").unwrap();
        assert!(decrypt_stream(&enc[..], &mut Vec::new(), "the wrong passphrase").is_err());
        // Flip a ciphertext byte.
        let mut bad = enc.clone();
        let i = HEADER_LEN + 4 + 10;
        bad[i] ^= 1;
        assert!(decrypt_stream(&bad[..], &mut Vec::new(), "a long passphrase").is_err());
        // Truncate the final chunk away.
        let first_len = u32::from_le_bytes(enc[HEADER_LEN..HEADER_LEN + 4].try_into().unwrap()) as usize;
        let cut = HEADER_LEN + 4 + first_len;
        assert!(decrypt_stream(&enc[..cut], &mut Vec::new(), "a long passphrase").is_err());
        // Header edit (bound as AAD).
        let mut bad = enc.clone();
        bad[40] ^= 1;
        assert!(decrypt_stream(&bad[..], &mut Vec::new(), "a long passphrase").is_err());
        // Appended garbage.
        let mut bad = enc.clone();
        bad.push(0);
        assert!(decrypt_stream(&bad[..], &mut Vec::new(), "a long passphrase").is_err());
    }

    #[test]
    fn weak_passphrase_rejected() {
        assert!(encrypt_stream(&b"x"[..], &mut Vec::new(), "short").is_err());
    }
}
