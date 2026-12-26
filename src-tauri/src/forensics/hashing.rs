//! Streaming multi-algorithm hashing. Files are read once, in 1 MiB chunks,
//! feeding every requested digest; memory use is constant regardless of size.
//! MD5 and SHA-1 are provided for legacy interoperability only.

use crate::error::{AppError, AppResult};
use md5::Md5;
use serde::{Deserialize, Serialize};
use sha1::Sha1;
use sha2::{Digest, Sha256, Sha512};
use std::io::Read;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};

pub const ALGORITHMS: &[&str] = &["md5", "sha1", "sha256", "sha512"];
pub const LEGACY: &[&str] = &["md5", "sha1"];
const BUF: usize = 1024 * 1024;

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
pub struct HashSet {
    pub md5: Option<String>,
    pub sha1: Option<String>,
    pub sha256: Option<String>,
    pub sha512: Option<String>,
    pub bytes: u64,
}

impl HashSet {
    pub fn get(&self, alg: &str) -> Option<&str> {
        match alg {
            "md5" => self.md5.as_deref(),
            "sha1" => self.sha1.as_deref(),
            "sha256" => self.sha256.as_deref(),
            "sha512" => self.sha512.as_deref(),
            _ => None,
        }
    }
    pub fn pairs(&self) -> Vec<(&'static str, String)> {
        let mut v = Vec::new();
        for alg in ALGORITHMS {
            if let Some(h) = self.get(alg) {
                v.push((*alg, h.to_string()));
            }
        }
        v
    }
}

pub fn validate_algorithms(algs: &[String]) -> AppResult<()> {
    if algs.is_empty() {
        return Err(AppError::Invalid("choose at least one hash algorithm".into()));
    }
    for a in algs {
        if !ALGORITHMS.contains(&a.as_str()) {
            return Err(AppError::Invalid(format!("unsupported hash algorithm '{a}'")));
        }
    }
    Ok(())
}

/// Incremental multi-hasher.
pub struct MultiHasher {
    md5: Option<Md5>,
    sha1: Option<Sha1>,
    sha256: Option<Sha256>,
    sha512: Option<Sha512>,
    bytes: u64,
}

impl MultiHasher {
    pub fn new(algs: &[&str]) -> Self {
        MultiHasher {
            md5: algs.contains(&"md5").then(Md5::new),
            sha1: algs.contains(&"sha1").then(Sha1::new),
            sha256: algs.contains(&"sha256").then(Sha256::new),
            sha512: algs.contains(&"sha512").then(Sha512::new),
            bytes: 0,
        }
    }
    pub fn update(&mut self, data: &[u8]) {
        if let Some(h) = self.md5.as_mut() {
            h.update(data);
        }
        if let Some(h) = self.sha1.as_mut() {
            h.update(data);
        }
        if let Some(h) = self.sha256.as_mut() {
            h.update(data);
        }
        if let Some(h) = self.sha512.as_mut() {
            h.update(data);
        }
        self.bytes += data.len() as u64;
    }
    pub fn bytes_processed(&self) -> u64 {
        self.bytes
    }
    pub fn finish(self) -> HashSet {
        HashSet {
            md5: self.md5.map(|h| hex::encode(h.finalize())),
            sha1: self.sha1.map(|h| hex::encode(h.finalize())),
            sha256: self.sha256.map(|h| hex::encode(h.finalize())),
            sha512: self.sha512.map(|h| hex::encode(h.finalize())),
            bytes: self.bytes,
        }
    }
}

/// Hash a reader with optional progress callback and cancellation flag.
pub fn hash_reader<R: Read>(
    mut r: R,
    algs: &[&str],
    cancel: Option<&AtomicBool>,
    mut progress: impl FnMut(u64),
) -> AppResult<HashSet> {
    let mut h = MultiHasher::new(algs);
    let mut buf = vec![0u8; BUF];
    loop {
        if cancel.is_some_and(|c| c.load(Ordering::Relaxed)) {
            return Err(AppError::Cancelled);
        }
        let n = r.read(&mut buf)?;
        if n == 0 {
            break;
        }
        h.update(&buf[..n]);
        progress(h.bytes);
    }
    Ok(h.finish())
}

/// Hash a file opened read-only. Never modifies the source.
pub fn hash_file(path: &Path, algs: &[&str], cancel: Option<&AtomicBool>, progress: impl FnMut(u64)) -> AppResult<HashSet> {
    crate::security::paths::require_regular_file(path)?;
    let f = std::fs::File::open(path)?;
    hash_reader(f, algs, cancel, progress)
}

pub fn hash_bytes(data: &[u8], algs: &[&str]) -> HashSet {
    let mut h = MultiHasher::new(algs);
    h.update(data);
    h.finish()
}

pub fn sha256_hex(data: &[u8]) -> String {
    hex::encode(Sha256::digest(data))
}

/// Identify the likely algorithm of a hex digest by length.
pub fn detect_algorithm(hash: &str) -> Option<&'static str> {
    let h = hash.trim();
    if !h.chars().all(|c| c.is_ascii_hexdigit()) {
        return None;
    }
    match h.len() {
        32 => Some("md5"),
        40 => Some("sha1"),
        64 => Some("sha256"),
        128 => Some("sha512"),
        _ => None,
    }
}

/// Constant-time-ish comparison of two hex digests (case-insensitive).
pub fn digests_equal(a: &str, b: &str) -> bool {
    let a = a.trim().to_ascii_lowercase();
    let b = b.trim().to_ascii_lowercase();
    if a.len() != b.len() {
        return false;
    }
    a.bytes().zip(b.bytes()).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

/// One line of a hash manifest.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct ManifestEntry {
    pub path: String,
    pub algorithm: String,
    pub hash: String,
    pub size: Option<u64>,
}

/// Parse a hash manifest. Supported: TraceVault JSON (array of ManifestEntry),
/// CSV with `path,algorithm,hash[,size]` header, and GNU coreutils style
/// (`<hash>  <path>` or `<hash> *<path>`).
pub fn parse_manifest(text: &str) -> AppResult<Vec<ManifestEntry>> {
    let t = text.trim_start_matches('\u{feff}').trim();
    if t.is_empty() {
        return Ok(vec![]);
    }
    if t.starts_with('[') || t.starts_with('{') {
        let v: serde_json::Value = serde_json::from_str(t)?;
        let arr = match &v {
            serde_json::Value::Array(a) => a.clone(),
            serde_json::Value::Object(o) => o.get("entries").and_then(|e| e.as_array()).cloned().unwrap_or_default(),
            _ => vec![],
        };
        let mut out = Vec::new();
        for e in arr {
            let me: ManifestEntry = serde_json::from_value(e).map_err(|e| AppError::Parse(format!("manifest entry: {e}")))?;
            check_entry(&me)?;
            out.push(me);
        }
        return Ok(out);
    }
    let first = t.lines().next().unwrap_or("").to_lowercase();
    if first.contains("path") && first.contains("hash") && first.contains(',') {
        let mut rdr = csv::ReaderBuilder::new().flexible(true).from_reader(t.as_bytes());
        let headers = rdr.headers()?.clone();
        let idx = |n: &str| headers.iter().position(|h| h.trim().eq_ignore_ascii_case(n));
        let (pi, hi) = (idx("path").ok_or_else(|| AppError::Parse("manifest CSV lacks 'path'".into()))?, idx("hash").ok_or_else(|| AppError::Parse("manifest CSV lacks 'hash'".into()))?);
        let ai = idx("algorithm");
        let si = idx("size");
        let mut out = Vec::new();
        for rec in rdr.records() {
            let rec = rec?;
            let hash = rec.get(hi).unwrap_or("").trim().to_lowercase();
            let alg = ai.and_then(|i| rec.get(i)).map(|s| s.trim().to_lowercase()).filter(|s| !s.is_empty())
                .or_else(|| detect_algorithm(&hash).map(String::from)).unwrap_or_default();
            let me = ManifestEntry { path: rec.get(pi).unwrap_or("").to_string(), algorithm: alg, hash, size: si.and_then(|i| rec.get(i)).and_then(|s| s.trim().parse().ok()) };
            check_entry(&me)?;
            out.push(me);
        }
        return Ok(out);
    }
    let mut out = Vec::new();
    for (i, line) in t.lines().enumerate() {
        let line = line.trim_end();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let (hash, rest) = line.split_once(char::is_whitespace).ok_or_else(|| AppError::Parse(format!("manifest line {}: expected '<hash>  <path>'", i + 1)))?;
        let path = rest.trim_start().trim_start_matches('*').to_string();
        let hash = hash.to_lowercase();
        let algorithm = detect_algorithm(&hash).ok_or_else(|| AppError::Parse(format!("manifest line {}: unrecognised hash length", i + 1)))?.to_string();
        let me = ManifestEntry { path, algorithm, hash, size: None };
        check_entry(&me)?;
        out.push(me);
    }
    Ok(out)
}

fn check_entry(e: &ManifestEntry) -> AppResult<()> {
    if !ALGORITHMS.contains(&e.algorithm.as_str()) {
        return Err(AppError::Parse(format!("unsupported algorithm '{}' in manifest", e.algorithm)));
    }
    if detect_algorithm(&e.hash) != Some(e.algorithm.as_str()) {
        return Err(AppError::Parse(format!("hash for '{}' is not a valid {} digest", e.path, e.algorithm)));
    }
    Ok(())
}

pub fn manifest_to_csv(entries: &[ManifestEntry]) -> AppResult<String> {
    let mut w = csv::Writer::from_writer(Vec::new());
    w.write_record(["path", "algorithm", "hash", "size"])?;
    for e in entries {
        w.write_record([crate::reporting::csv_safe(&e.path), e.algorithm.clone(), e.hash.clone(), e.size.map(|s| s.to_string()).unwrap_or_default()])?;
    }
    String::from_utf8(w.into_inner().map_err(|e| AppError::Other(e.to_string()))?).map_err(|e| AppError::Other(e.to_string()))
}

#[cfg(test)]
mod tests {
    use super::*;

    // Known-answer vectors (FIPS 180 / RFC 1321).
    #[test]
    fn known_vectors_abc() {
        let h = hash_bytes(b"abc", ALGORITHMS);
        assert_eq!(h.md5.unwrap(), "900150983cd24fb0d6963f7d28e17f72");
        assert_eq!(h.sha1.unwrap(), "a9993e364706816aba3e25717850c26c9cd0d89d");
        assert_eq!(h.sha256.unwrap(), "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
        assert_eq!(
            h.sha512.unwrap(),
            "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f"
        );
    }

    #[test]
    fn known_vectors_empty() {
        let h = hash_bytes(b"", ALGORITHMS);
        assert_eq!(h.md5.unwrap(), "d41d8cd98f00b204e9800998ecf8427e");
        assert_eq!(h.sha1.unwrap(), "da39a3ee5e6b4b0d3255bfef95601890afd80709");
        assert_eq!(h.sha256.unwrap(), "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855");
        assert_eq!(h.bytes, 0);
    }

    #[test]
    fn streaming_matches_one_shot_across_buffer_boundaries() {
        let data: Vec<u8> = (0..(BUF * 2 + 123)).map(|i| (i % 256) as u8).collect();
        let streamed = hash_reader(&data[..], &["sha256", "md5"], None, |_| {}).unwrap();
        let oneshot = hash_bytes(&data, &["sha256", "md5"]);
        assert_eq!(streamed, oneshot);
        assert!(streamed.sha512.is_none());
    }

    #[test]
    fn cancellation_stops_hashing() {
        let flag = AtomicBool::new(true);
        let data = [0u8; 10];
        assert!(matches!(hash_reader(&data[..], &["sha256"], Some(&flag), |_| {}), Err(AppError::Cancelled)));
    }

    #[test]
    fn file_hash_does_not_modify_source() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("f.bin");
        std::fs::write(&p, b"abc").unwrap();
        let before = std::fs::metadata(&p).unwrap().modified().unwrap();
        let h = hash_file(&p, &["sha256"], None, |_| {}).unwrap();
        assert_eq!(h.sha256.unwrap(), "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
        assert_eq!(std::fs::read(&p).unwrap(), b"abc");
        assert_eq!(std::fs::metadata(&p).unwrap().modified().unwrap(), before);
    }

    #[test]
    fn algorithm_detection_and_comparison() {
        assert_eq!(detect_algorithm("d41d8cd98f00b204e9800998ecf8427e"), Some("md5"));
        assert_eq!(detect_algorithm("xyz"), None);
        assert!(digests_equal("ABCDEF", "abcdef"));
        assert!(!digests_equal("abcdef", "abcdee"));
        assert!(!digests_equal("abc", "abcd"));
    }

    #[test]
    fn manifest_formats() {
        let gnu = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad  dir/a.txt\nd41d8cd98f00b204e9800998ecf8427e *b.bin\n";
        let m = parse_manifest(gnu).unwrap();
        assert_eq!(m.len(), 2);
        assert_eq!(m[0].algorithm, "sha256");
        assert_eq!(m[1].path, "b.bin");
        let csv = manifest_to_csv(&m).unwrap();
        let back = parse_manifest(&csv).unwrap();
        assert_eq!(back[0].hash, m[0].hash);
        let json = serde_json::to_string(&m).unwrap();
        assert_eq!(parse_manifest(&json).unwrap(), m);
        assert!(parse_manifest("nothex  file").is_err());
    }
}
