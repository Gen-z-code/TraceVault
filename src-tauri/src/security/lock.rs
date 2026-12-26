//! Application lock: Argon2id password hashing (PHC string format).

use crate::error::{AppError, AppResult};
use argon2::password_hash::{rand_core::OsRng, PasswordHash, PasswordHasher, PasswordVerifier, SaltString};
use argon2::{Algorithm, Argon2, Params, Version};

/// Argon2id with 64 MiB memory, 3 iterations, 1 lane (OWASP-recommended range).
fn argon() -> Argon2<'static> {
    let params = Params::new(64 * 1024, 3, 1, Some(32)).expect("static argon2 params are valid");
    Argon2::new(Algorithm::Argon2id, Version::V0x13, params)
}

pub fn validate_password(pw: &str) -> AppResult<()> {
    let n = pw.chars().count();
    if n < 8 {
        return Err(AppError::Invalid("password must be at least 8 characters".into()));
    }
    if n > 256 {
        return Err(AppError::Invalid("password must be at most 256 characters".into()));
    }
    Ok(())
}

pub fn hash_password(pw: &str) -> AppResult<String> {
    validate_password(pw)?;
    let salt = SaltString::generate(&mut OsRng);
    argon()
        .hash_password(pw.as_bytes(), &salt)
        .map(|h| h.to_string())
        .map_err(|e| AppError::Crypto(format!("password hashing failed: {e}")))
}

pub fn verify_password(pw: &str, phc: &str) -> bool {
    match PasswordHash::new(phc) {
        Ok(parsed) => argon().verify_password(pw.as_bytes(), &parsed).is_ok(),
        Err(_) => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hash_and_verify() {
        let h = hash_password("correct horse battery").unwrap();
        assert!(h.starts_with("$argon2id$"));
        assert!(!h.contains("correct horse"));
        assert!(verify_password("correct horse battery", &h));
        assert!(!verify_password("wrong password!", &h));
        assert!(!verify_password("x", "not-a-phc-string"));
        assert!(hash_password("short").is_err());
    }
}
