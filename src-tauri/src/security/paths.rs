//! Filesystem safety: path validation, symlink refusal, atomic writes.

use crate::error::{AppError, AppResult};
use std::io::Write;
use std::path::{Component, Path, PathBuf};

/// Validate a *relative* path taken from untrusted data (archive entries,
/// backup manifests). Rejects absolute paths, drive/UNC prefixes, `..`, and
/// empty or NUL-containing names. Returns the cleaned relative path.
pub fn safe_relative(rel: &str) -> AppResult<PathBuf> {
    if rel.is_empty() || rel.len() > 1024 || rel.contains('\0') {
        return Err(AppError::Security(format!("invalid path entry '{}'", rel.escape_default())));
    }
    let normalized = rel.replace('\\', "/");
    if normalized.starts_with('/') || normalized.contains(':') {
        return Err(AppError::Security(format!("absolute path rejected: '{}'", rel.escape_default())));
    }
    let mut out = PathBuf::new();
    for comp in Path::new(&normalized).components() {
        match comp {
            Component::Normal(c) => out.push(c),
            Component::CurDir => {}
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                return Err(AppError::Security(format!("path traversal rejected: '{}'", rel.escape_default())));
            }
        }
    }
    if out.as_os_str().is_empty() {
        return Err(AppError::Security("empty path entry".into()));
    }
    Ok(out)
}

/// Join an untrusted relative path under `base`, guaranteeing the result stays inside `base`.
pub fn join_inside(base: &Path, rel: &str) -> AppResult<PathBuf> {
    let r = safe_relative(rel)?;
    let joined = base.join(&r);
    // Defence in depth: refuse if any existing ancestor between base and target is a symlink.
    let mut cur = base.to_path_buf();
    for comp in r.components() {
        cur.push(comp);
        if let Ok(m) = std::fs::symlink_metadata(&cur) {
            if m.file_type().is_symlink() {
                return Err(AppError::Security(format!("symbolic link in path rejected: {}", cur.display())));
            }
        }
    }
    Ok(joined)
}

/// Require that `path` is an existing regular file and not a symlink.
pub fn require_regular_file(path: &Path) -> AppResult<std::fs::Metadata> {
    let m = std::fs::symlink_metadata(path).map_err(|e| match e.kind() {
        std::io::ErrorKind::NotFound => AppError::NotFound(format!("file not found: {}", path.display())),
        _ => AppError::Io(e),
    })?;
    if m.file_type().is_symlink() {
        return Err(AppError::Security(format!("symbolic links are not accepted: {}", path.display())));
    }
    if !m.is_file() {
        return Err(AppError::Invalid(format!("not a regular file: {}", path.display())));
    }
    Ok(m)
}

/// True when `candidate` is inside `dir` (after canonicalising both where possible).
pub fn is_within(dir: &Path, candidate: &Path) -> bool {
    let d = std::fs::canonicalize(dir).unwrap_or_else(|_| dir.to_path_buf());
    let c = match std::fs::canonicalize(candidate) {
        Ok(p) => p,
        Err(_) => match candidate.parent().and_then(|p| std::fs::canonicalize(p).ok()) {
            Some(p) => p.join(candidate.file_name().unwrap_or_default()),
            None => candidate.to_path_buf(),
        },
    };
    c.starts_with(&d)
}

/// Validate a user-chosen output path (from a save dialog): must be absolute,
/// must not already exist (no silent overwrite), must not be inside the evidence vault.
pub fn validate_output_path(path: &Path, evidence_dir: &Path) -> AppResult<()> {
    if !path.is_absolute() {
        return Err(AppError::Invalid("output path must be absolute".into()));
    }
    if path.exists() {
        return Err(AppError::Conflict(format!("refusing to overwrite existing file: {}", path.display())));
    }
    if is_within(evidence_dir, path) {
        return Err(AppError::Security("cannot write into the evidence vault".into()));
    }
    match path.parent() {
        Some(p) if p.is_dir() => Ok(()),
        _ => Err(AppError::Invalid("output directory does not exist".into())),
    }
}

/// Write bytes atomically: write to a temp file in `tmp_dir` (same volume),
/// fsync, then rename into place. Never leaves a partially written target.
pub fn atomic_write(target: &Path, data: &[u8], tmp_dir: &Path) -> AppResult<()> {
    std::fs::create_dir_all(tmp_dir)?;
    let tmp = tmp_dir.join(format!("write-{}.tmp", crate::util::random_base32(10)));
    {
        let mut f = std::fs::OpenOptions::new().write(true).create_new(true).open(&tmp)?;
        f.write_all(data)?;
        f.sync_all()?;
    }
    persist(&tmp, target)
}

/// Move a finished temp file to its target. Falls back to copy+delete when the
/// temp dir is on another volume (e.g. a user-chosen export location).
pub fn persist(tmp: &Path, target: &Path) -> AppResult<()> {
    if let Some(parent) = target.parent() {
        std::fs::create_dir_all(parent)?;
    }
    match std::fs::rename(tmp, target) {
        Ok(()) => Ok(()),
        Err(_) => {
            std::fs::copy(tmp, target)?;
            let _ = std::fs::remove_file(tmp);
            Ok(())
        }
    }
}

/// Mark a file read-only (best effort; documented as tamper *resistance*, not prevention).
pub fn set_readonly(path: &Path) -> AppResult<()> {
    let mut perms = std::fs::metadata(path)?.permissions();
    perms.set_readonly(true);
    std::fs::set_permissions(path, perms)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn traversal_and_absolute_paths_rejected() {
        for bad in ["../etc/passwd", "a/../../b", "/abs", "\\\\server\\share\\x", "C:\\Windows\\x", "c:/x", "", "a\0b", "..", "./.."] {
            assert!(safe_relative(bad).is_err(), "should reject {bad:?}");
        }
        assert_eq!(safe_relative("evidence/ab/cd/file.bin").unwrap(), PathBuf::from("evidence/ab/cd/file.bin"));
        assert_eq!(safe_relative("./a\\b").unwrap(), PathBuf::from("a/b"));
    }

    #[test]
    fn atomic_write_and_no_overwrite_validation() {
        let dir = tempfile::tempdir().unwrap();
        let target = dir.path().join("out.txt");
        atomic_write(&target, b"hello", &dir.path().join("tmp")).unwrap();
        assert_eq!(std::fs::read(&target).unwrap(), b"hello");
        let ev = dir.path().join("evidence");
        std::fs::create_dir_all(&ev).unwrap();
        assert!(matches!(validate_output_path(&target, &ev), Err(AppError::Conflict(_))));
        assert!(matches!(validate_output_path(&ev.join("x.pdf"), &ev), Err(AppError::Security(_))));
        assert!(validate_output_path(&dir.path().join("new.pdf"), &ev).is_ok());
        assert!(validate_output_path(Path::new("relative.pdf"), &ev).is_err());
    }

    #[cfg(unix)]
    #[test]
    fn symlinks_rejected() {
        let dir = tempfile::tempdir().unwrap();
        let real = dir.path().join("real.txt");
        std::fs::write(&real, b"x").unwrap();
        let link = dir.path().join("link.txt");
        std::os::unix::fs::symlink(&real, &link).unwrap();
        assert!(matches!(require_regular_file(&link), Err(AppError::Security(_))));
        assert!(require_regular_file(&real).is_ok());
    }

    #[test]
    fn directories_are_not_regular_files() {
        let dir = tempfile::tempdir().unwrap();
        assert!(require_regular_file(dir.path()).is_err());
        assert!(matches!(require_regular_file(&dir.path().join("missing")), Err(AppError::NotFound(_))));
    }
}
