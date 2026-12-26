//! Bounded ZIP access for OOXML documents and backups. Protects against
//! decompression bombs (entry count, per-entry size, total size, compression
//! ratio — enforced on *actual* bytes read, not only declared sizes) and never
//! extracts to disk by itself.

use crate::error::{AppError, AppResult};
use crate::security::limits::*;
use std::io::{Read, Seek};

pub struct SafeZip<R: Read + Seek> {
    archive: zip::ZipArchive<R>,
    total_read: u64,
}

#[derive(Debug, Clone, serde::Serialize)]
pub struct EntryInfo {
    pub name: String,
    pub size: u64,
    pub compressed_size: u64,
    pub is_dir: bool,
}

impl<R: Read + Seek> SafeZip<R> {
    pub fn new(reader: R) -> AppResult<Self> {
        let archive = zip::ZipArchive::new(reader)?;
        if archive.len() > ZIP_MAX_ENTRIES {
            return Err(AppError::Limit(format!("archive has {} entries (limit {ZIP_MAX_ENTRIES})", archive.len())));
        }
        Ok(SafeZip { archive, total_read: 0 })
    }

    pub fn entries(&mut self) -> AppResult<Vec<EntryInfo>> {
        let mut out = Vec::with_capacity(self.archive.len());
        let mut declared: u64 = 0;
        for i in 0..self.archive.len() {
            let f = self.archive.by_index(i)?;
            declared = declared.saturating_add(f.size());
            let name = match f.name() {
                Ok(n) => crate::util::clean_line(&n, 1000),
                Err(_) => crate::util::clean_line(&String::from_utf8_lossy(f.name_raw()), 1000),
            };
            out.push(EntryInfo { name, size: f.size(), compressed_size: f.compressed_size(), is_dir: f.is_dir() });
        }
        if declared > ZIP_MAX_TOTAL_BYTES {
            return Err(AppError::Limit("archive declares more uncompressed data than allowed".into()));
        }
        Ok(out)
    }

    pub fn has(&mut self, name: &str) -> bool {
        self.archive.by_name(name).is_ok()
    }

    /// Read one entry fully, enforcing size and ratio limits on actual output.
    pub fn read(&mut self, name: &str, max: u64) -> AppResult<Option<Vec<u8>>> {
        let max = max.min(ZIP_MAX_ENTRY_BYTES);
        let f = match self.archive.by_name(name) {
            Ok(f) => f,
            Err(zip::result::ZipError::FileNotFound) => return Ok(None),
            Err(e) => return Err(e.into()),
        };
        let compressed = f.compressed_size().max(1);
        if f.size() > max {
            return Err(AppError::Limit(format!("entry '{name}' is too large ({} bytes)", f.size())));
        }
        let mut buf = Vec::with_capacity(f.size().min(1 << 20) as usize);
        f.take(max + 1).read_to_end(&mut buf)?;
        let n = buf.len() as u64;
        if n > max {
            return Err(AppError::Limit(format!("entry '{name}' expands beyond its limit")));
        }
        if n > 1024 * 1024 && n / compressed > ZIP_MAX_RATIO {
            return Err(AppError::Limit(format!("entry '{name}' has a suspicious compression ratio (possible decompression bomb)")));
        }
        self.total_read += n;
        if self.total_read > ZIP_MAX_TOTAL_BYTES {
            return Err(AppError::Limit("archive expands beyond the total size limit".into()));
        }
        Ok(Some(buf))
    }

    pub fn read_string(&mut self, name: &str, max: u64) -> AppResult<Option<String>> {
        Ok(self.read(name, max)?.map(|b| String::from_utf8_lossy(&b).into_owned()))
    }

    /// Stream one entry into a writer (used by restore), enforcing limits.
    pub fn copy_to<W: std::io::Write>(&mut self, name: &str, max: u64, out: &mut W) -> AppResult<u64> {
        let f = self.archive.by_name(name)?;
        if f.size() > max {
            return Err(AppError::Limit(format!("entry '{name}' is too large")));
        }
        let n = std::io::copy(&mut f.take(max + 1), out)?;
        if n > max {
            return Err(AppError::Limit(format!("entry '{name}' expands beyond its limit")));
        }
        Ok(n)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Cursor, Write};

    fn make_zip(entries: &[(&str, Vec<u8>)]) -> Vec<u8> {
        let mut w = zip::ZipWriter::new(Cursor::new(Vec::new()));
        let opts = zip::write::SimpleFileOptions::default().compression_method(zip::CompressionMethod::Deflated);
        for (n, d) in entries {
            w.start_file(*n, opts).unwrap();
            w.write_all(d).unwrap();
        }
        w.finish().unwrap().into_inner()
    }

    #[test]
    fn reads_small_entries() {
        let z = make_zip(&[("a.txt", b"hello".to_vec())]);
        let mut s = SafeZip::new(Cursor::new(z)).unwrap();
        assert_eq!(s.read_string("a.txt", 100).unwrap().unwrap(), "hello");
        assert!(s.read("missing", 100).unwrap().is_none());
        assert_eq!(s.entries().unwrap().len(), 1);
    }

    #[test]
    fn rejects_decompression_bomb() {
        // 50 MiB of zeros compresses to ~50 KiB: ratio ~1000:1.
        let z = make_zip(&[("bomb.bin", vec![0u8; 50 * 1024 * 1024])]);
        let mut s = SafeZip::new(Cursor::new(z)).unwrap();
        assert!(matches!(s.read("bomb.bin", 100 * 1024 * 1024), Err(AppError::Limit(_))));
        assert!(matches!(s.read("bomb.bin", 1024), Err(AppError::Limit(_))));
    }

    #[test]
    fn rejects_garbage() {
        assert!(SafeZip::new(Cursor::new(b"not a zip".to_vec())).is_err());
    }
}
