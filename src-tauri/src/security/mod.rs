//! Security primitives: path safety, app lock, encryption, resource limits.

pub mod crypto;
pub mod lock;
pub mod paths;

/// Global parser resource limits. Every parser checks these and flags truncation.
pub mod limits {
    /// Max bytes read from a single text-like artifact (logs, headers, CSV/JSON).
    pub const MAX_TEXT_BYTES: u64 = 512 * 1024 * 1024;
    /// Max log lines parsed per import.
    pub const MAX_LOG_LINES: usize = 2_000_000;
    /// Max stored raw-line length.
    pub const MAX_LINE_CHARS: usize = 8_192;
    /// Max packets analysed per capture.
    pub const MAX_PACKETS: u64 = 5_000_000;
    /// Max single packet record length accepted.
    pub const MAX_PACKET_LEN: usize = 262_144;
    /// ZIP (DOCX/XLSX/backup) limits.
    pub const ZIP_MAX_ENTRIES: usize = 10_000;
    pub const ZIP_MAX_ENTRY_BYTES: u64 = 256 * 1024 * 1024;
    pub const ZIP_MAX_TOTAL_BYTES: u64 = 1024 * 1024 * 1024;
    pub const ZIP_MAX_RATIO: u64 = 200;
    /// Max size of a document parsed for text.
    pub const MAX_DOC_BYTES: u64 = 256 * 1024 * 1024;
    /// Max extracted text kept per document.
    pub const MAX_DOC_TEXT_CHARS: usize = 5_000_000;
    /// Max email size parsed.
    pub const MAX_EMAIL_BYTES: u64 = 100 * 1024 * 1024;
    /// Max MIME nesting depth.
    pub const MAX_MIME_DEPTH: usize = 20;
    /// Max image preview size returned to the UI.
    pub const MAX_PREVIEW_BYTES: u64 = 20 * 1024 * 1024;
    /// Max metadata input read for EXIF etc.
    pub const MAX_META_BYTES: u64 = 512 * 1024 * 1024;
}
