//! Application error type. Serialised to the frontend as `{ kind, message }`.
//! Messages never include evidence contents or secrets.

use serde::{Serialize, Serializer};

#[derive(Debug, thiserror::Error)]
pub enum AppError {
    #[error("No workspace is open")]
    NoWorkspace,
    #[error("The application is locked")]
    Locked,
    #[error("Not found: {0}")]
    NotFound(String),
    #[error("Invalid input: {0}")]
    Invalid(String),
    #[error("Conflict: {0}")]
    Conflict(String),
    #[error("Security violation: {0}")]
    Security(String),
    #[error("Limit exceeded: {0}")]
    Limit(String),
    #[error("Parse error: {0}")]
    Parse(String),
    #[error("Operation cancelled")]
    Cancelled,
    #[error("Integrity failure: {0}")]
    Integrity(String),
    #[error("Cryptography error: {0}")]
    Crypto(String),
    #[error("Database error: {0}")]
    Db(#[from] rusqlite::Error),
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("Serialization error: {0}")]
    Json(#[from] serde_json::Error),
    #[error("{0}")]
    Other(String),
}

impl AppError {
    pub fn kind(&self) -> &'static str {
        match self {
            AppError::NoWorkspace => "no_workspace",
            AppError::Locked => "locked",
            AppError::NotFound(_) => "not_found",
            AppError::Invalid(_) => "invalid",
            AppError::Conflict(_) => "conflict",
            AppError::Security(_) => "security",
            AppError::Limit(_) => "limit",
            AppError::Parse(_) => "parse",
            AppError::Cancelled => "cancelled",
            AppError::Integrity(_) => "integrity",
            AppError::Crypto(_) => "crypto",
            AppError::Db(_) => "database",
            AppError::Io(_) => "io",
            AppError::Json(_) => "json",
            AppError::Other(_) => "other",
        }
    }
}

impl Serialize for AppError {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        use serde::ser::SerializeStruct;
        let mut st = s.serialize_struct("AppError", 2)?;
        st.serialize_field("kind", self.kind())?;
        st.serialize_field("message", &self.to_string())?;
        st.end()
    }
}

impl From<zip::result::ZipError> for AppError {
    fn from(e: zip::result::ZipError) -> Self {
        AppError::Parse(format!("archive: {e}"))
    }
}

impl From<csv::Error> for AppError {
    fn from(e: csv::Error) -> Self {
        AppError::Parse(format!("csv: {e}"))
    }
}

impl From<regex::Error> for AppError {
    fn from(e: regex::Error) -> Self {
        AppError::Invalid(format!("regular expression: {e}"))
    }
}

pub type AppResult<T> = Result<T, AppError>;
