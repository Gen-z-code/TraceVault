//! Small shared helpers: timestamps, identifiers, string sanitising.

use chrono::{SecondsFormat, Utc};
use rand::Rng;

/// Current UTC time as RFC 3339 with millisecond precision and a `Z` suffix.
pub fn now_utc() -> String {
    Utc::now().to_rfc3339_opts(SecondsFormat::Millis, true)
}

/// Random identifier with a readable prefix, e.g. `EV-3F9A1C2B7D4E`.
/// 12 Crockford base32 characters = 60 bits of OS randomness.
pub fn new_id(prefix: &str) -> String {
    format!("{prefix}-{}", random_base32(12))
}

const CROCKFORD: &[u8] = b"0123456789ABCDEFGHJKMNPQRSTVWXYZ";

pub fn random_base32(len: usize) -> String {
    let mut rng = rand::rngs::OsRng;
    (0..len)
        .map(|_| CROCKFORD[rng.gen_range(0..CROCKFORD.len())] as char)
        .collect()
}

/// Remove control characters (except tab/newline) and cap length, for any
/// string that came from untrusted input and will be stored or displayed.
pub fn clean_text(s: &str, max_chars: usize) -> String {
    let mut out = String::with_capacity(s.len().min(max_chars));
    for (count, c) in s.chars().enumerate() {
        if count >= max_chars {
            out.push('…');
            break;
        }
        if c == '\n' || c == '\t' || !c.is_control() {
            out.push(c);
        }
    }
    out
}

/// Single-line variant of [`clean_text`].
pub fn clean_line(s: &str, max_chars: usize) -> String {
    clean_text(s, max_chars).replace(['\n', '\t', '\r'], " ")
}

/// Trim and validate a required user-provided text field.
pub fn required(field: &str, value: &str, max: usize) -> crate::error::AppResult<String> {
    let v = value.trim();
    if v.is_empty() {
        return Err(crate::error::AppError::Invalid(format!("{field} is required")));
    }
    if v.chars().count() > max {
        return Err(crate::error::AppError::Invalid(format!(
            "{field} must be at most {max} characters"
        )));
    }
    Ok(v.to_string())
}

/// Trim and bound an optional text field.
pub fn optional(field: &str, value: &str, max: usize) -> crate::error::AppResult<String> {
    let v = value.trim();
    if v.chars().count() > max {
        return Err(crate::error::AppError::Invalid(format!(
            "{field} must be at most {max} characters"
        )));
    }
    Ok(v.to_string())
}

/// Validate that `value` is one of `allowed`.
pub fn one_of(field: &str, value: &str, allowed: &[&str]) -> crate::error::AppResult<String> {
    if allowed.contains(&value) {
        Ok(value.to_string())
    } else {
        Err(crate::error::AppError::Invalid(format!(
            "{field} must be one of: {}",
            allowed.join(", ")
        )))
    }
}

/// Normalise a tag list: trim, lowercase, dedupe, bound.
pub fn normalize_tags(tags: &[String]) -> crate::error::AppResult<Vec<String>> {
    let mut out: Vec<String> = Vec::new();
    for t in tags {
        let t = t.trim().to_lowercase();
        if t.is_empty() {
            continue;
        }
        if t.chars().count() > 64 {
            return Err(crate::error::AppError::Invalid("tags must be at most 64 characters".into()));
        }
        if !out.contains(&t) {
            out.push(t);
        }
    }
    if out.len() > 50 {
        return Err(crate::error::AppError::Invalid("at most 50 tags".into()));
    }
    Ok(out)
}

/// Parse an optional user-provided timestamp to normalised RFC 3339 UTC.
/// Accepts RFC 3339 or `YYYY-MM-DDTHH:MM[:SS]` / `YYYY-MM-DD` (treated as UTC).
pub fn parse_user_ts(field: &str, value: &Option<String>) -> crate::error::AppResult<Option<String>> {
    let Some(v) = value.as_ref().map(|s| s.trim()).filter(|s| !s.is_empty()) else {
        return Ok(None);
    };
    if let Ok(dt) = chrono::DateTime::parse_from_rfc3339(v) {
        return Ok(Some(dt.with_timezone(&Utc).to_rfc3339_opts(SecondsFormat::Millis, true)));
    }
    for fmt in ["%Y-%m-%dT%H:%M:%S", "%Y-%m-%dT%H:%M", "%Y-%m-%d %H:%M:%S", "%Y-%m-%d %H:%M"] {
        if let Ok(n) = chrono::NaiveDateTime::parse_from_str(v, fmt) {
            return Ok(Some(n.and_utc().to_rfc3339_opts(SecondsFormat::Millis, true)));
        }
    }
    if let Ok(d) = chrono::NaiveDate::parse_from_str(v, "%Y-%m-%d") {
        let n = d.and_hms_opt(0, 0, 0).expect("midnight is valid");
        return Ok(Some(n.and_utc().to_rfc3339_opts(SecondsFormat::Millis, true)));
    }
    Err(crate::error::AppError::Invalid(format!("{field}: unrecognised date/time '{v}'")))
}

pub fn file_name_of(path: &std::path::Path) -> String {
    path.file_name()
        .map(|n| n.to_string_lossy().to_string())
        .unwrap_or_else(|| "unnamed".into())
}

/// Text for an XML entity reference event (`&amp;`, `&#38;`, `&#x26;`).
/// Unknown named entities (DTD-defined) yield `None`; they are never fetched or expanded.
pub fn xml_entity_text(r: &quick_xml::events::BytesRef<'_>) -> Option<String> {
    quick_xml::escape::unescape(&format!("&{};", r.xml10_content())).ok().map(|c| c.into_owned())
}

#[cfg(any(test, feature = "fuzzing"))]
thread_local! {
    /// Set by the fuzz harnesses so that panics inside third-party parsers
    /// reach the fuzzer instead of being converted into errors.
    pub static PROPAGATE_PANICS: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

/// Run `f`, converting a panic into `Err` so one malformed file cannot take
/// down the app. Fuzz harnesses switch this off (see `PROPAGATE_PANICS`).
pub fn contain_panic<T>(f: impl FnOnce() -> T + std::panic::UnwindSafe) -> std::thread::Result<T> {
    #[cfg(any(test, feature = "fuzzing"))]
    if PROPAGATE_PANICS.with(|c| c.get()) {
        return Ok(f());
    }
    std::panic::catch_unwind(f)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ids_have_prefix_and_length() {
        let id = new_id("EV");
        assert!(id.starts_with("EV-"));
        assert_eq!(id.len(), 15);
        assert!(id[3..].chars().all(|c| CROCKFORD.contains(&(c as u8))));
    }

    #[test]
    fn clean_text_strips_controls_and_truncates() {
        assert_eq!(clean_text("a\u{0}b\u{1b}[31mc", 100), "ab[31mc");
        assert_eq!(clean_text("abcdef", 3), "abc…");
    }

    #[test]
    fn user_ts_parsing() {
        assert_eq!(
            parse_user_ts("t", &Some("2024-03-01T10:00:00+02:00".into())).unwrap().unwrap(),
            "2024-03-01T08:00:00.000Z"
        );
        assert_eq!(
            parse_user_ts("t", &Some("2024-03-01".into())).unwrap().unwrap(),
            "2024-03-01T00:00:00.000Z"
        );
        assert!(parse_user_ts("t", &Some("yesterday".into())).is_err());
        assert!(parse_user_ts("t", &None).unwrap().is_none());
    }

    #[test]
    fn tags_normalised() {
        let t = normalize_tags(&[" Phish ".into(), "phish".into(), "".into(), "BEC".into()]).unwrap();
        assert_eq!(t, vec!["phish", "bec"]);
    }
}
