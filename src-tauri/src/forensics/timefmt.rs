//! Timestamp normalisation. Converted values are stored in UTC; raw values and
//! the timezone assumption are always kept beside them. Unknown values are
//! never silently guessed: callers receive an explicit quality flag.

use chrono::{DateTime, FixedOffset, NaiveDateTime, SecondsFormat, TimeZone, Utc};
use serde::Serialize;
use std::str::FromStr;

/// A timezone specification: UTC or a fixed offset. (Named IANA zones are not
/// bundled in v0.1, so DST-dependent conversion is not attempted — offsets
/// must be explicit. This is documented as a limitation.)
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct TzSpec(pub FixedOffset);

impl FromStr for TzSpec {
    type Err = String;
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let s = s.trim();
        if s.eq_ignore_ascii_case("utc") || s == "Z" || s.eq_ignore_ascii_case("gmt") {
            return Ok(TzSpec(FixedOffset::east_opt(0).expect("0 is valid")));
        }
        let t = s.trim_start_matches("UTC").trim_start_matches("GMT");
        let (sign, rest) = match t.chars().next() {
            Some('+') => (1, &t[1..]),
            Some('-') => (-1, &t[1..]),
            _ => return Err(format!("unsupported timezone '{s}'")),
        };
        let (h, m) = if let Some((h, m)) = rest.split_once(':') {
            (h.parse::<i32>().map_err(|_| "bad hours")?, m.parse::<i32>().map_err(|_| "bad minutes")?)
        } else if rest.len() == 4 {
            (rest[..2].parse::<i32>().map_err(|_| "bad hours")?, rest[2..].parse::<i32>().map_err(|_| "bad minutes")?)
        } else {
            (rest.parse::<i32>().map_err(|_| "bad hours")?, 0)
        };
        if !(0..=14).contains(&h) || !(0..60).contains(&m) {
            return Err(format!("offset out of range '{s}'"));
        }
        FixedOffset::east_opt(sign * (h * 3600 + m * 60)).map(TzSpec).ok_or_else(|| "invalid offset".into())
    }
}

impl TzSpec {
    pub fn utc() -> Self {
        TzSpec(FixedOffset::east_opt(0).expect("valid"))
    }
    pub fn label(&self) -> String {
        let secs = self.0.local_minus_utc();
        if secs == 0 {
            return "UTC".into();
        }
        let sign = if secs < 0 { '-' } else { '+' };
        let a = secs.abs();
        format!("{sign}{:02}:{:02}", a / 3600, (a % 3600) / 60)
    }
}

pub fn to_rfc3339(dt: &DateTime<Utc>) -> String {
    dt.to_rfc3339_opts(SecondsFormat::Millis, true)
}

#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct NormalizedTs {
    pub utc: Option<String>,
    pub raw: String,
    /// The timezone used for conversion ("" when the raw value carried its own offset).
    pub assumed_tz: String,
    /// exact | approximate | uncertain | missing
    pub quality: &'static str,
}

impl NormalizedTs {
    pub fn missing(raw: &str) -> Self {
        NormalizedTs { utc: None, raw: raw.to_string(), assumed_tz: String::new(), quality: "missing" }
    }
}

/// Interpret a naive local time in `tz`.
pub fn from_naive(n: NaiveDateTime, tz: TzSpec, raw: &str, quality: &'static str) -> NormalizedTs {
    match tz.0.from_local_datetime(&n).single() {
        Some(dt) => NormalizedTs { utc: Some(to_rfc3339(&dt.with_timezone(&Utc))), raw: raw.into(), assumed_tz: tz.label(), quality },
        None => NormalizedTs::missing(raw),
    }
}

/// Parse common timestamp formats found in logs, metadata and exports.
/// Values with an explicit offset are `exact`; naive values are converted with
/// `tz` and flagged `uncertain` unless the caller knows the source timezone.
pub fn parse_any(raw: &str, tz: TzSpec, tz_known: bool) -> NormalizedTs {
    let s = raw.trim();
    if s.is_empty() {
        return NormalizedTs::missing(raw);
    }
    if let Ok(dt) = DateTime::parse_from_rfc3339(s) {
        return NormalizedTs { utc: Some(to_rfc3339(&dt.with_timezone(&Utc))), raw: raw.into(), assumed_tz: String::new(), quality: "exact" };
    }
    if let Ok(dt) = DateTime::parse_from_rfc2822(s) {
        return NormalizedTs { utc: Some(to_rfc3339(&dt.with_timezone(&Utc))), raw: raw.into(), assumed_tz: String::new(), quality: "exact" };
    }
    // Apache/Nginx: 10/Oct/2023:13:55:36 +0000
    if let Ok(dt) = DateTime::parse_from_str(s, "%d/%b/%Y:%H:%M:%S %z") {
        return NormalizedTs { utc: Some(to_rfc3339(&dt.with_timezone(&Utc))), raw: raw.into(), assumed_tz: String::new(), quality: "exact" };
    }
    for fmt in ["%Y-%m-%d %H:%M:%S%.f %z", "%Y-%m-%dT%H:%M:%S%.f%z", "%Y-%m-%d %H:%M:%S%z"] {
        if let Ok(dt) = DateTime::parse_from_str(s, fmt) {
            return NormalizedTs { utc: Some(to_rfc3339(&dt.with_timezone(&Utc))), raw: raw.into(), assumed_tz: String::new(), quality: "exact" };
        }
    }
    let q = if tz_known { "exact" } else { "uncertain" };
    for fmt in [
        "%Y-%m-%d %H:%M:%S%.f",
        "%Y-%m-%dT%H:%M:%S%.f",
        "%Y-%m-%d %H:%M:%S",
        "%Y-%m-%dT%H:%M:%S",
        "%Y:%m:%d %H:%M:%S", // EXIF
        "%m/%d/%Y %H:%M:%S",
        "%m/%d/%Y %I:%M:%S %p", // Windows event export
        "%d.%m.%Y %H:%M:%S",
        "%Y/%m/%d %H:%M:%S",
    ] {
        if let Ok(n) = NaiveDateTime::parse_from_str(s, fmt) {
            return from_naive(n, tz, raw, q);
        }
    }
    // Unix epoch seconds or milliseconds (10 or 13 digits only, to avoid misreading numbers).
    if s.chars().all(|c| c.is_ascii_digit()) && (s.len() == 10 || s.len() == 13) {
        if let Ok(v) = s.parse::<i64>() {
            let dt = if s.len() == 13 { Utc.timestamp_millis_opt(v).single() } else { Utc.timestamp_opt(v, 0).single() };
            if let Some(dt) = dt {
                return NormalizedTs { utc: Some(to_rfc3339(&dt)), raw: raw.into(), assumed_tz: String::new(), quality: "exact" };
            }
        }
    }
    NormalizedTs::missing(raw)
}

/// Syslog timestamps (`Mar  3 14:02:11`) have no year or zone. The caller must
/// supply both; results are flagged `approximate` because the year is assumed.
pub fn parse_syslog(raw: &str, year: i32, tz: TzSpec) -> NormalizedTs {
    let s = raw.split_whitespace().collect::<Vec<_>>().join(" ");
    match NaiveDateTime::parse_from_str(&format!("{year} {s}"), "%Y %b %d %H:%M:%S") {
        Ok(n) => from_naive(n, tz, raw, "approximate"),
        Err(_) => NormalizedTs::missing(raw),
    }
}

/// Convert a stored UTC value to a display string in another offset.
pub fn convert(utc: &str, tz: TzSpec) -> Option<String> {
    let dt = DateTime::parse_from_rfc3339(utc).ok()?;
    Some(dt.with_timezone(&tz.0).to_rfc3339_opts(SecondsFormat::Secs, false))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tz_parsing() {
        assert_eq!("UTC".parse::<TzSpec>().unwrap().label(), "UTC");
        assert_eq!("+05:30".parse::<TzSpec>().unwrap().label(), "+05:30");
        assert_eq!("-0800".parse::<TzSpec>().unwrap().label(), "-08:00");
        assert_eq!("UTC+2".parse::<TzSpec>().unwrap().label(), "+02:00");
        assert!("Europe/Paris".parse::<TzSpec>().is_err());
        assert!("+15:00".parse::<TzSpec>().is_err());
    }

    #[test]
    fn parses_common_formats() {
        let utc = TzSpec::utc();
        let ist: TzSpec = "+05:30".parse().unwrap();
        let a = parse_any("2024-02-01T10:00:00+02:00", utc, false);
        assert_eq!(a.utc.as_deref(), Some("2024-02-01T08:00:00.000Z"));
        assert_eq!(a.quality, "exact");
        let b = parse_any("10/Oct/2023:13:55:36 -0700", utc, false);
        assert_eq!(b.utc.as_deref(), Some("2023-10-10T20:55:36.000Z"));
        let c = parse_any("2023:07:14 09:30:00", ist, false);
        assert_eq!(c.utc.as_deref(), Some("2023-07-14T04:00:00.000Z"));
        assert_eq!(c.quality, "uncertain");
        assert_eq!(c.assumed_tz, "+05:30");
        let d = parse_any("Tue, 1 Jul 2003 10:52:37 +0200", utc, false);
        assert_eq!(d.utc.as_deref(), Some("2003-07-01T08:52:37.000Z"));
        let e = parse_any("1700000000", utc, false);
        assert_eq!(e.utc.as_deref(), Some("2023-11-14T22:13:20.000Z"));
        assert_eq!(parse_any("not a date", utc, false).quality, "missing");
        assert_eq!(parse_any("12345", utc, false).quality, "missing");
    }

    #[test]
    fn syslog_needs_year_and_is_approximate() {
        let r = parse_syslog("Mar  3 14:02:11", 2024, TzSpec::utc());
        assert_eq!(r.utc.as_deref(), Some("2024-03-03T14:02:11.000Z"));
        assert_eq!(r.quality, "approximate");
    }

    #[test]
    fn conversion() {
        assert_eq!(convert("2024-01-01T00:00:00.000Z", "+05:30".parse().unwrap()).unwrap(), "2024-01-01T05:30:00+05:30");
    }
}
