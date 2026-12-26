//! Offline metadata extraction with non-executing parsers.
//!
//! Raw fields are kept exactly as read (stringified); interpreted fields are a
//! small, explained subset. Nothing is inferred: absent fields are absent and
//! the UI shows them as "unavailable". All embedded timestamps are claims made
//! by the file and may be inaccurate or manipulated.

use crate::error::{AppError, AppResult};
use crate::forensics::timefmt::{self, NormalizedTs, TzSpec};
use crate::parsers::zipsafe::SafeZip;
use crate::security::limits;
use serde::Serialize;
use serde_json::{Map, Value};
use std::path::Path;

pub const EXTRACTOR_VERSION: &str = "1.0.0";

#[derive(Debug, Clone, Serialize)]
pub struct MetaTimestamp {
    pub label: String,
    /// created | modified | digitized | other
    pub kind: String,
    pub ts: NormalizedTs,
}

#[derive(Debug, Clone, Serialize)]
pub struct MetadataResult {
    pub extractor: String,
    pub extractor_version: String,
    pub status: String, // ok | partial | unsupported | error
    pub format: String,
    pub raw: Map<String, Value>,
    pub interpreted: Map<String, Value>,
    pub timestamps: Vec<MetaTimestamp>,
    pub warnings: Vec<String>,
}

impl MetadataResult {
    fn new(extractor: &str, format: &str) -> Self {
        MetadataResult { extractor: extractor.into(), extractor_version: EXTRACTOR_VERSION.into(), status: "ok".into(), format: format.into(), raw: Map::new(), interpreted: Map::new(), timestamps: vec![], warnings: vec![] }
    }
    fn put_raw(&mut self, k: &str, v: impl Into<String>) {
        let s: String = v.into();
        self.raw.insert(crate::util::clean_line(k, 120), Value::String(crate::util::clean_text(&s, 4000)));
    }
    fn put(&mut self, k: &str, v: Value) {
        self.interpreted.insert(k.into(), v);
    }
    fn put_str(&mut self, k: &str, v: &str) {
        let v = v.trim();
        if !v.is_empty() {
            self.put(k, Value::String(crate::util::clean_text(v, 2000)));
        }
    }
    fn ts(&mut self, label: &str, kind: &str, ts: NormalizedTs) {
        if ts.quality != "missing" || !ts.raw.trim().is_empty() {
            self.timestamps.push(MetaTimestamp { label: label.into(), kind: kind.into(), ts });
        }
    }
}

/// Standard fields the UI lists for every file, showing "unavailable" when absent.
pub const STANDARD_FIELDS: &[&str] = &["format", "dimensions", "camera_make", "camera_model", "software", "author", "title", "created", "modified", "gps_latitude", "gps_longitude", "duration_seconds", "page_count"];

/// Extract metadata from a file (the protected vault copy). Panics inside
/// third-party parsers are contained and reported as errors.
pub fn extract(path: &Path, mime: &str, ext: &str, tz: TzSpec) -> MetadataResult {
    let p = path.to_path_buf();
    let mime = mime.to_string();
    let ext = ext.to_lowercase();
    let r = crate::util::contain_panic(move || extract_inner(&p, &mime, &ext, tz));
    match r {
        Ok(Ok(m)) => m,
        Ok(Err(e)) => {
            let mut m = MetadataResult::new("generic", "unknown");
            m.status = "error".into();
            m.warnings.push(format!("Metadata could not be extracted: {e}"));
            m
        }
        Err(_) => {
            let mut m = MetadataResult::new("generic", "unknown");
            m.status = "error".into();
            m.warnings.push("The parser rejected this file as malformed.".into());
            m
        }
    }
}

fn extract_inner(path: &Path, mime: &str, ext: &str, tz: TzSpec) -> AppResult<MetadataResult> {
    let size = std::fs::metadata(path)?.len();
    if size > limits::MAX_META_BYTES {
        return Err(AppError::Limit("file too large for metadata extraction".into()));
    }
    let mut m = match (mime, ext) {
        (m, _) if m.starts_with("image/") => image_meta(path, m, tz)?,
        ("application/pdf", _) => pdf_meta(path)?,
        (m, _) if m.starts_with("application/vnd.openxmlformats") => ooxml_meta(path, ext)?,
        (_, "docx" | "xlsx" | "pptx") => ooxml_meta(path, ext)?,
        (m, _) if m.starts_with("audio/") || m.starts_with("video/") => media_meta(path, m)?,
        (_, "mp3" | "mp4" | "m4a" | "flac" | "wav" | "ogg" | "opus") => media_meta(path, mime)?,
        _ => {
            let mut r = MetadataResult::new("none", mime);
            r.status = "unsupported".into();
            r.warnings.push(format!("No embedded-metadata parser for content type '{mime}'. File-level properties are shown instead."));
            r
        }
    };
    m.put_str("format", &m.format.clone());
    m.raw.insert("file.size_bytes".into(), Value::String(size.to_string()));
    m.warnings.push("Embedded timestamps and authorship fields are claims made by the file and may be inaccurate or manipulated.".into());
    Ok(m)
}

// ---- Images ----------------------------------------------------------------

fn rational_deg(v: &exif::Value) -> Option<f64> {
    if let exif::Value::Rational(r) = v {
        if r.len() >= 3 && r.iter().all(|x| x.denom != 0) {
            return Some(r[0].to_f64() + r[1].to_f64() / 60.0 + r[2].to_f64() / 3600.0);
        }
    }
    None
}

fn exif_ascii(e: &exif::Exif, tag: exif::Tag) -> Option<String> {
    e.get_field(tag, exif::In::PRIMARY).and_then(|f| match &f.value {
        exif::Value::Ascii(v) => v.first().map(|s| String::from_utf8_lossy(s).trim_end_matches('\0').trim().to_string()),
        _ => None,
    })
}

fn image_meta(path: &Path, mime: &str, tz: TzSpec) -> AppResult<MetadataResult> {
    let mut m = MetadataResult::new("image", mime);
    match imagesize::size(path) {
        Ok(d) => {
            m.put("dimensions", Value::String(format!("{} × {}", d.width, d.height)));
            m.put("width", Value::from(d.width as u64));
            m.put("height", Value::from(d.height as u64));
        }
        Err(e) => m.warnings.push(format!("Image dimensions unavailable: {e}")),
    }
    let file = std::fs::File::open(path)?;
    let mut reader = std::io::BufReader::new(file);
    match exif::Reader::new().read_from_container(&mut reader) {
        Ok(e) => {
            for f in e.fields() {
                let key = format!("exif.{}.{}", f.ifd_num, f.tag);
                m.put_raw(&key, f.display_value().with_unit(&e).to_string());
            }
            if let Some(v) = exif_ascii(&e, exif::Tag::Make) {
                m.put_str("camera_make", &v);
            }
            if let Some(v) = exif_ascii(&e, exif::Tag::Model) {
                m.put_str("camera_model", &v);
            }
            if let Some(v) = exif_ascii(&e, exif::Tag::Software) {
                m.put_str("software", &v);
            }
            if let Some(v) = exif_ascii(&e, exif::Tag::Artist) {
                m.put_str("author", &v);
            }
            // EXIF times are local; OffsetTime* (EXIF 2.31) supplies the zone when present.
            for (tag, otag, label, kind) in [
                (exif::Tag::DateTimeOriginal, exif::Tag::OffsetTimeOriginal, "EXIF DateTimeOriginal", "created"),
                (exif::Tag::DateTimeDigitized, exif::Tag::OffsetTimeDigitized, "EXIF DateTimeDigitized", "digitized"),
                (exif::Tag::DateTime, exif::Tag::OffsetTime, "EXIF DateTime (last modified)", "modified"),
            ] {
                if let Some(raw) = exif_ascii(&e, tag) {
                    let ts = match exif_ascii(&e, otag).and_then(|o| o.parse::<TzSpec>().ok()) {
                        Some(off) => timefmt::parse_any(&raw, off, true),
                        None => timefmt::parse_any(&raw, tz, false),
                    };
                    if kind == "created" {
                        m.put_str("created", &raw);
                    }
                    if kind == "modified" {
                        m.put_str("modified", &raw);
                    }
                    m.ts(label, kind, ts);
                }
            }
            let lat = e.get_field(exif::Tag::GPSLatitude, exif::In::PRIMARY).and_then(|f| rational_deg(&f.value));
            let lon = e.get_field(exif::Tag::GPSLongitude, exif::In::PRIMARY).and_then(|f| rational_deg(&f.value));
            let lat_ref = exif_ascii(&e, exif::Tag::GPSLatitudeRef).unwrap_or_default();
            let lon_ref = exif_ascii(&e, exif::Tag::GPSLongitudeRef).unwrap_or_default();
            if let (Some(la), Some(lo)) = (lat, lon) {
                let la = if lat_ref.eq_ignore_ascii_case("S") { -la } else { la };
                let lo = if lon_ref.eq_ignore_ascii_case("W") { -lo } else { lo };
                if (-90.0..=90.0).contains(&la) && (-180.0..=180.0).contains(&lo) {
                    m.put("gps_latitude", Value::from((la * 1e6).round() / 1e6));
                    m.put("gps_longitude", Value::from((lo * 1e6).round() / 1e6));
                    m.warnings.push("GPS coordinates are present in the file. They may be inaccurate, edited, or refer to a different device location.".into());
                } else {
                    m.warnings.push("GPS fields are present but out of range; not interpreted.".into());
                }
            }
        }
        Err(exif::Error::NotFound(_)) => {
            m.status = "partial".into();
            m.warnings.push("No EXIF metadata present.".into());
        }
        Err(e) => {
            m.status = "partial".into();
            m.warnings.push(format!("EXIF block could not be parsed: {e}"));
        }
    }
    Ok(m)
}

// ---- PDF -------------------------------------------------------------------

/// Parse a PDF date string `D:YYYYMMDDHHmmSSOHH'mm'`.
pub fn parse_pdf_date(raw: &str) -> NormalizedTs {
    let s = raw.trim().trim_start_matches("D:");
    let digits: String = s.chars().take_while(|c| c.is_ascii_digit()).collect();
    if digits.len() < 4 {
        return NormalizedTs::missing(raw);
    }
    let pad = |d: &str, i: usize, n: usize, def: &str| d.get(i..i + n).unwrap_or(def).to_string();
    let base = format!("{}-{}-{}T{}:{}:{}", &digits[0..4], pad(&digits, 4, 2, "01"), pad(&digits, 6, 2, "01"), pad(&digits, 8, 2, "00"), pad(&digits, 10, 2, "00"), pad(&digits, 12, 2, "00"));
    let rest = &s[digits.len()..];
    let quality_short = digits.len() < 14;
    let tz = match rest.chars().next() {
        Some('Z') => Some("+00:00".to_string()),
        Some(c @ ('+' | '-')) => {
            let t: String = rest[1..].chars().filter(|c| c.is_ascii_digit()).collect();
            if t.len() >= 2 { Some(format!("{c}{}:{}", &t[0..2], t.get(2..4).unwrap_or("00"))) } else { None }
        }
        _ => None,
    };
    match tz {
        Some(off) => {
            let mut r = timefmt::parse_any(&format!("{base}{off}"), TzSpec::utc(), true);
            r.raw = raw.into();
            if quality_short && r.quality == "exact" {
                r.quality = "approximate";
            }
            r
        }
        None => {
            let mut r = timefmt::parse_any(&base, TzSpec::utc(), false);
            r.raw = raw.into();
            r
        }
    }
}

fn pdf_string(o: &lopdf::Object) -> Option<String> {
    let b = o.as_str().ok()?;
    // UTF-16BE with BOM, otherwise PDFDocEncoding (≈ Latin-1 for printable range).
    if b.len() >= 2 && b[0] == 0xFE && b[1] == 0xFF {
        let u: Vec<u16> = b[2..].chunks(2).filter(|c| c.len() == 2).map(|c| u16::from_be_bytes([c[0], c[1]])).collect();
        Some(String::from_utf16_lossy(&u))
    } else {
        Some(b.iter().map(|&c| c as char).collect())
    }
}

fn pdf_meta(path: &Path) -> AppResult<MetadataResult> {
    let mut m = MetadataResult::new("pdf", "application/pdf");
    let size = std::fs::metadata(path)?.len();
    if size > limits::MAX_DOC_BYTES {
        return Err(AppError::Limit("PDF too large to parse".into()));
    }
    let mut head = [0u8; 16];
    {
        use std::io::Read;
        let _ = std::fs::File::open(path)?.read(&mut head)?;
    }
    if let Some(v) = std::str::from_utf8(&head).ok().and_then(|h| h.strip_prefix("%PDF-")).map(|v| v.chars().take(3).collect::<String>()) {
        m.put_str("pdf_version", &v);
        m.put_raw("pdf.header_version", v);
    }
    let doc = lopdf::Document::load(path).map_err(|e| AppError::Parse(format!("PDF structure: {e}")))?;
    if doc.trailer.get(b"Encrypt").is_ok() {
        m.status = "partial".into();
        m.put("encrypted", Value::Bool(true));
        m.warnings.push("The PDF is encrypted; some metadata may be unreadable. No attempt is made to bypass encryption.".into());
    }
    m.put("page_count", Value::from(doc.get_pages().len() as u64));
    let info = doc.trailer.get(b"Info").ok().and_then(|o| match o {
        lopdf::Object::Reference(r) => doc.get_dictionary(*r).ok(),
        lopdf::Object::Dictionary(d) => Some(d),
        _ => None,
    });
    match info {
        Some(d) => {
            for (k, v) in d.iter() {
                let key = String::from_utf8_lossy(k).to_string();
                let val = pdf_string(v).unwrap_or_else(|| format!("{v:?}").chars().take(200).collect());
                m.put_raw(&format!("pdf.info.{key}"), val.clone());
                match key.as_str() {
                    "Title" => m.put_str("title", &val),
                    "Author" => m.put_str("author", &val),
                    "Subject" => m.put_str("subject", &val),
                    "Keywords" => m.put_str("keywords", &val),
                    "Creator" => m.put_str("creator_application", &val),
                    "Producer" => m.put_str("software", &val),
                    "CreationDate" => {
                        m.put_str("created", &val);
                        let ts = parse_pdf_date(&val);
                        m.ts("PDF CreationDate", "created", ts);
                    }
                    "ModDate" => {
                        m.put_str("modified", &val);
                        let ts = parse_pdf_date(&val);
                        m.ts("PDF ModDate", "modified", ts);
                    }
                    _ => {}
                }
            }
        }
        None => {
            m.status = "partial".into();
            m.warnings.push("No document information dictionary present.".into());
        }
    }
    // XMP packets exist in many PDFs; report presence (not parsed in v0.1).
    if let Ok(cat) = doc.catalog() {
        if cat.get(b"Metadata").is_ok() {
            m.put("xmp_metadata_present", Value::Bool(true));
        }
    }
    Ok(m)
}

// ---- OOXML (docx/xlsx/pptx) -------------------------------------------------

/// Extract simple `prefix:tag` text elements from a small XML part.
pub fn xml_simple_fields(xml: &str) -> Vec<(String, String)> {
    use quick_xml::events::Event;
    // Text and entity references (`&amp;`) arrive as separate events, so the
    // value is accumulated per element and trimmed once at its end tag.
    let mut r = quick_xml::Reader::from_str(xml);
    let mut out = Vec::new();
    let mut stack: Vec<String> = Vec::new();
    let mut cur = String::new();
    let mut guard = 0usize;
    loop {
        guard += 1;
        if guard > 200_000 {
            break;
        }
        match r.read_event() {
            Ok(Event::Start(e)) => {
                stack.push(e.name().as_ref().to_string());
                cur.clear();
            }
            Ok(Event::End(_)) => {
                if stack.len() == 2 {
                    let v = cur.trim();
                    if !v.is_empty() {
                        out.push((stack[1].clone(), v.to_string()));
                    }
                }
                cur.clear();
                stack.pop();
            }
            Ok(Event::Text(t)) if stack.len() == 2 => cur.push_str(&t.xml10_content()),
            Ok(Event::GeneralRef(g)) if stack.len() == 2 => {
                if let Some(s) = crate::util::xml_entity_text(&g) {
                    cur.push_str(&s);
                }
            }
            Ok(Event::Eof) | Err(_) => break,
            _ => {}
        }
    }
    out
}

fn ooxml_meta(path: &Path, ext: &str) -> AppResult<MetadataResult> {
    let fmt = match ext {
        "docx" => "Word document (OOXML)",
        "xlsx" => "Excel workbook (OOXML)",
        "pptx" => "PowerPoint presentation (OOXML)",
        _ => "Office Open XML",
    };
    let mut m = MetadataResult::new("ooxml", fmt);
    let mut z = SafeZip::new(std::fs::File::open(path)?)?;
    if let Some(core) = z.read_string("docProps/core.xml", 2 * 1024 * 1024)? {
        for (k, v) in xml_simple_fields(&core) {
            m.put_raw(&format!("core.{k}"), v.clone());
            match k.as_str() {
                "dc:title" => m.put_str("title", &v),
                "dc:creator" => m.put_str("author", &v),
                "cp:lastModifiedBy" => m.put_str("last_modified_by", &v),
                "dc:subject" => m.put_str("subject", &v),
                "cp:keywords" => m.put_str("keywords", &v),
                "dc:description" => m.put_str("description", &v),
                "cp:revision" => m.put_str("revision", &v),
                "dcterms:created" => {
                    m.put_str("created", &v);
                    let ts = timefmt::parse_any(&v, TzSpec::utc(), false);
                    m.ts("OOXML dcterms:created", "created", ts);
                }
                "dcterms:modified" => {
                    m.put_str("modified", &v);
                    let ts = timefmt::parse_any(&v, TzSpec::utc(), false);
                    m.ts("OOXML dcterms:modified", "modified", ts);
                }
                "cp:lastPrinted" => {
                    let ts = timefmt::parse_any(&v, TzSpec::utc(), false);
                    m.ts("OOXML cp:lastPrinted", "other", ts);
                }
                _ => {}
            }
        }
    } else {
        m.status = "partial".into();
        m.warnings.push("docProps/core.xml not present.".into());
    }
    if let Some(app) = z.read_string("docProps/app.xml", 2 * 1024 * 1024)? {
        for (k, v) in xml_simple_fields(&app) {
            m.put_raw(&format!("app.{k}"), v.clone());
            match k.as_str() {
                "Application" => m.put_str("software", &v),
                "AppVersion" => m.put_str("software_version", &v),
                "Company" => m.put_str("company", &v),
                "Pages" => m.put_str("page_count", &v),
                "Words" => m.put_str("word_count", &v),
                "TotalTime" => m.put_str("total_edit_minutes", &v),
                _ => {}
            }
        }
    }
    Ok(m)
}

// ---- Audio / video ---------------------------------------------------------

fn media_meta(path: &Path, mime: &str) -> AppResult<MetadataResult> {
    use lofty::file::{AudioFile, TaggedFileExt};
    let mut m = MetadataResult::new("media", mime);
    let mut opts = lofty::config::ParseOptions::new();
    let opts = opts.read_cover_art(false).max_junk_bytes(1024 * 1024);
    let tagged = lofty::probe::Probe::open(path)
        .map_err(|e| AppError::Parse(format!("media: {e}")))?
        .options(opts)
        .read()
        .map_err(|e| AppError::Parse(format!("media: {e}")))?;
    let p = tagged.properties();
    let secs = p.duration().as_secs_f64();
    if secs > 0.0 {
        m.put("duration_seconds", Value::from((secs * 1000.0).round() / 1000.0));
    }
    if let Some(b) = p.overall_bitrate() {
        m.put("bitrate_kbps", Value::from(b));
    }
    if let Some(s) = p.sample_rate() {
        m.put("sample_rate_hz", Value::from(s));
    }
    if let Some(c) = p.channels() {
        m.put("channels", Value::from(c));
    }
    m.put_str("container", &format!("{:?}", tagged.file_type()));
    for tag in tagged.tags() {
        for item in tag.items() {
            let key = format!("{:?}.{:?}", tag.tag_type(), item.key());
            let val = match item.value() {
                lofty::tag::ItemValue::Text(t) | lofty::tag::ItemValue::Locator(t) => t.clone(),
                lofty::tag::ItemValue::Binary(b) => format!("<{} bytes binary>", b.len()),
            };
            m.put_raw(&key, val.clone());
            match item.key() {
                lofty::tag::ItemKey::TrackTitle => m.put_str("title", &val),
                lofty::tag::ItemKey::TrackArtist => m.put_str("author", &val),
                lofty::tag::ItemKey::EncoderSoftware | lofty::tag::ItemKey::EncoderSettings => m.put_str("software", &val),
                lofty::tag::ItemKey::RecordingDate => {
                    m.put_str("created", &val);
                    let ts = timefmt::parse_any(&val, TzSpec::utc(), false);
                    m.ts("Tag RecordingDate", "created", ts);
                }
                _ => {}
            }
        }
    }
    if tagged.tags().is_empty() {
        m.warnings.push("No embedded tags present.".into());
    }
    Ok(m)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn xml_fields_keep_entities_and_spaces() {
        let xml = r#"<cp:coreProperties xmlns:cp="x" xmlns:dc="y"><dc:creator>A &amp; B &#38; C &#x26; D</dc:creator><dc:title>  Q&lt;3  </dc:title><dc:subject><b>nested</b></dc:subject></cp:coreProperties>"#;
        let f = xml_simple_fields(xml);
        assert_eq!(f, vec![("dc:creator".to_string(), "A & B & C & D".to_string()), ("dc:title".to_string(), "Q<3".to_string())]);
    }

    #[test]
    fn pdf_dates() {
        let a = parse_pdf_date("D:20230115143000+05'30'");
        assert_eq!(a.utc.as_deref(), Some("2023-01-15T09:00:00.000Z"));
        assert_eq!(a.quality, "exact");
        let b = parse_pdf_date("D:20230115143000Z");
        assert_eq!(b.utc.as_deref(), Some("2023-01-15T14:30:00.000Z"));
        let c = parse_pdf_date("D:20230115143000");
        assert_eq!(c.quality, "uncertain");
        assert_eq!(parse_pdf_date("garbage").quality, "missing");
    }

    #[test]
    fn xml_fields() {
        let x = r#"<?xml version="1.0"?><cp:coreProperties xmlns:cp="a" xmlns:dc="b"><dc:creator>Synthetic Author</dc:creator><dc:title>T &amp; Q</dc:title></cp:coreProperties>"#;
        let f = xml_simple_fields(x);
        assert!(f.contains(&("dc:creator".into(), "Synthetic Author".into())));
        assert!(f.contains(&("dc:title".into(), "T & Q".into())));
    }

    #[test]
    fn unsupported_and_malformed_are_reported_not_fabricated() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("x.bin");
        std::fs::write(&p, b"\x00\x01garbage").unwrap();
        let m = extract(&p, "application/octet-stream", "bin", TzSpec::utc());
        assert_eq!(m.status, "unsupported");
        assert!(m.interpreted.get("author").is_none());
        let p2 = dir.path().join("bad.jpg");
        std::fs::write(&p2, b"\xff\xd8\xff\xe1\x00\x10Exif\x00\x00garbage-garbage").unwrap();
        let m2 = extract(&p2, "image/jpeg", "jpg", TzSpec::utc());
        assert!(m2.status == "partial" || m2.status == "error");
        assert!(m2.interpreted.get("camera_model").is_none());
        let p3 = dir.path().join("bad.pdf");
        std::fs::write(&p3, b"%PDF-1.7\nnot really").unwrap();
        assert_eq!(extract(&p3, "application/pdf", "pdf", TzSpec::utc()).status, "error");
    }
}
