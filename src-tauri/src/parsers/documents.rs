//! Document analysis without executing active content. Macros, PDF
//! JavaScript, embedded objects and external references are detected and
//! reported; nothing is run, rendered or fetched.

use crate::core::ioc::{self, Observables};
use crate::error::{AppError, AppResult};
use crate::parsers::zipsafe::SafeZip;
use crate::security::limits;
use regex::Regex;
use serde::Serialize;
use std::path::Path;
use std::sync::LazyLock;

#[derive(Debug, Clone, Serialize, Default)]
pub struct ActiveContent {
    pub indicator: String,
    pub count: usize,
    pub explanation: String,
}

#[derive(Debug, Clone, Serialize, Default)]
pub struct DocAnalysis {
    pub doc_type: String,
    pub page_count: Option<i64>,
    pub word_count: i64,
    pub char_count: i64,
    pub line_count: i64,
    pub hyperlinks: Vec<String>,
    pub embedded_files: Vec<String>,
    pub active_content: Vec<ActiveContent>,
    pub structure: serde_json::Value,
    pub warnings: Vec<String>,
    pub text_truncated: bool,
    pub observables: Observables,
    #[serde(skip)]
    pub text: String,
}

fn add_active(a: &mut DocAnalysis, ind: &str, count: usize, why: &str) {
    if count > 0 {
        a.active_content.push(ActiveContent { indicator: ind.into(), count, explanation: why.into() });
    }
}

fn finish(mut a: DocAnalysis) -> DocAnalysis {
    if a.text.chars().count() > limits::MAX_DOC_TEXT_CHARS {
        a.text = a.text.chars().take(limits::MAX_DOC_TEXT_CHARS).collect();
        a.text_truncated = true;
    }
    a.text = crate::util::clean_text(&a.text, limits::MAX_DOC_TEXT_CHARS);
    a.word_count = a.text.split_whitespace().count() as i64;
    a.char_count = a.text.chars().count() as i64;
    a.line_count = a.text.lines().count() as i64;
    let mut obs = ioc::extract_observables(&a.text);
    for l in &a.hyperlinks {
        if let Some(u) = ioc::normalize_url(l) {
            if let Some(h) = ioc::url_host(&u) {
                if h.parse::<std::net::IpAddr>().is_err() && !obs.domains.contains(&h) {
                    obs.domains.push(h);
                }
            }
            if !obs.urls.contains(&u) {
                obs.urls.push(u);
            }
        }
    }
    a.hyperlinks.sort();
    a.hyperlinks.dedup();
    a.hyperlinks.truncate(5000);
    a.observables = obs;
    a
}

pub fn analyze(path: &Path, mime: &str, ext: &str) -> AppResult<DocAnalysis> {
    let size = std::fs::metadata(path)?.len();
    if size > limits::MAX_DOC_BYTES {
        return Err(AppError::Limit(format!("document is {size} bytes; the analysis limit is {} bytes", limits::MAX_DOC_BYTES)));
    }
    let ext = ext.to_lowercase();
    let p = path.to_path_buf();
    let m = mime.to_string();
    let r = crate::util::contain_panic(move || -> AppResult<DocAnalysis> {
        Ok(finish(match (m.as_str(), ext.as_str()) {
            ("application/pdf", _) | (_, "pdf") => pdf(&p)?,
            (_, "docx" | "docm" | "dotx" | "dotm") => docx(&p, &ext)?,
            (_, "xlsx" | "xlsm" | "xltx" | "xltm") => xlsx(&p, &ext)?,
            (_, "csv" | "tsv") => csv_doc(&p, &ext)?,
            (_, "json" | "jsonl" | "ndjson") => json_doc(&p)?,
            (m, _) if m.starts_with("text/") || m == "application/json" => text_doc(&p, "text")?,
            (_, "txt" | "log" | "md" | "xml") => text_doc(&p, "text")?,
            ("application/msword", _) | (_, "doc" | "xls" | "ppt") => ole_doc(&p)?,
            _ => return Err(AppError::Invalid(format!("unsupported document type '{m}' (.{ext})"))),
        }))
    });
    match r {
        Ok(res) => res,
        Err(_) => Err(AppError::Parse("the document parser rejected this file as malformed".into())),
    }
}

static PDF_URI: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"/URI\s*\(([^)]{1,2000})\)").expect("valid"));

fn count_token(hay: &[u8], tok: &[u8]) -> usize {
    // Count name tokens like /JavaScript followed by a delimiter (not a longer name).
    let mut n = 0;
    let mut i = 0;
    while i + tok.len() <= hay.len() {
        if &hay[i..i + tok.len()] == tok {
            let next = hay.get(i + tok.len()).copied().unwrap_or(b' ');
            if !(next.is_ascii_alphanumeric()) {
                n += 1;
            }
            i += tok.len();
        } else {
            i += 1;
        }
    }
    n
}

fn pdf(path: &Path) -> AppResult<DocAnalysis> {
    let mut a = DocAnalysis { doc_type: "pdf".into(), ..Default::default() };
    let raw = std::fs::read(path)?;
    // Raw-token scan catches indicators even when the object graph is damaged.
    // (Names inside compressed object streams are not visible to this scan; the
    // object walk below covers those.)
    for (tok, why) in [
        (&b"/JavaScript"[..], "PDF contains JavaScript actions (not executed)"),
        (b"/JS", "PDF contains JavaScript code entries (not executed)"),
        (b"/OpenAction", "Action runs automatically when the document opens"),
        (b"/AA", "Additional (event-triggered) actions"),
        (b"/Launch", "Launch action can start external programs"),
        (b"/EmbeddedFile", "Embedded file streams"),
        (b"/RichMedia", "Embedded rich media (Flash/video)"),
        (b"/XFA", "XFA forms (scriptable)"),
        (b"/AcroForm", "Interactive form"),
        (b"/SubmitForm", "Form submission to an external target"),
        (b"/ImportData", "Data import action"),
        (b"/GoToR", "Link to a remote document"),
    ] {
        add_active(&mut a, &String::from_utf8_lossy(tok), count_token(&raw, tok), why);
    }
    for c in PDF_URI.captures_iter(&String::from_utf8_lossy(&raw)) {
        a.hyperlinks.push(crate::util::clean_line(&c[1].replace("\\)", ")").replace("\\(", "("), 2000));
    }
    match lopdf::Document::load_mem(&raw) {
        Ok(doc) => {
            let pages = doc.get_pages();
            a.page_count = Some(pages.len() as i64);
            if doc.trailer.get(b"Encrypt").is_ok() {
                a.warnings.push("Encrypted PDF: text may be unavailable. No attempt is made to bypass encryption.".into());
            }
            // Object walk for embedded file names and link URIs inside object streams.
            for obj in doc.objects.values() {
                if let Ok(d) = obj.as_dict() {
                    if d.get(b"Type").and_then(|t| t.as_name()).ok() == Some(b"Filespec") {
                        for key in [&b"UF"[..], b"F"] {
                            if let Ok(s) = d.get(key).and_then(|v| v.as_str()) {
                                a.embedded_files.push(crate::util::clean_line(&String::from_utf8_lossy(s), 500));
                                break;
                            }
                        }
                    }
                    if let Ok(uri) = d.get(b"URI").and_then(|v| v.as_str()) {
                        a.hyperlinks.push(crate::util::clean_line(&String::from_utf8_lossy(uri), 2000));
                    }
                    if d.get(b"JS").is_ok() && !a.active_content.iter().any(|x| x.indicator == "/JS") {
                        add_active(&mut a, "/JS", 1, "PDF contains JavaScript code entries (not executed)");
                    }
                }
            }
            let mut text = String::new();
            let mut failed = 0;
            for (n, _) in pages.iter().take(5000) {
                match doc.extract_text(&[*n]) {
                    Ok(t) => {
                        text.push_str(&t);
                        text.push('\n');
                    }
                    Err(_) => failed += 1,
                }
                if text.len() > limits::MAX_DOC_TEXT_CHARS * 2 {
                    a.text_truncated = true;
                    break;
                }
            }
            if failed > 0 {
                a.warnings.push(format!("Text could not be extracted from {failed} page(s) (scanned images or unsupported fonts). OCR is not performed."));
            }
            a.text = text;
        }
        Err(e) => a.warnings.push(format!("PDF object structure could not be parsed ({e}); only raw indicators are reported.")),
    }
    a.embedded_files.sort();
    a.embedded_files.dedup();
    Ok(a)
}

/// Pull text out of OOXML `<w:t>` / `<t>` runs, with paragraph breaks.
fn ooxml_text(xml: &str, text_tags: &[&str], para_tags: &[&str]) -> String {
    use quick_xml::events::Event;
    let mut r = quick_xml::Reader::from_str(xml);
    let mut out = String::new();
    let mut in_t = false;
    let mut guard = 0usize;
    loop {
        guard += 1;
        if guard > 20_000_000 {
            break;
        }
        match r.read_event() {
            Ok(Event::Start(e)) => {
                if text_tags.contains(&e.name().as_ref()) {
                    in_t = true;
                }
            }
            Ok(Event::End(e)) => {
                let n = e.name();
                if text_tags.contains(&n.as_ref()) {
                    in_t = false;
                }
                if para_tags.contains(&n.as_ref()) {
                    out.push('\n');
                }
            }
            Ok(Event::Empty(e)) => {
                if e.name().as_ref() == "w:tab" {
                    out.push('\t');
                } else if e.name().as_ref() == "w:br" {
                    out.push('\n');
                }
            }
            Ok(Event::Text(t)) if in_t => out.push_str(&t.xml10_content()),
            Ok(Event::GeneralRef(g)) if in_t => {
                if let Some(s) = crate::util::xml_entity_text(&g) {
                    out.push_str(&s);
                }
            }
            Ok(Event::Eof) | Err(_) => break,
            _ => {}
        }
        if out.len() > limits::MAX_DOC_TEXT_CHARS * 2 {
            break;
        }
    }
    out
}

static REL_RE: LazyLock<Regex> = LazyLock::new(|| Regex::new(r#"<Relationship\b([^>]*)/?>"#).expect("valid"));
static ATTR_RE: LazyLock<Regex> = LazyLock::new(|| Regex::new(r#"(\w+)="([^"]*)""#).expect("valid"));

struct Rel {
    rtype: String,
    target: String,
    external: bool,
}

fn parse_rels(xml: &str) -> Vec<Rel> {
    REL_RE
        .captures_iter(xml)
        .map(|c| {
            let mut rel = Rel { rtype: String::new(), target: String::new(), external: false };
            for a in ATTR_RE.captures_iter(&c[1]) {
                match a.get(1).map_or("", |m| m.as_str()) {
                    "Type" => rel.rtype = a[2].rsplit('/').next().unwrap_or("").to_string(),
                    "Target" => rel.target = a[2].replace("&amp;", "&"),
                    "TargetMode" => rel.external = &a[2] == "External",
                    _ => {}
                }
            }
            rel
        })
        .collect()
}

fn ooxml_common(z: &mut SafeZip<std::fs::File>, a: &mut DocAnalysis, ext: &str, rels_paths: &[String]) -> AppResult<()> {
    let entries = z.entries()?;
    let names: Vec<String> = entries.iter().map(|e| e.name.clone()).collect();
    let vba = names.iter().filter(|n| n.to_lowercase().ends_with("vbaproject.bin")).count();
    add_active(a, "VBA macro project", vba, "Document contains a VBA macro project (not executed)");
    if ext.ends_with('m') && vba == 0 {
        a.warnings.push("Macro-enabled file extension but no VBA project found.".into());
    }
    let ole: Vec<String> = names.iter().filter(|n| n.contains("/embeddings/")).cloned().collect();
    add_active(a, "Embedded OLE objects", ole.len(), "Embedded objects can contain executable content");
    a.embedded_files.extend(ole);
    add_active(a, "ActiveX controls", names.iter().filter(|n| n.contains("/activeX/") && n.ends_with(".xml")).count(), "ActiveX controls (not loaded)");
    if let Some(ct) = z.read_string("[Content_Types].xml", 4 * 1024 * 1024)? {
        if ct.contains("macroEnabled") {
            add_active(a, "Macro-enabled content type", 1, "Package declares a macro-enabled main part");
        }
    }
    let mut external_template = 0;
    let mut ext_links = 0;
    for rp in rels_paths {
        if let Some(x) = z.read_string(rp, 4 * 1024 * 1024)? {
            for r in parse_rels(&x) {
                if r.external {
                    match r.rtype.as_str() {
                        "hyperlink" => a.hyperlinks.push(crate::util::clean_line(&r.target, 2000)),
                        "attachedTemplate" => {
                            external_template += 1;
                            a.hyperlinks.push(crate::util::clean_line(&r.target, 2000));
                        }
                        "oleObject" | "frame" | "subDocument" | "externalLinkPath" | "image" => {
                            ext_links += 1;
                            a.hyperlinks.push(crate::util::clean_line(&r.target, 2000));
                        }
                        _ => {}
                    }
                }
            }
        }
    }
    add_active(a, "Remote template reference", external_template, "Document loads a template from an external location when opened (remote template injection technique) — not fetched");
    add_active(a, "External object/link references", ext_links, "External resources referenced by the document — not fetched");
    a.structure = serde_json::json!({ "parts": entries.len(), "part_names": names.iter().take(300).collect::<Vec<_>>() });
    Ok(())
}

fn docx(path: &Path, ext: &str) -> AppResult<DocAnalysis> {
    let mut a = DocAnalysis { doc_type: "docx".into(), ..Default::default() };
    let mut z = SafeZip::new(std::fs::File::open(path)?)?;
    let doc = z.read_string("word/document.xml", 200 * 1024 * 1024)?.ok_or_else(|| AppError::Parse("not a Word document (word/document.xml missing)".into()))?;
    let mut text = ooxml_text(&doc, &["w:t"], &["w:p"]);
    for part in ["word/footnotes.xml", "word/endnotes.xml", "word/comments.xml"] {
        if let Some(x) = z.read_string(part, 50 * 1024 * 1024)? {
            text.push_str(&ooxml_text(&x, &["w:t"], &["w:p"]));
        }
    }
    a.text = text;
    if let Some(app) = z.read_string("docProps/app.xml", 1024 * 1024)? {
        a.page_count = crate::forensics::metadata::xml_simple_fields(&app).into_iter().find(|(k, _)| k == "Pages").and_then(|(_, v)| v.parse().ok());
    }
    ooxml_common(&mut z, &mut a, ext, &["word/_rels/document.xml.rels".into(), "word/_rels/settings.xml.rels".into()])?;
    Ok(a)
}

fn xlsx(path: &Path, ext: &str) -> AppResult<DocAnalysis> {
    let mut a = DocAnalysis { doc_type: "xlsx".into(), ..Default::default() };
    let mut z = SafeZip::new(std::fs::File::open(path)?)?;
    let wb = z.read_string("xl/workbook.xml", 20 * 1024 * 1024)?.ok_or_else(|| AppError::Parse("not an Excel workbook (xl/workbook.xml missing)".into()))?;
    let sheet_re = Regex::new(r#"<sheet\b[^>]*\bname="([^"]*)""#).expect("valid");
    let sheets: Vec<String> = sheet_re.captures_iter(&wb).map(|c| c[1].replace("&amp;", "&")).collect();
    let mut text = String::new();
    if let Some(ss) = z.read_string("xl/sharedStrings.xml", 200 * 1024 * 1024)? {
        text.push_str(&ooxml_text(&ss, &["t"], &["si"]));
    }
    let names: Vec<String> = z.entries()?.into_iter().map(|e| e.name).filter(|n| n.starts_with("xl/worksheets/sheet") && n.ends_with(".xml")).collect();
    let mut rels = vec!["xl/_rels/workbook.xml.rels".to_string()];
    let formula_count_re = Regex::new(r"<f[ >]").expect("valid");
    let mut formulas = 0;
    for n in names.iter().take(500) {
        if let Some(x) = z.read_string(n, 100 * 1024 * 1024)? {
            text.push_str(&ooxml_text(&x, &["t"], &["row"]));
            formulas += formula_count_re.find_iter(&x).count();
        }
        rels.push(format!("xl/worksheets/_rels/{}.rels", n.rsplit('/').next().unwrap_or("")));
    }
    let ext_links = z.entries()?.into_iter().filter(|e| e.name.starts_with("xl/externalLinks/") && e.name.ends_with(".xml")).count();
    add_active(&mut a, "External workbook links", ext_links, "Workbook references other workbooks (not opened)");
    for i in 1..=ext_links.min(100) {
        rels.push(format!("xl/externalLinks/_rels/externalLink{i}.xml.rels"));
    }
    a.text = text;
    a.page_count = None;
    ooxml_common(&mut z, &mut a, ext, &rels)?;
    if let serde_json::Value::Object(m) = &mut a.structure {
        m.insert("sheets".into(), serde_json::json!(sheets));
        m.insert("formula_cells".into(), serde_json::json!(formulas));
    }
    if wb.contains("<definedName") && wb.to_lowercase().contains("auto_open") {
        add_active(&mut a, "Auto_Open defined name", 1, "Excel 4.0 (XLM) auto-run name present");
    }
    Ok(a)
}

fn read_text_bounded(path: &Path) -> AppResult<(String, bool)> {
    use std::io::Read;
    let f = std::fs::File::open(path)?;
    let mut buf = Vec::new();
    f.take(limits::MAX_DOC_TEXT_CHARS as u64 * 2 + 1).read_to_end(&mut buf)?;
    let truncated = buf.len() as u64 > limits::MAX_DOC_TEXT_CHARS as u64 * 2;
    let buf = if let Some(b) = buf.strip_prefix(&[0xef, 0xbb, 0xbf]) { b.to_vec() } else { buf };
    // UTF-16 with BOM.
    let text = if buf.starts_with(&[0xff, 0xfe]) || buf.starts_with(&[0xfe, 0xff]) {
        let be = buf[0] == 0xfe;
        let u: Vec<u16> = buf[2..].chunks(2).filter(|c| c.len() == 2).map(|c| if be { u16::from_be_bytes([c[0], c[1]]) } else { u16::from_le_bytes([c[0], c[1]]) }).collect();
        String::from_utf16_lossy(&u)
    } else {
        String::from_utf8_lossy(&buf).into_owned()
    };
    Ok((text, truncated))
}

fn text_doc(path: &Path, kind: &str) -> AppResult<DocAnalysis> {
    let (text, truncated) = read_text_bounded(path)?;
    let mut a = DocAnalysis { doc_type: kind.into(), text, text_truncated: truncated, ..Default::default() };
    a.hyperlinks = ioc::extract_observables(&a.text).urls;
    Ok(a)
}

fn csv_doc(path: &Path, ext: &str) -> AppResult<DocAnalysis> {
    let mut a = text_doc(path, "csv")?;
    let delim = if ext == "tsv" { b'\t' } else { b',' };
    let mut rdr = csv::ReaderBuilder::new().delimiter(delim).flexible(true).has_headers(false).from_reader(a.text.as_bytes());
    let (mut rows, mut max_cols, mut bad) = (0usize, 0usize, 0usize);
    let mut header: Vec<String> = Vec::new();
    for rec in rdr.records() {
        match rec {
            Ok(r) => {
                if rows == 0 {
                    header = r.iter().take(200).map(|s| crate::util::clean_line(s, 200)).collect();
                }
                rows += 1;
                max_cols = max_cols.max(r.len());
            }
            Err(_) => bad += 1,
        }
    }
    let formula_cells = a.text.lines().flat_map(|l| l.split(delim as char)).filter(|c| c.trim_start_matches('"').starts_with(['=', '+', '@']) ).count();
    add_active(&mut a, "Spreadsheet formula-like cells", formula_cells, "Cells starting with =, + or @ are executed as formulas if opened in a spreadsheet (CSV injection)");
    a.structure = serde_json::json!({ "rows": rows, "max_columns": max_cols, "malformed_rows": bad, "header": header });
    Ok(a)
}

fn json_doc(path: &Path) -> AppResult<DocAnalysis> {
    let mut a = text_doc(path, "json")?;
    let structure = match serde_json::from_str::<serde_json::Value>(&a.text) {
        Ok(v) => {
            let (kind, len) = match &v {
                serde_json::Value::Array(x) => ("array", x.len()),
                serde_json::Value::Object(o) => ("object", o.len()),
                _ => ("scalar", 1),
            };
            let keys: Vec<String> = match &v {
                serde_json::Value::Object(o) => o.keys().take(100).cloned().collect(),
                serde_json::Value::Array(x) => x.first().and_then(|f| f.as_object()).map(|o| o.keys().take(100).cloned().collect()).unwrap_or_default(),
                _ => vec![],
            };
            serde_json::json!({ "valid_json": true, "top_level": kind, "length": len, "keys": keys })
        }
        Err(e) => {
            let lines_ok = a.text.lines().filter(|l| !l.trim().is_empty()).all(|l| serde_json::from_str::<serde_json::Value>(l).is_ok());
            if lines_ok {
                serde_json::json!({ "valid_json": true, "top_level": "json_lines", "length": a.text.lines().filter(|l| !l.trim().is_empty()).count() })
            } else {
                a.warnings.push(format!("Not valid JSON: {e}"));
                serde_json::json!({ "valid_json": false })
            }
        }
    };
    a.structure = structure;
    Ok(a)
}

/// Legacy OLE2 (.doc/.xls/.ppt): report container presence and macro markers only.
fn ole_doc(path: &Path) -> AppResult<DocAnalysis> {
    let raw = std::fs::read(path)?;
    let mut a = DocAnalysis { doc_type: "ole2".into(), ..Default::default() };
    if !raw.starts_with(&[0xd0, 0xcf, 0x11, 0xe0, 0xa1, 0xb1, 0x1a, 0xe1]) {
        return Err(AppError::Parse("not an OLE2 compound document".into()));
    }
    let utf16 = |s: &str| s.encode_utf16().flat_map(|u| u.to_le_bytes()).collect::<Vec<u8>>();
    let has = |n: &[u8]| raw.windows(n.len()).any(|w| w == n);
    add_active(&mut a, "VBA macro storage", usize::from(has(&utf16("_VBA_PROJECT")) || has(&utf16("VBA"))), "Legacy document contains VBA macro storage (not executed)");
    a.warnings.push("Legacy binary Office format: text extraction is not supported in v0.1; only macro indicators are reported.".into());
    Ok(a)
}

#[derive(Debug, Serialize)]
pub struct KeywordHit {
    pub line: usize,
    pub snippet: String,
}

/// Case-insensitive keyword search over stored document text.
pub fn keyword_search(text: &str, keyword: &str, max: usize) -> Vec<KeywordHit> {
    let k = keyword.trim().to_lowercase();
    if k.is_empty() {
        return vec![];
    }
    let mut out = Vec::new();
    for (i, line) in text.lines().enumerate() {
        let l = line.to_lowercase();
        if let Some(pos) = l.find(&k) {
            let chars: Vec<char> = line.chars().collect();
            let cpos = l[..pos].chars().count();
            let start = cpos.saturating_sub(80);
            let end = (cpos + k.chars().count() + 80).min(chars.len());
            out.push(KeywordHit { line: i + 1, snippet: chars[start..end].iter().collect() });
            if out.len() >= max {
                break;
            }
        }
    }
    out
}

#[derive(Debug, Serialize)]
pub struct Comparison {
    pub word_jaccard: f64,
    pub lines_a: usize,
    pub lines_b: usize,
    pub common_lines: usize,
    pub only_in_a: Vec<String>,
    pub only_in_b: Vec<String>,
}

pub fn compare(a: &str, b: &str) -> Comparison {
    use std::collections::HashSet;
    let wa: HashSet<String> = a.split_whitespace().map(|w| w.to_lowercase()).collect();
    let wb: HashSet<String> = b.split_whitespace().map(|w| w.to_lowercase()).collect();
    let inter = wa.intersection(&wb).count() as f64;
    let uni = wa.union(&wb).count() as f64;
    let la: Vec<&str> = a.lines().map(str::trim).filter(|l| !l.is_empty()).collect();
    let lb: Vec<&str> = b.lines().map(str::trim).filter(|l| !l.is_empty()).collect();
    let sa: HashSet<&str> = la.iter().copied().collect();
    let sb: HashSet<&str> = lb.iter().copied().collect();
    Comparison {
        word_jaccard: if uni == 0.0 { 1.0 } else { (inter / uni * 1000.0).round() / 1000.0 },
        lines_a: la.len(),
        lines_b: lb.len(),
        common_lines: sa.intersection(&sb).count(),
        only_in_a: la.iter().filter(|l| !sb.contains(*l)).take(200).map(|s| s.to_string()).collect(),
        only_in_b: lb.iter().filter(|l| !sa.contains(*l)).take(200).map(|s| s.to_string()).collect(),
    }
}

#[cfg(test)]
pub mod tests {
    use super::*;
    use std::io::Write;

    #[test]
    fn ooxml_text_resolves_entities_without_dropping_spaces() {
        let xml = r#"<w:document><w:body><w:p><w:r><w:t>Pay R&amp;D &#8364;5 now</w:t></w:r></w:p><w:p><w:r><w:t>x&lt;y</w:t><w:tab/><w:t>z &undefined; end</w:t></w:r></w:p></w:body></w:document>"#;
        assert_eq!(ooxml_text(xml, &["w:t"], &["w:p"]), "Pay R&D \u{20ac}5 now\nx<y\tz  end\n");
    }

    pub fn make_docx(dir: &Path, macro_: bool) -> std::path::PathBuf {
        let p = dir.join(if macro_ { "m.docm" } else { "d.docx" });
        let mut w = zip::ZipWriter::new(std::fs::File::create(&p).unwrap());
        let o = zip::write::SimpleFileOptions::default();
        w.start_file("[Content_Types].xml", o).unwrap();
        w.write_all(b"<Types/>").unwrap();
        w.start_file("word/document.xml", o).unwrap();
        w.write_all(br#"<w:document><w:body><w:p><w:r><w:t>Synthetic invoice for ACME</w:t></w:r></w:p><w:p><w:r><w:t>Visit https://pay.example.test/x</w:t></w:r></w:p></w:body></w:document>"#).unwrap();
        w.start_file("word/_rels/settings.xml.rels", o).unwrap();
        w.write_all(br#"<Relationships><Relationship Id="r1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/attachedTemplate" Target="https://templates.example.test/t.dotm" TargetMode="External"/></Relationships>"#).unwrap();
        w.start_file("docProps/app.xml", o).unwrap();
        w.write_all(b"<Properties><Pages>1</Pages></Properties>").unwrap();
        if macro_ {
            w.start_file("word/vbaProject.bin", o).unwrap();
            w.write_all(b"\x00\x01fake").unwrap();
        }
        w.finish().unwrap();
        p
    }

    #[test]
    fn docx_text_links_and_active_content() {
        let d = tempfile::tempdir().unwrap();
        let p = make_docx(d.path(), true);
        let a = analyze(&p, "application/zip", "docm").unwrap();
        assert!(a.text.contains("Synthetic invoice for ACME"));
        assert_eq!(a.page_count, Some(1));
        assert!(a.active_content.iter().any(|x| x.indicator == "VBA macro project"));
        assert!(a.active_content.iter().any(|x| x.indicator == "Remote template reference"));
        assert!(a.hyperlinks.iter().any(|h| h.contains("templates.example.test")));
        assert!(a.observables.urls.iter().any(|u| u.contains("pay.example.test")));
        assert_eq!(a.word_count, 6);
    }

    #[test]
    fn csv_json_text_and_bad_inputs() {
        let d = tempfile::tempdir().unwrap();
        let c = d.path().join("a.csv");
        std::fs::write(&c, "name,val\nx,=CMD()\ny,2\n").unwrap();
        let a = analyze(&c, "text/csv", "csv").unwrap();
        assert_eq!(a.structure["rows"], 3);
        assert!(a.active_content.iter().any(|x| x.indicator.contains("formula")));
        let j = d.path().join("a.json");
        std::fs::write(&j, r#"[{"k":1},{"k":2}]"#).unwrap();
        assert_eq!(analyze(&j, "application/json", "json").unwrap().structure["length"], 2);
        let bad = d.path().join("bad.docx");
        std::fs::write(&bad, b"PK\x03\x04garbage").unwrap();
        assert!(analyze(&bad, "application/zip", "docx").is_err());
        let fakepdf = d.path().join("f.pdf");
        std::fs::write(&fakepdf, b"%PDF-1.4\n1 0 obj << /OpenAction 2 0 R /JS (app.alert(1)) >> endobj\n/URI (http://evil.example.test/)\n").unwrap();
        let a = analyze(&fakepdf, "application/pdf", "pdf").unwrap();
        assert!(a.active_content.iter().any(|x| x.indicator == "/OpenAction"));
        assert!(a.active_content.iter().any(|x| x.indicator == "/JS"));
        assert!(a.hyperlinks.iter().any(|h| h.contains("evil.example.test")));
        assert!(!a.warnings.is_empty());
    }

    #[test]
    fn search_and_compare() {
        let hits = keyword_search("alpha\nbeta GAMMA delta\n", "gamma", 10);
        assert_eq!(hits[0].line, 2);
        let c = compare("a b c\nline one\nshared", "a b d\nline two\nshared");
        assert_eq!(c.common_lines, 1);
        assert_eq!(c.only_in_a, vec!["a b c", "line one"]);
    }
}
