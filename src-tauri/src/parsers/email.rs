//! EML / raw header analysis.
//!
//! Headers are preserved verbatim. SPF/DKIM/DMARC values are reported as
//! *recorded by receiving servers* — TraceVault does not perform DNS lookups
//! and does not independently verify signatures. URLs are extracted as text
//! and never opened; remote images are never fetched; HTML is never rendered.

use crate::core::ioc::{self, Observables};
use crate::error::{AppError, AppResult};
use crate::forensics::hashing;
use crate::forensics::timefmt::{self, TzSpec};
use crate::security::limits;
use base64::Engine;
use regex::Regex;
use serde::Serialize;
use std::sync::LazyLock;

#[derive(Debug, Clone, Serialize)]
pub struct Header {
    pub name: String,
    pub value: String,
}

#[derive(Debug, Clone, Serialize, Default)]
pub struct Address {
    pub display: String,
    pub address: String,
    pub domain: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct Hop {
    pub index: usize,
    pub from_host: String,
    pub from_ip: String,
    pub by_host: String,
    pub with_proto: String,
    pub raw_date: String,
    pub utc: Option<String>,
    pub delay_seconds: Option<i64>,
    pub raw: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct AuthResult {
    pub method: String,
    pub result: String,
    pub detail: String,
    pub source_header: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct MimePart {
    pub path: String,
    pub content_type: String,
    pub charset: String,
    pub transfer_encoding: String,
    pub disposition: String,
    pub filename: String,
    pub size: usize,
    pub depth: usize,
}

#[derive(Debug, Clone, Serialize)]
pub struct Attachment {
    pub part_path: String,
    pub filename: String,
    pub declared_type: String,
    pub detected_type: String,
    pub size: usize,
    pub sha256: String,
    pub sha1: String,
    pub md5: String,
    pub warnings: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct UrlInfo {
    pub url: String,
    pub host: String,
    pub source: String,
    pub indicators: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct Warning {
    pub severity: String,
    pub message: String,
}

#[derive(Debug, Clone, Serialize, Default)]
pub struct EmailAnalysis {
    pub source_kind: String,
    pub headers: Vec<Header>,
    pub subject: String,
    pub from: Vec<Address>,
    pub to: Vec<Address>,
    pub cc: Vec<Address>,
    pub reply_to: Vec<Address>,
    pub return_path: String,
    pub sender: String,
    pub message_id: String,
    pub date_raw: String,
    pub date_utc: Option<String>,
    pub hops: Vec<Hop>,
    pub auth_results: Vec<AuthResult>,
    pub dkim_signatures: Vec<String>,
    pub mime_parts: Vec<MimePart>,
    pub attachments: Vec<Attachment>,
    pub urls: Vec<UrlInfo>,
    pub remote_images: usize,
    pub body_preview: String,
    pub warnings: Vec<Warning>,
    pub observables: Observables,
    pub notes: Vec<String>,
}

fn warn(a: &mut EmailAnalysis, sev: &str, msg: impl Into<String>) {
    a.warnings.push(Warning { severity: sev.into(), message: msg.into() });
}

/// Split raw message into unfolded headers and body bytes.
pub fn split_headers(raw: &[u8]) -> (Vec<Header>, &[u8]) {
    let (head_end, body_start) = find_blank_line(raw).unwrap_or((raw.len(), raw.len()));
    let head = String::from_utf8_lossy(&raw[..head_end]);
    let mut headers: Vec<Header> = Vec::new();
    for line in head.split('\n') {
        let line = line.trim_end_matches('\r');
        if line.is_empty() {
            continue;
        }
        if line.starts_with(' ') || line.starts_with('\t') {
            if let Some(h) = headers.last_mut() {
                if h.value.len() < 64 * 1024 {
                    h.value.push(' ');
                    h.value.push_str(line.trim());
                }
            }
            continue;
        }
        if let Some((n, v)) = line.split_once(':') {
            if headers.len() < 2000 && !n.contains(' ') {
                headers.push(Header { name: n.trim().to_string(), value: v.trim().to_string() });
            }
        }
    }
    (headers, &raw[body_start..])
}

fn find_blank_line(raw: &[u8]) -> Option<(usize, usize)> {
    let mut i = 0;
    while i + 1 < raw.len() {
        if raw[i] == b'\n' {
            if raw[i + 1] == b'\n' {
                return Some((i, i + 2));
            }
            if raw[i + 1] == b'\r' && raw.get(i + 2) == Some(&b'\n') {
                return Some((i, i + 3));
            }
        }
        i += 1;
    }
    None
}

static ENCODED_WORD: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"=\?([^?\s]+)\?([BbQq])\?([^?\s]*)\?=").expect("valid"));

fn decode_charset(bytes: &[u8], charset: &str) -> String {
    match charset.to_ascii_lowercase().as_str() {
        "iso-8859-1" | "latin1" | "windows-1252" | "cp1252" | "us-ascii" | "ascii" => bytes.iter().map(|&b| b as char).collect(),
        _ => String::from_utf8_lossy(bytes).into_owned(),
    }
}

/// Decode RFC 2047 encoded words in a header value.
pub fn decode_rfc2047(s: &str) -> String {
    let joined = Regex::new(r"\?=\s+=\?").expect("valid").replace_all(s, "?==?").to_string();
    ENCODED_WORD
        .replace_all(&joined, |c: &regex::Captures| {
            let charset = &c[1];
            let data = &c[3];
            let bytes = if c[2].eq_ignore_ascii_case("b") {
                base64::engine::general_purpose::STANDARD.decode(data).unwrap_or_default()
            } else {
                decode_qp(data.replace('_', " ").as_bytes())
            };
            decode_charset(&bytes, charset)
        })
        .to_string()
}

pub fn decode_qp(input: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(input.len());
    let mut i = 0;
    while i < input.len() {
        if input[i] == b'=' {
            if input.get(i + 1) == Some(&b'\r') && input.get(i + 2) == Some(&b'\n') {
                i += 3;
                continue;
            }
            if input.get(i + 1) == Some(&b'\n') {
                i += 2;
                continue;
            }
            if let (Some(a), Some(b)) = (input.get(i + 1), input.get(i + 2)) {
                if let Ok(v) = u8::from_str_radix(&format!("{}{}", *a as char, *b as char), 16) {
                    out.push(v);
                    i += 3;
                    continue;
                }
            }
        }
        out.push(input[i]);
        i += 1;
    }
    out
}

static BARE_ADDR: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"[A-Za-z0-9._%+'!#$&*=?^`{|}~-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,63}").expect("valid"));

/// Find the angle-bracketed address that is *not* inside a quoted display
/// name (the last such one). A display name like `"Bank <a@bank.example>"`
/// must not be mistaken for the real address that follows it.
fn angle_addr_outside_quotes(p: &str) -> Option<(usize, String)> {
    let mut inq = false;
    let mut esc = false;
    let mut found = None;
    let mut open: Option<usize> = None;
    for (i, ch) in p.char_indices() {
        if esc {
            esc = false;
            continue;
        }
        match ch {
            '\\' if inq => esc = true,
            '"' => inq = !inq,
            '<' if !inq => open = Some(i),
            '>' if !inq => {
                if let Some(o) = open.take() {
                    let inner = p[o + 1..i].trim();
                    if inner.contains('@') {
                        found = Some((o, inner.to_string()));
                    }
                }
            }
            _ => {}
        }
    }
    found
}

pub fn parse_addresses(v: &str) -> Vec<Address> {
    let v = decode_rfc2047(v);
    let mut out = Vec::new();
    // Split on commas not inside quotes.
    let mut parts = Vec::new();
    let mut cur = String::new();
    let mut inq = false;
    for ch in v.chars() {
        match ch {
            '"' => {
                inq = !inq;
                cur.push(ch);
            }
            ',' if !inq => {
                parts.push(std::mem::take(&mut cur));
            }
            _ => cur.push(ch),
        }
    }
    parts.push(cur);
    for p in parts.iter().map(|p| p.trim()).filter(|p| !p.is_empty()).take(500) {
        let (addr, display) = if let Some((start, a)) = angle_addr_outside_quotes(p) {
            let d = p[..start].trim().trim_matches('"').trim().to_string();
            (a, d)
        } else if let Some(m) = BARE_ADDR.find(p) {
            (m.as_str().to_string(), String::new())
        } else {
            continue;
        };
        let domain = addr.rsplit('@').next().unwrap_or("").trim_end_matches('>').to_lowercase();
        out.push(Address { display: crate::util::clean_line(&display, 300), address: addr.to_lowercase(), domain });
    }
    out
}

/// Approximate organisational domain (last two labels, or three for common
/// two-level public suffixes). A full Public Suffix List is not bundled.
pub fn org_domain(d: &str) -> String {
    let labels: Vec<&str> = d.trim_end_matches('.').split('.').collect();
    if labels.len() <= 2 {
        return d.to_lowercase();
    }
    let sl = format!("{}.{}", labels[labels.len() - 2], labels[labels.len() - 1]);
    const TWO_LEVEL: &[&str] = &["co.uk", "org.uk", "ac.uk", "gov.uk", "co.in", "org.in", "gov.in", "ac.in", "com.au", "net.au", "org.au", "co.jp", "co.nz", "com.br", "com.cn", "co.za", "com.mx", "com.sg"];
    if TWO_LEVEL.contains(&sl.to_lowercase().as_str()) {
        labels[labels.len() - 3..].join(".").to_lowercase()
    } else {
        sl.to_lowercase()
    }
}

static RECEIVED_FROM: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"(?i)\bfrom\s+(\S+)").expect("valid"));
static RECEIVED_BY: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"(?i)\bby\s+(\S+)").expect("valid"));
static RECEIVED_WITH: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"(?i)\bwith\s+(\S+)").expect("valid"));
static BRACKET_IP: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"\[(?:IPv6:)?([0-9a-fA-F:.]{3,45})\]").expect("valid"));
static AUTH_RE: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"(?i)\b(spf|dkim|dmarc|arc|compauth)\s*=\s*([a-z]+)([^;]*)").expect("valid"));

fn parse_hops(headers: &[Header], tz: TzSpec) -> Vec<Hop> {
    let received: Vec<&Header> = headers.iter().filter(|h| h.name.eq_ignore_ascii_case("Received")).collect();
    let mut hops = Vec::new();
    // Headers are prepended by each server; the bottom one is the first hop.
    for (i, h) in received.iter().rev().enumerate() {
        let v = &h.value;
        let (main, date) = match v.rsplit_once(';') {
            Some((m, d)) => (m, d.trim()),
            None => (v.as_str(), ""),
        };
        let ts = timefmt::parse_any(date, tz, false);
        hops.push(Hop {
            index: i + 1,
            from_host: RECEIVED_FROM.captures(main).map(|c| c[1].to_string()).unwrap_or_default(),
            from_ip: BRACKET_IP.captures(main).and_then(|c| c[1].parse::<std::net::IpAddr>().ok()).map(|ip| ip.to_string()).unwrap_or_default(),
            by_host: RECEIVED_BY.captures(main).map(|c| c[1].to_string()).unwrap_or_default(),
            with_proto: RECEIVED_WITH.captures(main).map(|c| c[1].to_string()).unwrap_or_default(),
            raw_date: date.to_string(),
            utc: ts.utc,
            delay_seconds: None,
            raw: crate::util::clean_line(v, 2000),
        });
    }
    for i in 1..hops.len() {
        if let (Some(a), Some(b)) = (&hops[i - 1].utc, &hops[i].utc) {
            if let (Ok(a), Ok(b)) = (chrono::DateTime::parse_from_rfc3339(a), chrono::DateTime::parse_from_rfc3339(b)) {
                hops[i].delay_seconds = Some((b - a).num_seconds());
            }
        }
    }
    hops
}

fn header_param(v: &str, name: &str) -> String {
    let re = Regex::new(&format!(r#"(?i)\b{}\*?\s*=\s*(?:"([^"]*)"|([^;\s]+))"#, regex::escape(name))).expect("valid");
    re.captures(v).map(|c| c.get(1).or(c.get(2)).map(|m| m.as_str()).unwrap_or("").to_string()).map(|s| decode_rfc2047(&s)).unwrap_or_default()
}

fn get<'a>(headers: &'a [Header], name: &str) -> Option<&'a str> {
    headers.iter().find(|h| h.name.eq_ignore_ascii_case(name)).map(|h| h.value.as_str())
}

struct MimeCtx<'a> {
    a: &'a mut EmailAnalysis,
    texts: Vec<(String, String)>, // (content_type, decoded text)
    parts: usize,
}

fn decode_body(body: &[u8], cte: &str) -> Vec<u8> {
    match cte.to_ascii_lowercase().as_str() {
        "base64" => {
            let clean: Vec<u8> = body.iter().copied().filter(|b| !b.is_ascii_whitespace()).collect();
            base64::engine::general_purpose::STANDARD.decode(&clean).or_else(|_| base64::engine::general_purpose::STANDARD_NO_PAD.decode(clean.strip_suffix(b"=").unwrap_or(&clean))).unwrap_or_default()
        }
        "quoted-printable" => decode_qp(body),
        _ => body.to_vec(),
    }
}

fn walk_mime(ctx: &mut MimeCtx, headers: &[Header], body: &[u8], path: String, depth: usize) {
    ctx.parts += 1;
    if depth > limits::MAX_MIME_DEPTH || ctx.parts > 500 {
        if !ctx.a.notes.iter().any(|n| n.contains("MIME structure exceeds")) {
            ctx.a.notes.push("MIME structure exceeds the nesting/part limit; deeper parts were not analysed.".into());
        }
        return;
    }
    let ct_raw = get(headers, "Content-Type").unwrap_or("text/plain");
    let ct = ct_raw.split(';').next().unwrap_or("text/plain").trim().to_lowercase();
    let cte = get(headers, "Content-Transfer-Encoding").unwrap_or("7bit").trim().to_lowercase();
    let disp_raw = get(headers, "Content-Disposition").unwrap_or("");
    let disposition = disp_raw.split(';').next().unwrap_or("").trim().to_lowercase();
    let filename = { let f = header_param(disp_raw, "filename"); if f.is_empty() { header_param(ct_raw, "name") } else { f } };
    let charset = header_param(ct_raw, "charset");
    if ct.starts_with("multipart/") {
        ctx.a.mime_parts.push(MimePart { path: path.clone(), content_type: ct.clone(), charset, transfer_encoding: cte, disposition, filename, size: body.len(), depth });
        let boundary = header_param(ct_raw, "boundary");
        if boundary.is_empty() || boundary.len() > 200 {
            ctx.a.notes.push(format!("Part {path}: multipart without a usable boundary."));
            return;
        }
        let delim = format!("--{boundary}");
        let text = body;
        let mut idx = 0usize;
        let mut sections: Vec<&[u8]> = Vec::new();
        let positions: Vec<usize> = find_all(text, delim.as_bytes());
        for w in positions.windows(2) {
            let start = w[0] + delim.len();
            if text.get(start..start + 2) == Some(b"--") {
                break;
            }
            sections.push(&text[start..w[1]]);
        }
        if let Some(&last) = positions.last() {
            let start = last + delim.len();
            if text.get(start..start + 2) != Some(b"--") && start < text.len() {
                sections.push(&text[start..]);
                ctx.a.notes.push(format!("Part {path}: multipart is missing its closing boundary."));
            }
        }
        for s in sections {
            idx += 1;
            let s = s.strip_prefix(b"\r\n").or_else(|| s.strip_prefix(b"\n")).unwrap_or(s);
            let (h, b) = split_headers(s);
            walk_mime(ctx, &h, b, format!("{path}.{idx}"), depth + 1);
        }
        return;
    }
    let decoded = decode_body(body, &cte);
    ctx.a.mime_parts.push(MimePart { path: path.clone(), content_type: ct.clone(), charset: charset.clone(), transfer_encoding: cte.clone(), disposition: disposition.clone(), filename: filename.clone(), size: decoded.len(), depth });
    if ct == "message/rfc822" {
        let (h, b) = split_headers(&decoded);
        ctx.a.notes.push(format!("Part {path} is an attached message (Subject: {}).", crate::util::clean_line(&decode_rfc2047(get(&h, "Subject").unwrap_or("")), 200)));
        walk_mime(ctx, &h, b, format!("{path}.msg"), depth + 1);
        return;
    }
    let is_attachment = disposition == "attachment" || (!filename.is_empty()) || !(ct.starts_with("text/") || ct.starts_with("multipart/"));
    if is_attachment {
        let hs = hashing::hash_bytes(&decoded, &["md5", "sha1", "sha256"]);
        let detected = infer::get(&decoded).map(|k| k.mime_type().to_string()).unwrap_or_else(|| if crate::evidence::mime::looks_textual(&decoded[..decoded.len().min(8192)]) { "text/plain".into() } else { "application/octet-stream".into() });
        let mut warnings = Vec::new();
        let ext = filename.rsplit('.').next().unwrap_or("").to_lowercase();
        const RISKY: &[&str] = &["exe", "scr", "com", "bat", "cmd", "js", "jse", "vbs", "vbe", "wsf", "hta", "lnk", "iso", "img", "vhd", "msi", "ps1", "jar", "docm", "xlsm", "pptm", "one", "html", "htm", "svg", "cpl", "dll"];
        if RISKY.contains(&ext.as_str()) {
            warnings.push(format!("File type '.{ext}' can carry executable or active content."));
        }
        if filename.matches('.').count() >= 2 && RISKY.contains(&ext.as_str()) {
            warnings.push("Double file extension.".into());
        }
        if detected == "application/vnd.microsoft.portable-executable" || decoded.starts_with(b"MZ") {
            warnings.push("Content is a Windows executable.".into());
        }
        if !ct.is_empty() && ct != "application/octet-stream" && detected != "text/plain" && detected != ct && !detected.starts_with("application/zip") {
            warnings.push(format!("Declared type '{ct}' differs from detected content '{detected}'."));
        }
        ctx.a.attachments.push(Attachment {
            part_path: path,
            filename: crate::util::clean_line(&filename, 300),
            declared_type: ct,
            detected_type: detected,
            size: decoded.len(),
            sha256: hs.sha256.unwrap_or_default(),
            sha1: hs.sha1.unwrap_or_default(),
            md5: hs.md5.unwrap_or_default(),
            warnings,
        });
    } else {
        let text = decode_charset(&decoded, if charset.is_empty() { "utf-8" } else { &charset });
        ctx.texts.push((ct, text));
    }
}

fn find_all(hay: &[u8], needle: &[u8]) -> Vec<usize> {
    let mut out = Vec::new();
    if needle.is_empty() || hay.len() < needle.len() {
        return out;
    }
    let mut i = 0;
    while i + needle.len() <= hay.len() {
        if &hay[i..i + needle.len()] == needle && (i == 0 || hay[i - 1] == b'\n') {
            out.push(i);
            i += needle.len();
        } else {
            i += 1;
        }
        if out.len() > 1000 {
            break;
        }
    }
    out
}

static HREF_RE: LazyLock<Regex> = LazyLock::new(|| Regex::new(r#"(?is)<a\b[^>]*?href\s*=\s*["']?([^"'\s>]+)["']?[^>]*>(.*?)</a>"#).expect("valid"));
static IMG_RE: LazyLock<Regex> = LazyLock::new(|| Regex::new(r#"(?i)<img\b[^>]*?src\s*=\s*["']?(https?://[^"'\s>]+)"#).expect("valid"));
static TAG_RE: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"(?s)<[^>]*>").expect("valid"));
static STYLE_SCRIPT_RE: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"(?is)<(style|script)\b.*?</(style|script)>").expect("valid"));

const SHORTENERS: &[&str] = &["bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd", "buff.ly", "rebrand.ly", "cutt.ly", "shorturl.at", "rb.gy", "tiny.cc"];

/// Structural observations about a URL (not a verdict).
pub fn url_indicators(u: &str) -> Vec<String> {
    let mut out = Vec::new();
    let Some(host) = ioc::url_host(u) else { return vec!["Unparseable URL".into()] };
    if host.parse::<std::net::IpAddr>().is_ok() {
        out.push("Host is a raw IP address".into());
    }
    if host.split('.').any(|l| l.starts_with("xn--")) {
        out.push("Internationalised (punycode) domain — check for look-alike characters".into());
    }
    let authority = u.split_once("://").map(|x| x.1).unwrap_or("").split('/').next().unwrap_or("");
    if authority.contains('@') {
        out.push("'@' in authority: text before it is ignored by browsers".into());
    }
    if host.split('.').count() > 5 {
        out.push("Unusually many subdomain levels".into());
    }
    if u.len() > 200 {
        out.push("Very long URL".into());
    }
    if SHORTENERS.contains(&host.as_str()) {
        out.push("URL shortener hides the destination".into());
    }
    if let Some(port) = authority.rsplit_once(':').map(|x| x.1).filter(|p| p.chars().all(|c| c.is_ascii_digit()) && !p.is_empty()) {
        out.push(format!("Non-standard port {port}"));
    }
    if u.starts_with("http://") && ["login", "signin", "account", "verify", "password", "secure", "update"].iter().any(|k| u.to_lowercase().contains(k)) {
        out.push("Unencrypted HTTP link with account-related wording".into());
    }
    if u.to_lowercase().contains("%40") || u.contains("//") && u.matches("http").count() > 1 {
        out.push("Embedded redirect or encoded address in URL".into());
    }
    out
}

/// Parse and analyse a message (full EML or headers only).
pub fn analyze(raw: &[u8], source_kind: &str, tz: TzSpec) -> AppResult<EmailAnalysis> {
    if raw.len() as u64 > limits::MAX_EMAIL_BYTES {
        return Err(AppError::Limit("message exceeds the maximum size for analysis".into()));
    }
    let (headers, body) = split_headers(raw);
    if headers.is_empty() {
        return Err(AppError::Parse("no RFC 5322 headers found".into()));
    }
    let mut a = EmailAnalysis { source_kind: source_kind.into(), ..Default::default() };
    a.subject = crate::util::clean_line(&decode_rfc2047(get(&headers, "Subject").unwrap_or("")), 1000);
    a.from = get(&headers, "From").map(parse_addresses).unwrap_or_default();
    a.to = get(&headers, "To").map(parse_addresses).unwrap_or_default();
    a.cc = get(&headers, "Cc").map(parse_addresses).unwrap_or_default();
    a.reply_to = get(&headers, "Reply-To").map(parse_addresses).unwrap_or_default();
    a.return_path = get(&headers, "Return-Path").and_then(|v| parse_addresses(v).into_iter().next()).map(|x| x.address).unwrap_or_default();
    a.sender = get(&headers, "Sender").and_then(|v| parse_addresses(v).into_iter().next()).map(|x| x.address).unwrap_or_default();
    a.message_id = crate::util::clean_line(get(&headers, "Message-ID").unwrap_or(""), 500);
    a.date_raw = get(&headers, "Date").unwrap_or("").to_string();
    a.date_utc = timefmt::parse_any(&a.date_raw, tz, false).utc;
    a.hops = parse_hops(&headers, tz);

    for h in headers.iter().filter(|h| h.name.eq_ignore_ascii_case("Authentication-Results") || h.name.eq_ignore_ascii_case("ARC-Authentication-Results")) {
        for c in AUTH_RE.captures_iter(&h.value) {
            a.auth_results.push(AuthResult { method: c[1].to_lowercase(), result: c[2].to_lowercase(), detail: crate::util::clean_line(c[3].trim(), 300), source_header: h.name.clone() });
        }
    }
    for h in headers.iter().filter(|h| h.name.eq_ignore_ascii_case("Received-SPF")) {
        let r = h.value.split_whitespace().next().unwrap_or("").to_lowercase();
        a.auth_results.push(AuthResult { method: "spf".into(), result: r, detail: crate::util::clean_line(&h.value, 300), source_header: "Received-SPF".into() });
    }
    for h in headers.iter().filter(|h| h.name.eq_ignore_ascii_case("DKIM-Signature")) {
        a.dkim_signatures.push(format!("d={} s={}", header_param(&h.value, "d"), header_param(&h.value, "s")));
    }
    a.notes.push("SPF, DKIM and DMARC values are those recorded in the headers by receiving servers. TraceVault performs no DNS lookups and does not independently verify them.".into());

    // Sender consistency checks.
    let from_dom = a.from.first().map(|f| f.domain.clone()).unwrap_or_default();
    if a.from.len() > 1 {
        warn(&mut a, "medium", "Multiple From addresses.");
    }
    if let Some(f) = a.from.first().cloned() {
        if let Some(m) = BARE_ADDR.find(&f.display) {
            if !m.as_str().eq_ignore_ascii_case(&f.address) {
                warn(&mut a, "high", format!("Display name contains a different address ({}) than the actual sender ({}).", m.as_str(), f.address));
            }
        }
    }
    let cmp = |label: &str, dom: &str, a: &mut EmailAnalysis| {
        if !dom.is_empty() && !from_dom.is_empty() && org_domain(dom) != org_domain(&from_dom) {
            warn(a, "medium", format!("{label} domain '{dom}' differs from From domain '{from_dom}'."));
        }
    };
    let rt: Vec<String> = a.reply_to.iter().map(|r| r.domain.clone()).collect();
    for d in rt {
        cmp("Reply-To", &d, &mut a);
    }
    let rp = a.return_path.rsplit('@').next().unwrap_or("").to_string();
    if a.return_path.contains('@') {
        cmp("Return-Path (envelope sender)", &rp, &mut a);
    }
    let mid_dom = a.message_id.trim_matches(['<', '>']).rsplit('@').next().unwrap_or("").to_string();
    if a.message_id.contains('@') {
        cmp("Message-ID", &mid_dom, &mut a);
    } else if source_kind == "eml" {
        warn(&mut a, "low", "Message-ID header missing or malformed.");
    }
    for r in a.auth_results.clone() {
        if ["fail", "softfail", "permerror", "temperror"].contains(&r.result.as_str()) {
            warn(&mut a, if r.method == "dmarc" || r.result == "fail" { "high" } else { "medium" }, format!("Recorded {} result: {} ({})", r.method.to_uppercase(), r.result, r.source_header));
        }
    }
    if a.auth_results.is_empty() {
        a.notes.push("No authentication results were recorded in the headers.".into());
    }
    for h in &a.hops.clone() {
        if let Some(d) = h.delay_seconds {
            if d < -300 {
                warn(&mut a, "low", format!("Hop {} is timestamped {}s before the previous hop (clock skew or altered header).", h.index, -d));
            }
        }
        if h.utc.is_none() && !h.raw_date.is_empty() {
            a.notes.push(format!("Hop {}: timestamp '{}' could not be parsed.", h.index, crate::util::clean_line(&h.raw_date, 80)));
        }
    }
    if a.date_utc.is_none() {
        warn(&mut a, "low", "Date header missing or unparseable.");
    }

    // MIME.
    if source_kind == "eml" && !body.is_empty() {
        let mut ctx = MimeCtx { a: &mut a, texts: vec![], parts: 0 };
        walk_mime(&mut ctx, &headers, body, "1".into(), 0);
        let texts = std::mem::take(&mut ctx.texts);
        let mut seen = std::collections::HashSet::new();
        let mut preview = String::new();
        for (ct, t) in &texts {
            if ct == "text/html" {
                a.remote_images += IMG_RE.find_iter(t).count();
                for c in HREF_RE.captures_iter(t) {
                    let href = c[1].replace("&amp;", "&");
                    let anchor = TAG_RE.replace_all(&c[2], "").trim().to_string();
                    if let Some(n) = ioc::normalize_url(&href) {
                        let mut ind = url_indicators(&n);
                        if let (Some(ah), Some(hh)) = (ioc::url_host(anchor.trim()), ioc::url_host(&n)) {
                            if ah != hh {
                                ind.push(format!("Link text shows '{ah}' but points to '{hh}'"));
                            }
                        }
                        if seen.insert(n.clone()) {
                            a.urls.push(UrlInfo { host: ioc::url_host(&n).unwrap_or_default(), url: n, source: "html href".into(), indicators: ind });
                        }
                    }
                }
            }
            let plain = if ct == "text/html" {
                let no_ss = STYLE_SCRIPT_RE.replace_all(t, " ");
                TAG_RE.replace_all(&no_ss, " ").replace("&nbsp;", " ").replace("&amp;", "&").replace("&lt;", "<").replace("&gt;", ">")
            } else {
                t.clone()
            };
            for u in ioc::extract_observables(&plain).urls {
                if seen.insert(u.clone()) {
                    a.urls.push(UrlInfo { host: ioc::url_host(&u).unwrap_or_default(), indicators: url_indicators(&u), url: u, source: format!("{ct} text") });
                }
            }
            if preview.len() < 20_000 && (ct == "text/plain" || preview.is_empty()) {
                let collapsed = plain.split_whitespace().collect::<Vec<_>>().join(" ");
                preview = crate::util::clean_text(&collapsed, 20_000);
            }
        }
        a.body_preview = preview;
        if a.remote_images > 0 {
            a.notes.push(format!("{} remote image reference(s) found. They were not loaded (loading them could notify the sender).", a.remote_images));
        }
        for att in a.attachments.clone() {
            for w in att.warnings {
                warn(&mut a, "medium", format!("Attachment '{}': {w}", att.filename));
            }
        }
        let flagged = a.urls.iter().filter(|u| !u.indicators.is_empty()).count();
        if flagged > 0 {
            warn(&mut a, "low", format!("{flagged} URL(s) have structural indicators worth reviewing."));
        }
    } else if source_kind == "headers" {
        a.notes.push("Headers-only analysis: no body, MIME structure or attachments were available.".into());
    }

    // Observables for local IOC matching.
    let mut text = String::new();
    for h in &a.hops {
        text.push_str(&format!(" {} {} {} ", h.from_host, h.from_ip, h.by_host));
    }
    let mut obs = ioc::extract_observables(&text);
    for u in &a.urls {
        if !obs.urls.contains(&u.url) {
            obs.urls.push(u.url.clone());
        }
        if !u.host.is_empty() && u.host.parse::<std::net::IpAddr>().is_err() && !obs.domains.contains(&u.host) {
            obs.domains.push(u.host.clone());
        }
    }
    for d in a.from.iter().chain(&a.reply_to).map(|x| x.domain.clone()).chain(std::iter::once(rp)) {
        if ioc::is_valid_domain(&d) && !obs.domains.contains(&d) {
            obs.domains.push(d);
        }
    }
    for att in &a.attachments {
        obs.hashes.extend([att.sha256.clone(), att.sha1.clone(), att.md5.clone()]);
    }
    a.observables = obs;
    a.headers = headers.into_iter().map(|h| Header { name: crate::util::clean_line(&h.name, 200), value: crate::util::clean_text(&h.value, 20_000) }).collect();
    Ok(a)
}

#[cfg(test)]
pub mod tests {
    use super::*;

    pub const SAMPLE: &str = "Return-Path: <bounce@mailer.bad-example.test>\r
Received: from mx.victim.test (mx.victim.test [192.0.2.25]) by inbox.victim.test with ESMTPS id 1; Tue, 02 Jan 2024 10:00:05 +0000\r
Received: from unknown (HELO sender) ([203.0.113.66]) by mx.victim.test with SMTP id 2; Tue, 02 Jan 2024 10:00:01 +0000\r
Authentication-Results: mx.victim.test; spf=softfail smtp.mailfrom=mailer.bad-example.test; dkim=none; dmarc=fail header.from=bank.test\r
From: \"Bank Support support@bank.test\" <alerts@bank-secure.test>\r
Reply-To: help@other-domain.test\r
To: victim@victim.test\r
Subject: =?UTF-8?B?VXJnZW50OiB2ZXJpZnkgeW91ciBhY2NvdW50?=\r
Date: Tue, 02 Jan 2024 09:59:58 +0000\r
Message-ID: <abc123@bank-secure.test>\r
MIME-Version: 1.0\r
Content-Type: multipart/mixed; boundary=\"XYZ\"\r
\r
--XYZ\r
Content-Type: text/html; charset=utf-8\r
\r
<p>Click <a href=\"http://198.51.100.9/login/verify\">https://www.bank.test/secure</a></p><img src=\"https://tracker.bad-example.test/p.gif\">\r
--XYZ\r
Content-Type: application/octet-stream; name=\"invoice.pdf.exe\"\r
Content-Disposition: attachment; filename=\"invoice.pdf.exe\"\r
Content-Transfer-Encoding: base64\r
\r
TVqQAAMAAAAEAAAA\r
--XYZ--\r
";

    #[test]
    fn full_analysis_of_synthetic_phish() {
        let a = analyze(SAMPLE.as_bytes(), "eml", TzSpec::utc()).unwrap();
        assert_eq!(a.subject, "Urgent: verify your account");
        assert_eq!(a.from[0].address, "alerts@bank-secure.test");
        assert_eq!(a.hops.len(), 2);
        assert_eq!(a.hops[0].from_ip, "203.0.113.66", "bottom Received header is hop 1");
        assert_eq!(a.hops[1].delay_seconds, Some(4));
        assert!(a.auth_results.iter().any(|r| r.method == "dmarc" && r.result == "fail"));
        assert!(a.warnings.iter().any(|w| w.message.contains("Display name contains a different address")));
        assert!(a.warnings.iter().any(|w| w.message.contains("Reply-To")));
        assert_eq!(a.attachments.len(), 1);
        assert!(a.attachments[0].warnings.iter().any(|w| w.contains("executable")));
        assert_eq!(a.attachments[0].sha256.len(), 64);
        let u = a.urls.iter().find(|u| u.url.contains("198.51.100.9")).unwrap();
        assert!(u.indicators.iter().any(|i| i.contains("raw IP")));
        assert!(u.indicators.iter().any(|i| i.contains("Link text shows")));
        assert_eq!(a.remote_images, 1);
        assert!(a.observables.ips.contains(&"203.0.113.66".to_string()));
        assert!(a.notes.iter().any(|n| n.contains("does not independently verify")));
    }

    #[test]
    fn headers_only_and_garbage() {
        let h = "From: a@b.test\nTo: c@d.test\nSubject: hi\n";
        let a = analyze(h.as_bytes(), "headers", TzSpec::utc()).unwrap();
        assert_eq!(a.from[0].domain, "b.test");
        assert!(analyze(b"no headers here", "eml", TzSpec::utc()).is_err());
    }

    #[test]
    fn deep_mime_is_bounded() {
        let mut m = String::from("From: a@b.test\nContent-Type: multipart/mixed; boundary=\"b0\"\n\n");
        for i in 0..40 {
            m.push_str(&format!("--b{i}\nContent-Type: multipart/mixed; boundary=\"b{}\"\n\n", i + 1));
        }
        let a = analyze(m.as_bytes(), "eml", TzSpec::utc()).unwrap();
        assert!(a.notes.iter().any(|n| n.contains("exceeds")));
    }

    #[test]
    fn helpers() {
        assert_eq!(org_domain("mail.example.co.uk"), "example.co.uk");
        assert_eq!(org_domain("a.b.example.com"), "example.com");
        assert_eq!(decode_rfc2047("=?ISO-8859-1?Q?Caf=E9?= ok"), "Café ok");
        assert_eq!(decode_qp(b"a=3Db=\r\nc"), b"a=bc");
    }

    #[test]
    fn display_name_with_embedded_address_is_not_the_sender() {
        let a = parse_addresses(r#""Accounts Team <accounts@bank.example>" <billing@example-payments.test>, Plain <p@x.test>, bare@y.test"#);
        assert_eq!(a.len(), 3);
        assert_eq!(a[0].address, "billing@example-payments.test");
        assert_eq!(a[0].domain, "example-payments.test");
        assert_eq!(a[0].display, "Accounts Team <accounts@bank.example>");
        assert_eq!(a[1].address, "p@x.test");
        assert_eq!(a[2].address, "bare@y.test");
    }

}
