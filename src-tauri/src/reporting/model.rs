//! Format-independent report model, redaction, and the text renderers
//! (HTML, Markdown, JSON). PDF lives in `pdf.rs`.

use regex::Regex;
use serde::{Deserialize, Serialize};
use std::sync::LazyLock;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", content = "value", rename_all = "snake_case")]
pub enum Block {
    Para(String),
    Note(String),
    Mono(String),
    Sub(String),
    List(Vec<String>),
    KeyValues(Vec<(String, String)>),
    Table { headers: Vec<String>, rows: Vec<Vec<String>> },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Section {
    pub key: String,
    pub title: String,
    pub blocks: Vec<Block>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ReportDoc {
    pub title: String,
    pub subtitle: String,
    pub case_id: String,
    pub generated_at: String,
    pub generated_by: String,
    pub app_version: String,
    pub header: String,
    pub footer: String,
    pub confidentiality: String,
    pub cover: Vec<(String, String)>,
    pub sections: Vec<Section>,
    pub redacted: bool,
}

pub const REDACTED: &str = "[REDACTED]";

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct RedactionSpec {
    /// Literal terms (case-insensitive) to remove.
    #[serde(default)]
    pub terms: Vec<String>,
    #[serde(default)]
    pub emails: bool,
    #[serde(default)]
    pub ips: bool,
    #[serde(default)]
    pub phones: bool,
    #[serde(default)]
    pub file_paths: bool,
}

impl RedactionSpec {
    pub fn is_empty(&self) -> bool {
        self.terms.iter().all(|t| t.trim().is_empty()) && !self.emails && !self.ips && !self.phones && !self.file_paths
    }
}

static EMAIL_RE: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"(?i)[a-z0-9._%+-]+@[a-z0-9.-]+\.[a-z]{2,}").expect("valid"));
static IPV4_RE: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b").expect("valid"));
static IPV6_RE: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"(?i)\b(?:[0-9a-f]{1,4}:){2,7}[0-9a-f]{1,4}\b|(?i)\b(?:[0-9a-f]{1,4}:){1,7}:(?:[0-9a-f]{1,4})?").expect("valid"));
static PHONE_RE: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"(?:\+\d{1,3}[\s.-]?)?(?:\(\d{2,4}\)[\s.-]?)?\d{3,4}[\s.-]\d{3,4}(?:[\s.-]\d{2,4})?").expect("valid"));
static PATH_RE: LazyLock<Regex> = LazyLock::new(|| Regex::new(r#"(?i)\b[a-z]:\\[^\s"'<>|]+|(?:/(?:home|users|Users|mnt|media|var|tmp|root)/[^\s"'<>]+)"#).expect("valid"));

pub struct Redactor {
    terms: Vec<Regex>,
    spec: RedactionSpec,
}

impl Redactor {
    pub fn new(spec: &RedactionSpec) -> Self {
        let terms = spec
            .terms
            .iter()
            .map(|t| t.trim())
            .filter(|t| !t.is_empty())
            .map(|t| Regex::new(&format!("(?i){}", regex::escape(t))).expect("escaped literal is valid"))
            .collect();
        Redactor { terms, spec: spec.clone() }
    }

    pub fn apply(&self, s: &str) -> String {
        // Patterns first, so a literal term inside an e-mail or path cannot
        // break the pattern and leave the rest of the value behind.
        let mut out = s.to_string();
        if self.spec.emails {
            out = EMAIL_RE.replace_all(&out, REDACTED).into_owned();
        }
        if self.spec.file_paths {
            out = PATH_RE.replace_all(&out, REDACTED).into_owned();
        }
        if self.spec.ips {
            out = IPV4_RE.replace_all(&out, REDACTED).into_owned();
            out = IPV6_RE.replace_all(&out, REDACTED).into_owned();
        }
        if self.spec.phones {
            out = PHONE_RE.replace_all(&out, REDACTED).into_owned();
        }
        for t in &self.terms {
            out = t.replace_all(&out, REDACTED).into_owned();
        }
        out
    }

    /// Redact every string in the document model. Content is removed before
    /// rendering, so no renderer ever sees the original values.
    pub fn apply_doc(&self, d: &mut ReportDoc) {
        let f = |s: &mut String| *s = self.apply(s);
        f(&mut d.title);
        f(&mut d.subtitle);
        f(&mut d.header);
        f(&mut d.footer);
        for (k, v) in &mut d.cover {
            f(k);
            f(v);
        }
        for s in &mut d.sections {
            f(&mut s.title);
            for b in &mut s.blocks {
                match b {
                    Block::Para(t) | Block::Note(t) | Block::Mono(t) | Block::Sub(t) => f(t),
                    Block::List(items) => items.iter_mut().for_each(f),
                    Block::KeyValues(kv) => kv.iter_mut().for_each(|(k, v)| {
                        f(k);
                        f(v)
                    }),
                    Block::Table { headers, rows } => {
                        headers.iter_mut().for_each(f);
                        rows.iter_mut().flatten().for_each(f);
                    }
                }
            }
        }
        d.redacted = true;
    }

    /// Literal terms that must not appear in an output (for verification).
    pub fn literal_terms(&self) -> Vec<String> {
        self.spec.terms.iter().map(|t| t.trim().to_string()).filter(|t| !t.is_empty()).collect()
    }

    /// Return the first redacted value still present in `text`, if any.
    pub fn find_leak(&self, text: &str) -> Option<String> {
        let lower = text.to_lowercase();
        for t in self.literal_terms() {
            if t.to_lowercase() != REDACTED.to_lowercase() && lower.contains(&t.to_lowercase()) {
                return Some(format!("term '{}'", t));
            }
        }
        if self.spec.emails {
            if let Some(m) = EMAIL_RE.find(text) {
                return Some(format!("email {}", m.as_str()));
            }
        }
        if self.spec.ips {
            if let Some(m) = IPV4_RE.find(text) {
                return Some(format!("IPv4 {}", m.as_str()));
            }
        }
        None
    }
}

pub fn esc_html(s: &str) -> String {
    let mut o = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '&' => o.push_str("&amp;"),
            '<' => o.push_str("&lt;"),
            '>' => o.push_str("&gt;"),
            '"' => o.push_str("&quot;"),
            '\'' => o.push_str("&#39;"),
            c => o.push(c),
        }
    }
    o
}

const HTML_CSS: &str = "body{font-family:-apple-system,'Segoe UI',Roboto,Helvetica,Arial,sans-serif;color:#111827;max-width:960px;margin:40px auto;padding:0 24px;line-height:1.5;font-size:14px}
header.run,footer.run{color:#6b7280;font-size:12px;border-bottom:1px solid #e5e7eb;padding-bottom:6px;margin-bottom:24px}
footer.run{border-top:1px solid #e5e7eb;border-bottom:0;padding-top:6px;margin-top:48px}
.cover{padding:48px 0 32px;border-bottom:2px solid #10b981;margin-bottom:32px}
.conf{font-weight:700;letter-spacing:.08em;color:#b91c1c;font-size:12px}
h1{font-size:28px;margin:8px 0}h2{font-size:20px;border-bottom:1px solid #e5e7eb;padding-bottom:4px;margin-top:36px}h3{font-size:15px;margin-top:20px}
table{border-collapse:collapse;width:100%;font-size:12px;margin:8px 0 16px}th,td{border:1px solid #e5e7eb;padding:4px 6px;text-align:left;vertical-align:top;word-break:break-word}th{background:#f3f4f6}
tr:nth-child(even) td{background:#fafafa}dl{display:grid;grid-template-columns:200px 1fr;gap:4px 12px}dt{font-weight:600;color:#374151}dd{margin:0}
pre{background:#f9fafb;border:1px solid #e5e7eb;padding:8px;white-space:pre-wrap;word-break:break-all;font-size:11px}.note{color:#6b7280;font-size:12px}
@media print{body{margin:0;max-width:none}h2{page-break-after:avoid}table{page-break-inside:auto}tr{page-break-inside:avoid}}";

pub fn render_html(d: &ReportDoc) -> String {
    let mut h = String::new();
    h.push_str("<!DOCTYPE html>\n<html lang=\"en\"><head><meta charset=\"utf-8\">");
    // No scripts, no remote resources: the CSP forbids everything except inline style.
    h.push_str("<meta http-equiv=\"Content-Security-Policy\" content=\"default-src 'none'; style-src 'unsafe-inline'; img-src data:\">");
    h.push_str("<meta name=\"referrer\" content=\"no-referrer\">");
    h.push_str(&format!("<title>{}</title><style>{HTML_CSS}</style></head><body>\n", esc_html(&d.title)));
    h.push_str(&format!("<header class=\"run\">{}</header>\n", esc_html(&d.header)));
    h.push_str("<section class=\"cover\">");
    if !d.confidentiality.is_empty() {
        h.push_str(&format!("<div class=\"conf\">{}</div>", esc_html(&d.confidentiality)));
    }
    h.push_str(&format!("<h1>{}</h1><p>{}</p><dl>", esc_html(&d.title), esc_html(&d.subtitle)));
    for (k, v) in &d.cover {
        h.push_str(&format!("<dt>{}</dt><dd>{}</dd>", esc_html(k), esc_html(v)));
    }
    h.push_str("</dl></section>\n");
    // Table of contents.
    h.push_str("<nav><h2>Contents</h2><ol>");
    for s in d.sections.iter().filter(|s| s.key != "cover") {
        h.push_str(&format!("<li><a href=\"#{}\">{}</a></li>", esc_html(&s.key), esc_html(&s.title)));
    }
    h.push_str("</ol></nav>\n");
    for s in d.sections.iter().filter(|s| s.key != "cover") {
        h.push_str(&format!("<section id=\"{}\"><h2>{}</h2>\n", esc_html(&s.key), esc_html(&s.title)));
        for b in &s.blocks {
            match b {
                Block::Para(t) => h.push_str(&format!("<p>{}</p>\n", esc_html(t).replace('\n', "<br>"))),
                Block::Note(t) => h.push_str(&format!("<p class=\"note\">{}</p>\n", esc_html(t))),
                Block::Mono(t) => h.push_str(&format!("<pre>{}</pre>\n", esc_html(t))),
                Block::Sub(t) => h.push_str(&format!("<h3>{}</h3>\n", esc_html(t))),
                Block::List(items) => {
                    h.push_str("<ul>");
                    for i in items {
                        h.push_str(&format!("<li>{}</li>", esc_html(i)));
                    }
                    h.push_str("</ul>\n");
                }
                Block::KeyValues(kv) => {
                    h.push_str("<dl>");
                    for (k, v) in kv {
                        h.push_str(&format!("<dt>{}</dt><dd>{}</dd>", esc_html(k), esc_html(v)));
                    }
                    h.push_str("</dl>\n");
                }
                Block::Table { headers, rows } => {
                    if rows.is_empty() {
                        h.push_str("<p class=\"note\">No records.</p>\n");
                        continue;
                    }
                    h.push_str("<table><thead><tr>");
                    for c in headers {
                        h.push_str(&format!("<th>{}</th>", esc_html(c)));
                    }
                    h.push_str("</tr></thead><tbody>");
                    for r in rows {
                        h.push_str("<tr>");
                        for c in r {
                            h.push_str(&format!("<td>{}</td>", esc_html(c)));
                        }
                        h.push_str("</tr>");
                    }
                    h.push_str("</tbody></table>\n");
                }
            }
        }
        h.push_str("</section>\n");
    }
    h.push_str(&format!("<footer class=\"run\">{}</footer>\n</body></html>\n", esc_html(&d.footer)));
    h
}

fn md_inline(s: &str) -> String {
    // Escape characters that would change Markdown structure or create links/HTML.
    let mut o = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '\\' | '`' | '*' | '_' | '[' | ']' | '<' | '>' | '#' | '|' | '!' => {
                o.push('\\');
                o.push(c);
            }
            '\n' => o.push(' '),
            c => o.push(c),
        }
    }
    o
}

pub fn render_markdown(d: &ReportDoc) -> String {
    let mut m = String::new();
    if !d.confidentiality.is_empty() {
        m.push_str(&format!("**{}**\n\n", md_inline(&d.confidentiality)));
    }
    m.push_str(&format!("# {}\n\n{}\n\n", md_inline(&d.title), md_inline(&d.subtitle)));
    for (k, v) in &d.cover {
        m.push_str(&format!("- **{}:** {}\n", md_inline(k), md_inline(v)));
    }
    m.push('\n');
    for s in d.sections.iter().filter(|s| s.key != "cover") {
        m.push_str(&format!("## {}\n\n", md_inline(&s.title)));
        for b in &s.blocks {
            match b {
                Block::Para(t) => m.push_str(&format!("{}\n\n", t.lines().map(md_inline).collect::<Vec<_>>().join("  \n"))),
                Block::Note(t) => m.push_str(&format!("> {}\n\n", md_inline(t))),
                Block::Mono(t) => {
                    let fence = if t.contains("```") { "~~~~" } else { "```" };
                    m.push_str(&format!("{fence}\n{}\n{fence}\n\n", t.replace("~~~~", "~ ~ ~ ~")));
                }
                Block::Sub(t) => m.push_str(&format!("### {}\n\n", md_inline(t))),
                Block::List(items) => {
                    for i in items {
                        m.push_str(&format!("- {}\n", md_inline(i)));
                    }
                    m.push('\n');
                }
                Block::KeyValues(kv) => {
                    for (k, v) in kv {
                        m.push_str(&format!("- **{}:** {}\n", md_inline(k), md_inline(v)));
                    }
                    m.push('\n');
                }
                Block::Table { headers, rows } => {
                    if rows.is_empty() {
                        m.push_str("_No records._\n\n");
                        continue;
                    }
                    m.push_str(&format!("| {} |\n", headers.iter().map(|h| md_inline(h)).collect::<Vec<_>>().join(" | ")));
                    m.push_str(&format!("|{}|\n", headers.iter().map(|_| " --- ").collect::<Vec<_>>().join("|")));
                    for r in rows {
                        m.push_str(&format!("| {} |\n", r.iter().map(|c| md_inline(c)).collect::<Vec<_>>().join(" | ")));
                    }
                    m.push('\n');
                }
            }
        }
    }
    m.push_str(&format!("---\n\n{}\n", md_inline(&d.footer)));
    m
}

#[cfg(test)]
mod tests {
    use super::*;

    pub fn sample() -> ReportDoc {
        ReportDoc {
            title: "Case <script>alert(1)</script>".into(),
            subtitle: "sub".into(),
            case_id: "TV-2024-000001".into(),
            generated_at: "2024-01-01T00:00:00.000Z".into(),
            generated_by: "Analyst".into(),
            app_version: "0.1.0".into(),
            header: "H".into(),
            footer: "F".into(),
            confidentiality: "CONFIDENTIAL".into(),
            cover: vec![("Investigator".into(), "Jane Analyst".into())],
            sections: vec![Section {
                key: "evidence_inventory".into(),
                title: "Evidence".into(),
                blocks: vec![
                    Block::Para("Contact jane@example.test from 198.51.100.7, secret codename BLUEBIRD".into()),
                    Block::Table { headers: vec!["File".into(), "Path".into()], rows: vec![vec!["a|b".into(), "C:\\Users\\jane\\case\\a.bin".into()]] },
                ],
            }],
            redacted: false,
        }
    }

    #[test]
    fn html_escapes_and_has_no_scripts() {
        let h = render_html(&sample());
        assert!(!h.contains("<script>"));
        assert!(h.contains("&lt;script&gt;"));
        assert!(h.contains("default-src 'none'"));
    }

    #[test]
    fn markdown_escapes_pipes_and_html() {
        let m = render_markdown(&sample());
        assert!(m.contains("a\\|b"));
        assert!(!m.contains("<script>"));
    }

    #[test]
    fn redaction_removes_terms_and_patterns() {
        let mut d = sample();
        let r = Redactor::new(&RedactionSpec { terms: vec!["bluebird".into(), "Jane".into()], emails: true, ips: true, phones: false, file_paths: true });
        r.apply_doc(&mut d);
        let html = render_html(&d);
        let md = render_markdown(&d);
        let json = serde_json::to_string(&d).unwrap();
        for out in [&html, &md, &json] {
            assert!(r.find_leak(out).is_none(), "{:?}", r.find_leak(out));
            assert!(!out.to_lowercase().contains("bluebird"));
            assert!(!out.contains("198.51.100.7"));
            assert!(!out.contains("jane@example.test"));
            assert!(!out.contains("C:\\Users"));
        }
        assert!(d.redacted);
    }
}
