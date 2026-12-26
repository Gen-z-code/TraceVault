//! Minimal, dependency-free PDF 1.4 writer for reports.
//!
//! Uses only the standard 14 fonts (Helvetica, Helvetica-Bold, Courier) with
//! WinAnsiEncoding, so no font files are embedded and no external resources
//! are referenced. Content streams are left uncompressed on purpose: the
//! redaction verifier can then check the exact bytes that end up in the file.
//! Text that cannot be represented in WinAnsi is replaced with '?'.

use super::model::{Block, ReportDoc};

const PAGE_W: f64 = 595.28; // A4
const PAGE_H: f64 = 841.89;
const MARGIN_L: f64 = 56.0;
const MARGIN_R: f64 = 56.0;
const MARGIN_T: f64 = 64.0;
const MARGIN_B: f64 = 64.0;
const CONTENT_W: f64 = PAGE_W - MARGIN_L - MARGIN_R;

#[derive(Clone, Copy, PartialEq)]
pub enum Font {
    Regular,
    Bold,
    Mono,
}

impl Font {
    fn res(self) -> &'static str {
        match self {
            Font::Regular => "F1",
            Font::Bold => "F2",
            Font::Mono => "F3",
        }
    }
}

// Helvetica and Helvetica-Bold advance widths (1/1000 em) for ASCII 32..=126,
// from the Adobe Core 14 AFM metrics.
const HELV: [u16; 95] = [
    278, 278, 355, 556, 556, 889, 667, 191, 333, 333, 389, 584, 278, 333, 278, 278, 556, 556, 556, 556, 556, 556, 556, 556, 556, 556, 278, 278, 584, 584, 584, 556, 1015, 667, 667, 722, 722, 667, 611, 778, 722, 278, 500, 667, 556, 833, 722, 778, 667, 778, 722, 667, 611, 722, 667, 944, 667, 667, 611, 278, 278, 278, 469, 556, 333, 556, 556, 500, 556, 556, 278, 556, 556, 222, 222, 500, 222, 833, 556, 556, 556, 556, 333, 500, 278, 556, 500, 722, 500, 500, 500, 334, 260, 334, 584,
];
const HELV_B: [u16; 95] = [
    278, 333, 474, 556, 556, 889, 722, 238, 333, 333, 389, 584, 278, 333, 278, 278, 556, 556, 556, 556, 556, 556, 556, 556, 556, 556, 333, 333, 584, 584, 584, 611, 975, 722, 722, 722, 722, 667, 611, 778, 722, 278, 556, 722, 611, 833, 722, 778, 667, 778, 722, 667, 611, 722, 667, 944, 667, 667, 611, 333, 278, 333, 584, 556, 333, 556, 611, 556, 611, 556, 333, 611, 611, 278, 278, 556, 278, 889, 611, 611, 611, 611, 389, 556, 333, 611, 556, 778, 556, 556, 500, 389, 280, 389, 584,
];

/// Map a char to a WinAnsi byte (None = not representable).
pub fn winansi(c: char) -> Option<u8> {
    let u = c as u32;
    match u {
        0x20..=0x7e => Some(u as u8),
        0xa0..=0xff => Some(u as u8),
        0x2013 => Some(150), // en dash
        0x2014 => Some(151), // em dash
        0x2018 => Some(145),
        0x2019 => Some(146),
        0x201c => Some(147),
        0x201d => Some(148),
        0x2022 => Some(149), // bullet
        0x2026 => Some(133), // ellipsis
        0x20ac => Some(128), // euro
        0x2122 => Some(153),
        0x2192 => Some(b'>'), // arrow, approximated
        _ => None,
    }
}

fn char_width(b: u8, font: Font) -> f64 {
    match font {
        Font::Mono => 600.0,
        _ => {
            let t = if font == Font::Bold { &HELV_B } else { &HELV };
            if (32..=126).contains(&b) {
                f64::from(t[(b - 32) as usize])
            } else {
                556.0
            }
        }
    }
}

/// Convert text to WinAnsi bytes (tabs to spaces, control chars dropped).
pub fn encode(s: &str) -> Vec<u8> {
    let mut out = Vec::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '\t' => out.extend_from_slice(b"    "),
            c if c.is_control() => {}
            c => out.push(winansi(c).unwrap_or(b'?')),
        }
    }
    out
}

pub fn text_width(bytes: &[u8], font: Font, size: f64) -> f64 {
    bytes.iter().map(|b| char_width(*b, font)).sum::<f64>() * size / 1000.0
}

/// Greedy word wrap on encoded bytes; long words are hard-broken.
pub fn wrap(bytes: &[u8], font: Font, size: f64, width: f64) -> Vec<Vec<u8>> {
    let mut lines = Vec::new();
    for para in bytes.split(|b| *b == b'\n') {
        let mut line: Vec<u8> = Vec::new();
        let mut lw = 0.0;
        let space = char_width(b' ', font) * size / 1000.0;
        for word in para.split(|b| *b == b' ') {
            let ww = text_width(word, font, size);
            let need = if line.is_empty() { ww } else { lw + space + ww };
            if need <= width {
                if !line.is_empty() {
                    line.push(b' ');
                    lw += space;
                }
                line.extend_from_slice(word);
                lw += ww;
                continue;
            }
            if !line.is_empty() {
                lines.push(std::mem::take(&mut line));
            }
            if ww <= width {
                line.extend_from_slice(word);
                lw = ww;
            } else {
                // Hard-break a word wider than the column.
                let mut chunk = Vec::new();
                let mut cw = 0.0;
                for &b in word {
                    let w = char_width(b, font) * size / 1000.0;
                    if cw + w > width && !chunk.is_empty() {
                        lines.push(std::mem::take(&mut chunk));
                        cw = 0.0;
                    }
                    chunk.push(b);
                    cw += w;
                }
                line = chunk;
                lw = cw;
            }
        }
        lines.push(line);
    }
    lines
}

fn pdf_string(bytes: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(bytes.len() + 2);
    out.push(b'(');
    for &b in bytes {
        match b {
            b'(' | b')' | b'\\' => {
                out.push(b'\\');
                out.push(b);
            }
            _ => out.push(b),
        }
    }
    out.push(b')');
    out
}

struct Page {
    ops: Vec<u8>,
}

pub struct Writer {
    pages: Vec<Page>,
    y: f64,
    header: String,
    footer: String,
    /// Every string drawn, pre-encoding (used by redaction verification).
    pub drawn_text: Vec<String>,
}

impl Writer {
    pub fn new(header: &str, footer: &str) -> Self {
        let mut w = Writer { pages: vec![], y: 0.0, header: header.into(), footer: footer.into(), drawn_text: vec![] };
        w.new_page();
        w
    }

    fn cur(&mut self) -> &mut Vec<u8> {
        &mut self.pages.last_mut().expect("page").ops
    }

    fn new_page(&mut self) {
        self.pages.push(Page { ops: Vec::new() });
        self.y = PAGE_H - MARGIN_T;
    }

    fn ensure(&mut self, h: f64) {
        if self.y - h < MARGIN_B {
            self.new_page();
        }
    }

    fn raw_text(&mut self, x: f64, y: f64, font: Font, size: f64, bytes: &[u8], gray: f64) {
        let mut op = format!("BT {gray:.2} g /{} {size:.1} Tf {x:.2} {y:.2} Td ", font.res()).into_bytes();
        op.extend(pdf_string(bytes));
        op.extend_from_slice(b" Tj ET\n");
        self.cur().extend(op);
    }

    fn rule(&mut self, x1: f64, y: f64, x2: f64, gray: f64, width: f64) {
        let op = format!("{gray:.2} G {width:.2} w {x1:.2} {y:.2} m {x2:.2} {y:.2} l S\n");
        self.cur().extend(op.into_bytes());
    }

    fn fill_rect(&mut self, x: f64, y: f64, w: f64, h: f64, gray: f64) {
        let op = format!("{gray:.3} g {x:.2} {y:.2} {w:.2} {h:.2} re f 0 g\n");
        self.cur().extend(op.into_bytes());
    }

    pub fn text(&mut self, s: &str, font: Font, size: f64, indent: f64, gray: f64) {
        self.drawn_text.push(s.to_string());
        let lead = size * 1.35;
        for line in wrap(&encode(s), font, size, CONTENT_W - indent) {
            self.ensure(lead);
            self.y -= lead;
            self.raw_text(MARGIN_L + indent, self.y, font, size, &line, gray);
        }
    }

    pub fn space(&mut self, h: f64) {
        self.y -= h;
        if self.y < MARGIN_B {
            self.new_page();
        }
    }

    pub fn heading(&mut self, s: &str, level: u8) {
        let size = match level {
            0 => 22.0,
            1 => 15.0,
            _ => 12.0,
        };
        self.ensure(size * 3.0);
        self.space(if level <= 1 { 12.0 } else { 6.0 });
        self.text(s, Font::Bold, size, 0.0, 0.08);
        if level == 1 {
            self.y -= 4.0;
            let y = self.y;
            self.rule(MARGIN_L, y, PAGE_W - MARGIN_R, 0.75, 0.8);
            self.y -= 4.0;
        }
    }

    pub fn key_values(&mut self, kv: &[(String, String)]) {
        let key_w = 150.0;
        for (k, v) in kv {
            self.drawn_text.push(k.clone());
            self.drawn_text.push(v.clone());
            let size = 9.5;
            let lead = size * 1.4;
            let vlines = wrap(&encode(if v.is_empty() { "-" } else { v }), Font::Regular, size, CONTENT_W - key_w);
            let klines = wrap(&encode(k), Font::Bold, size, key_w - 8.0);
            let n = vlines.len().max(klines.len());
            for i in 0..n {
                self.ensure(lead);
                self.y -= lead;
                if let Some(kl) = klines.get(i) {
                    self.raw_text(MARGIN_L, self.y, Font::Bold, size, kl, 0.3);
                }
                if let Some(vl) = vlines.get(i) {
                    self.raw_text(MARGIN_L + key_w, self.y, Font::Regular, size, vl, 0.05);
                }
            }
        }
    }

    pub fn table(&mut self, headers: &[String], rows: &[Vec<String>]) {
        let ncol = headers.len().max(1);
        let size = if ncol > 5 { 7.0 } else { 8.0 };
        let lead = size * 1.3;
        let pad = 3.0;
        // Column widths proportional to (capped) content length.
        let mut weight: Vec<f64> = headers.iter().map(|h| (h.chars().count() as f64).clamp(4.0, 40.0)).collect();
        for r in rows.iter().take(200) {
            for (i, c) in r.iter().enumerate().take(ncol) {
                weight[i] = weight[i].max((c.chars().count() as f64).clamp(4.0, 48.0));
            }
        }
        let total: f64 = weight.iter().sum();
        let widths: Vec<f64> = weight.iter().map(|w| w / total * CONTENT_W).collect();
        let draw_row = |w: &mut Writer, cells: &[String], font: Font, shade: Option<f64>| {
            let wrapped: Vec<Vec<Vec<u8>>> = (0..ncol).map(|i| wrap(&encode(cells.get(i).map(String::as_str).unwrap_or("")), font, size, widths[i] - 2.0 * pad)).collect();
            let n = wrapped.iter().map(Vec::len).max().unwrap_or(1).max(1);
            let h = n as f64 * lead + 2.0 * pad;
            w.ensure(h);
            if let Some(g) = shade {
                w.fill_rect(MARGIN_L, w.y - h, CONTENT_W, h, g);
            }
            let mut x = MARGIN_L;
            for (i, lines) in wrapped.iter().enumerate() {
                let mut y = w.y - pad;
                for l in lines {
                    y -= lead;
                    w.raw_text(x + pad, y + 2.0, font, size, l, 0.05);
                }
                x += widths[i];
            }
            w.y -= h;
            let y = w.y;
            w.rule(MARGIN_L, y, PAGE_W - MARGIN_R, 0.85, 0.4);
        };
        for c in headers.iter().chain(rows.iter().flatten()) {
            self.drawn_text.push(c.clone());
        }
        draw_row(self, headers, Font::Bold, Some(0.92));
        for (i, r) in rows.iter().enumerate() {
            if self.y - lead * 2.0 < MARGIN_B {
                self.new_page();
                draw_row(self, headers, Font::Bold, Some(0.92));
            }
            draw_row(self, r, Font::Regular, if i % 2 == 1 { Some(0.975) } else { None });
        }
        self.space(6.0);
    }

    pub fn block(&mut self, b: &Block) {
        match b {
            Block::Para(t) => {
                self.text(t, Font::Regular, 10.0, 0.0, 0.05);
                self.space(4.0);
            }
            Block::Note(t) => {
                self.text(t, Font::Regular, 8.5, 0.0, 0.35);
                self.space(4.0);
            }
            Block::Mono(t) => {
                self.text(t, Font::Mono, 7.5, 6.0, 0.1);
                self.space(4.0);
            }
            Block::Sub(t) => self.heading(t, 2),
            Block::List(items) => {
                for it in items {
                    self.drawn_text.push(it.clone());
                    let lines = wrap(&encode(it), Font::Regular, 10.0, CONTENT_W - 14.0);
                    for (i, l) in lines.iter().enumerate() {
                        self.ensure(13.5);
                        self.y -= 13.5;
                        if i == 0 {
                            self.raw_text(MARGIN_L + 2.0, self.y, Font::Regular, 10.0, &[149], 0.3);
                        }
                        self.raw_text(MARGIN_L + 14.0, self.y, Font::Regular, 10.0, l, 0.05);
                    }
                }
                self.space(4.0);
            }
            Block::KeyValues(kv) => {
                self.key_values(kv);
                self.space(6.0);
            }
            Block::Table { headers, rows } => {
                if rows.is_empty() {
                    self.text("No records.", Font::Regular, 9.0, 0.0, 0.4);
                } else {
                    self.table(headers, rows);
                }
            }
        }
    }

    /// Serialise to a complete PDF file.
    pub fn finish(self, title: &str) -> Vec<u8> {
        let n = self.pages.len();
        let mut objs: Vec<Vec<u8>> = Vec::new();
        // 1 catalog, 2 pages, 3-5 fonts, 6 info, then (content, page) pairs.
        let page_obj = |i: usize| 8 + i * 2;
        let content_obj = |i: usize| 7 + i * 2;
        objs.push(b"<< /Type /Catalog /Pages 2 0 R >>".to_vec());
        let kids: Vec<String> = (0..n).map(|i| format!("{} 0 R", page_obj(i))).collect();
        objs.push(format!("<< /Type /Pages /Count {n} /Kids [{}] >>", kids.join(" ")).into_bytes());
        for base in ["Helvetica", "Helvetica-Bold", "Courier"] {
            objs.push(format!("<< /Type /Font /Subtype /Type1 /BaseFont /{base} /Encoding /WinAnsiEncoding >>").into_bytes());
        }
        let mut info = b"<< /Producer (TraceVault) /Creator (TraceVault) /Title ".to_vec();
        info.extend(pdf_string(&encode(title)));
        info.extend_from_slice(b" >>");
        objs.push(info);
        for (i, p) in self.pages.into_iter().enumerate() {
            let mut ops = p.ops;
            // Running header and footer on every page.
            let mut hf = Vec::new();
            let hdr = encode(&self.header);
            hf.extend(format!("BT 0.45 g /F1 8.0 Tf {MARGIN_L:.2} {:.2} Td ", PAGE_H - 36.0).into_bytes());
            hf.extend(pdf_string(&hdr));
            hf.extend_from_slice(b" Tj ET\n");
            let pg = encode(&format!("Page {} of {n}", i + 1));
            let pgw = text_width(&pg, Font::Regular, 8.0);
            hf.extend(format!("BT 0.45 g /F1 8.0 Tf {:.2} 36.00 Td ", PAGE_W - MARGIN_R - pgw).into_bytes());
            hf.extend(pdf_string(&pg));
            hf.extend_from_slice(b" Tj ET\n");
            hf.extend(format!("BT 0.45 g /F1 8.0 Tf {MARGIN_L:.2} 36.00 Td ").into_bytes());
            hf.extend(pdf_string(&encode(&self.footer)));
            hf.extend_from_slice(b" Tj ET\n");
            hf.extend(format!("0.85 G 0.5 w {MARGIN_L:.2} {:.2} m {:.2} {:.2} l S\n", PAGE_H - 42.0, PAGE_W - MARGIN_R, PAGE_H - 42.0).into_bytes());
            ops.extend(hf);
            let mut content = format!("<< /Length {} >>\nstream\n", ops.len()).into_bytes();
            content.extend(ops);
            content.extend_from_slice(b"\nendstream");
            objs.push(content);
            debug_assert_eq!(objs.len(), content_obj(i));
            objs.push(format!("<< /Type /Page /Parent 2 0 R /MediaBox [0 0 {PAGE_W} {PAGE_H}] /Resources << /Font << /F1 3 0 R /F2 4 0 R /F3 5 0 R >> >> /Contents {} 0 R >>", content_obj(i)).into_bytes());
        }
        let mut out = b"%PDF-1.4\n%\xe2\xe3\xcf\xd3\n".to_vec();
        let mut offsets = Vec::with_capacity(objs.len());
        for (i, o) in objs.iter().enumerate() {
            offsets.push(out.len());
            out.extend(format!("{} 0 obj\n", i + 1).into_bytes());
            out.extend_from_slice(o);
            out.extend_from_slice(b"\nendobj\n");
        }
        let xref = out.len();
        out.extend(format!("xref\n0 {}\n0000000000 65535 f \n", objs.len() + 1).into_bytes());
        for off in offsets {
            out.extend(format!("{off:010} 00000 n \n").into_bytes());
        }
        out.extend(format!("trailer\n<< /Size {} /Root 1 0 R /Info 6 0 R >>\nstartxref\n{xref}\n%%EOF\n", objs.len() + 1).into_bytes());
        out
    }
}

pub fn render(doc: &ReportDoc) -> (Vec<u8>, Vec<String>) {
    let mut w = Writer::new(&doc.header, &doc.footer);
    // Cover page.
    w.space(120.0);
    if !doc.confidentiality.is_empty() {
        w.text(&doc.confidentiality, Font::Bold, 11.0, 0.0, 0.55);
        w.space(10.0);
    }
    w.heading(&doc.title, 0);
    w.space(6.0);
    w.text(&doc.subtitle, Font::Regular, 12.0, 0.0, 0.3);
    w.space(24.0);
    w.key_values(&doc.cover);
    w.new_page();
    for s in &doc.sections {
        if s.key == "cover" {
            continue;
        }
        w.heading(&s.title, 1);
        for b in &s.blocks {
            w.block(b);
        }
    }
    let drawn = std::mem::take(&mut w.drawn_text);
    (w.finish(&doc.title), drawn)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wraps_and_produces_valid_structure() {
        let lines = wrap(&encode("the quick brown fox jumps over the lazy dog"), Font::Regular, 10.0, 60.0);
        assert!(lines.len() > 2);
        assert!(lines.iter().all(|l| text_width(l, Font::Regular, 10.0) <= 60.0 + 0.01));
        let long = wrap(&encode(&"x".repeat(500)), Font::Mono, 10.0, 100.0);
        assert!(long.iter().all(|l| l.len() <= 17));
        let mut w = Writer::new("H", "F");
        for i in 0..200 {
            w.text(&format!("Line {i} (with parens) and \\ backslash – dash"), Font::Regular, 10.0, 0.0, 0.0);
        }
        let pdf = w.finish("T");
        let s = String::from_utf8_lossy(&pdf);
        assert!(s.starts_with("%PDF-1.4"));
        assert!(s.contains("\\(with parens\\)"));
        assert!(s.trim_end().ends_with("%%EOF"));
        // Parses back with an independent reader.
        let doc = lopdf::Document::load_mem(&pdf).expect("valid pdf");
        assert!(doc.get_pages().len() >= 4);
        let t = doc.extract_text(&[1]).unwrap_or_default();
        assert!(t.contains("Line 0"), "{t}");
    }
}
