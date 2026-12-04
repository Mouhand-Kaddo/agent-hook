//! Prompt-cache prefix reuse auditor for instruction files (`CLAUDE.md`, `AGENTS.md`, hook
//! outputs) and logged API request sequences (Anthropic Messages, OpenAI Chat, Gemini JSONL).
//!
//! Zero API calls, zero external dependencies.

use crate::strict_json::{JVal, MemberLookup, emit_json_string, parse_strict};
use std::fs::File;
use std::io::{self, BufRead, BufReader, Write};

const MAX_TEXT: usize = 4 * 1024 * 1024;
const MAX_LINE: usize = 64 * 1024 * 1024;

const AUDIT_USAGE: &str = "\
usage: agent-hook prefix-audit [--json] [--pricing anthropic|openai|gemini] [--read R --write W] FILE
       agent-hook prefix-audit --check FILE
";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SpanKind {
    Timestamp,
    Uuid,
    Epoch,
    Pid,
    TmpPath,
    GitStatus,
}

impl SpanKind {
    pub fn as_str(self) -> &'static str {
        match self {
            SpanKind::Timestamp => "timestamp",
            SpanKind::Uuid => "uuid",
            SpanKind::Epoch => "epoch",
            SpanKind::Pid => "pid",
            SpanKind::TmpPath => "tmp-path",
            SpanKind::GitStatus => "git-status",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Span {
    pub kind: SpanKind,
    pub start: usize,
    pub end: usize,
}

#[inline]
fn is_space(c: u8) -> bool {
    matches!(c, b' ' | b'\t' | b'\n' | b'\r' | 0x0b | 0x0c)
}

fn matches_shape(s: &[u8], p: usize, tmpl: &[u8]) -> bool {
    if s.len().saturating_sub(p) < tmpl.len() {
        return false;
    }
    for (i, &t) in tmpl.iter().enumerate() {
        let c = s[p + i];
        let ok = match t {
            b'D' => c.is_ascii_digit(),
            b'H' => c.is_ascii_hexdigit(),
            _ => c == t,
        };
        if !ok {
            return false;
        }
    }
    true
}

fn match_at(s: &[u8], p: usize) -> Option<Span> {
    let prev = if p > 0 { s[p - 1] } else { 0 };
    let cur = s[p];
    if !(cur.is_ascii_alphanumeric() || cur == b'/' || p == 0 || prev == b'\n') {
        return None;
    }
    if cur.is_ascii_alphabetic() && prev.is_ascii_alphabetic() {
        return None;
    }

    // 1. timestamp: ISO DDDD-DD-DDTDD:DD[:DD], then clock DD:DD:DD
    if !prev.is_ascii_digit() && matches_shape(s, p, b"DDDD-DD-DDTDD:DD") {
        let extra = if matches_shape(s, p + 16, b":DD") {
            3
        } else {
            0
        };
        return Some(Span {
            kind: SpanKind::Timestamp,
            start: p,
            end: p + 16 + extra,
        });
    }
    if !prev.is_ascii_digit()
        && matches_shape(s, p, b"DD:DD:DD")
        && !(p + 8 < s.len() && s[p + 8].is_ascii_digit())
    {
        return Some(Span {
            kind: SpanKind::Timestamp,
            start: p,
            end: p + 8,
        });
    }

    // 2. uuid: 8-4-4-4-12 hex
    if !prev.is_ascii_alphanumeric()
        && matches_shape(s, p, b"HHHHHHHH-HHHH-HHHH-HHHH-HHHHHHHHHHHH")
        && !(p + 36 < s.len() && s[p + 36].is_ascii_alphanumeric())
    {
        return Some(Span {
            kind: SpanKind::Uuid,
            start: p,
            end: p + 36,
        });
    }

    // 3. epoch: 10 or 13 digits starting 15..=20
    if !prev.is_ascii_digit() && cur.is_ascii_digit() {
        let mut e = p;
        while e < s.len() && s[e].is_ascii_digit() {
            e += 1;
        }
        let len = e - p;
        let lead = (s[p] - b'0') as usize * 10
            + if len > 1 {
                (s[p + 1] - b'0') as usize
            } else {
                0
            };
        if (len == 10 || len == 13) && (15..=20).contains(&lead) {
            return Some(Span {
                kind: SpanKind::Epoch,
                start: p,
                end: e,
            });
        }
    }

    // 4. pid: case-insensitive `pid`, up to 2 of ` :=#`, >= 2 digits
    if !prev.is_ascii_alphabetic()
        && s.len() - p >= 3
        && (s[p] | 32) == b'p'
        && (s[p + 1] | 32) == b'i'
        && (s[p + 2] | 32) == b'd'
    {
        let mut e = p + 3;
        let mut sep = 0usize;
        while e < s.len() && sep < 2 && matches!(s[e], b' ' | b':' | b'=' | b'#') {
            e += 1;
            sep += 1;
        }
        let mut d = e;
        while d < s.len() && s[d].is_ascii_digit() {
            d += 1;
        }
        if d - e >= 2 {
            return Some(Span {
                kind: SpanKind::Pid,
                start: p,
                end: d,
            });
        }
    }

    // 5. tmp-path: /tmp/ or /var/tmp/ containing >= 6-char mixed alnum run
    if matches_shape(s, p, b"/tmp/") || matches_shape(s, p, b"/var/tmp/") {
        let mut e = p;
        while e < s.len() && !is_space(s[e]) && !matches!(s[e], b'\'' | b'"' | b')' | b'`') {
            e += 1;
        }
        let mut i = p;
        while i < e {
            if !s[i].is_ascii_alphanumeric() {
                i += 1;
                continue;
            }
            let mut j = i;
            let mut has_d = false;
            let mut has_a = false;
            while j < e && s[j].is_ascii_alphanumeric() {
                has_d |= s[j].is_ascii_digit();
                has_a |= s[j].is_ascii_alphabetic();
                j += 1;
            }
            if j - i >= 6 && has_d && has_a {
                return Some(Span {
                    kind: SpanKind::TmpPath,
                    start: p,
                    end: e,
                });
            }
            i = j;
        }
    }

    // 6. git-status: porcelain status prefix at line start followed by non-space
    if p == 0 || prev == b'\n' {
        const CODES: &[&[u8; 3]] = &[
            b"?? ", b" M ", b"M  ", b"MM ", b"A  ", b"AM ", b" D ", b"D  ", b"R  ", b"UU ",
        ];
        if s.len() - p >= 4 && !is_space(s[p + 3]) && CODES.iter().any(|c| &s[p..p + 3] == *c) {
            let end = s[p..]
                .iter()
                .position(|&b| b == b'\n')
                .map_or(s.len(), |rel| p + rel);
            return Some(Span {
                kind: SpanKind::GitStatus,
                start: p,
                end,
            });
        }
    }

    None
}

pub fn scan_volatile_spans(buf: &[u8]) -> Vec<Span> {
    let mut out = Vec::new();
    let mut p = 0usize;
    while p < buf.len() {
        if let Some(m) = match_at(buf, p) {
            out.push(m);
            p = m.end;
        } else {
            p += 1;
        }
    }
    out
}

fn find_volatile_covering(buf: &[u8], from: usize, off: usize) -> Option<SpanKind> {
    let mut p = from;
    while p < buf.len() && p <= off {
        if let Some(m) = match_at(buf, p) {
            if m.start <= off && off < m.end {
                return Some(m.kind);
            }
            p = m.end;
        } else {
            p += 1;
        }
    }
    None
}

#[derive(Debug, Clone, Copy)]
struct Pricing {
    name: &'static str,
    read: f64,
    write: f64,
}

const PRESETS: &[Pricing] = &[
    Pricing {
        name: "anthropic",
        read: 0.10,
        write: 1.25,
    },
    Pricing {
        name: "openai",
        read: 0.10,
        write: 1.00,
    },
    Pricing {
        name: "gemini",
        read: 0.10,
        write: 1.00,
    },
];

struct AuditOpts<'a> {
    json: bool,
    check: bool,
    pricing: Pricing,
    path: &'a str,
}

fn audit_text(opts: &AuditOpts<'_>, buf: &[u8]) -> (i32, Vec<u8>, String) {
    let spans = scan_volatile_spans(buf);
    let n = buf.len();
    let stable = spans.first().map_or(n, |s| s.start);
    let summary = if !spans.is_empty() {
        format!(
            "{}: {} volatile {}; prefix stable for the first {} of {} bytes",
            opts.path,
            spans.len(),
            if spans.len() == 1 { "span" } else { "spans" },
            stable,
            n
        )
    } else {
        format!("{}: no volatile spans in {} bytes", opts.path, n)
    };

    let mut out = Vec::with_capacity(256 + spans.len() * 64);
    if opts.json {
        let head = format!(
            "{{\"mode\":\"text\",\"bytes\":{n},\"stable_prefix_bytes\":{stable},\"findings\":["
        );
        out.extend_from_slice(head.as_bytes());
    } else {
        out.extend_from_slice(summary.as_bytes());
        out.push(b'\n');
    }

    let mut line = 1usize;
    let mut ls = 0usize;
    let mut at = 0usize;
    for (idx, sp) in spans.iter().enumerate() {
        while at < sp.start {
            if buf[at] == b'\n' {
                line += 1;
                ls = at + 1;
            }
            at += 1;
        }
        let col = sp.start - ls + 1;
        let text = &buf[sp.start..sp.end];
        if opts.json {
            if idx > 0 {
                out.push(b',');
            }
            let prefix = format!(
                "{{\"kind\":\"{}\",\"line\":{line},\"col\":{col},\"offset\":{},\"text\":",
                sp.kind.as_str(),
                sp.start
            );
            out.extend_from_slice(prefix.as_bytes());
            emit_json_string(&mut out, text);
            out.push(b'}');
        } else {
            let prefix = format!("  {line}:{col}  {}  ", sp.kind.as_str());
            out.extend_from_slice(prefix.as_bytes());
            out.extend_from_slice(text);
            out.push(b'\n');
        }
    }
    if opts.json {
        out.extend_from_slice(b"]}\n");
    }

    let rc = if spans.is_empty() { 0 } else { 1 };
    (rc, out, summary)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SegKind {
    Tool,
    System,
    SystemMsg,
    Msg,
}

impl SegKind {
    fn is_system(self) -> bool {
        matches!(self, SegKind::System | SegKind::SystemMsg)
    }
}

#[derive(Debug, Clone, Copy)]
struct Seg {
    start: usize,
    kind: SegKind,
    index: usize,
}

struct Request {
    canonical: Vec<u8>,
    segs: Vec<Seg>,
    model: Option<String>,
}

impl Request {
    fn seg_at(&self, off: usize) -> usize {
        let mut i = 0usize;
        while i + 1 < self.segs.len() && self.segs[i + 1].start <= off {
            i += 1;
        }
        i
    }

    fn seg_slice(&self, i: usize) -> &[u8] {
        let start = self.segs[i].start;
        let end = if i + 1 < self.segs.len() {
            self.segs[i + 1].start
        } else {
            self.canonical.len()
        };
        &self.canonical[start..end]
    }

    fn seg_label(&self, i: usize) -> String {
        let s = self.segs[i];
        match s.kind {
            SegKind::System => "system".to_string(),
            SegKind::Tool => format!("tools[{}]", s.index),
            SegKind::SystemMsg | SegKind::Msg => format!("messages[{}]", s.index),
        }
    }

    fn tool_slices(&self) -> Vec<&[u8]> {
        self.segs
            .iter()
            .enumerate()
            .filter(|(_, s)| s.kind == SegKind::Tool)
            .map(|(i, _)| self.seg_slice(i))
            .collect()
    }
}

fn pick_member<'a>(obj: &'a JVal, key: &str, alt: Option<&str>) -> MemberLookup<'a> {
    match obj.member(key) {
        MemberLookup::Missing => match alt {
            Some(a) => obj.member(a),
            None => MemberLookup::Missing,
        },
        other => other,
    }
}

fn build_request(line: &[u8]) -> Result<Request, &'static str> {
    let root = parse_strict(line).map_err(|_| "not strict JSON")?;
    if !root.is_obj() || root.has_dup_keys() {
        return Err("not an object with a messages or contents array");
    }
    let msgs = match pick_member(&root, "messages", Some("contents")) {
        MemberLookup::Found(v) => v
            .as_arr()
            .ok_or("not an object with a messages or contents array")?,
        _ => return Err("not an object with a messages or contents array"),
    };
    let tools = match root.member("tools") {
        MemberLookup::Missing => None,
        MemberLookup::Found(v) => Some(v.as_arr().ok_or("tools is not an array")?),
        MemberLookup::Duplicate => return Err("tools is not an array"),
    };
    let sys = match pick_member(&root, "system", Some("systemInstruction")) {
        MemberLookup::Missing => None,
        MemberLookup::Found(v) => {
            if matches!(v, JVal::Str(_) | JVal::Arr(_) | JVal::Obj(_)) {
                Some(v)
            } else {
                return Err("system is not a string, array or object");
            }
        }
        MemberLookup::Duplicate => return Err("system is not a string, array or object"),
    };

    let mut canonical = Vec::with_capacity(line.len());
    let mut segs = Vec::new();
    if let Some(tlist) = tools {
        for (idx, item) in tlist.iter().enumerate() {
            segs.push(Seg {
                start: canonical.len(),
                kind: SegKind::Tool,
                index: idx,
            });
            item.emit_compact(&mut canonical, Some("cache_control"));
            canonical.push(b'\n');
        }
    }
    if let Some(s) = sys {
        segs.push(Seg {
            start: canonical.len(),
            kind: SegKind::System,
            index: 0,
        });
        s.emit_compact(&mut canonical, Some("cache_control"));
        canonical.push(b'\n');
    }
    for (idx, item) in msgs.iter().enumerate() {
        let is_sys_role = matches!(
            item.member("role"),
            MemberLookup::Found(v) if matches!(v.as_str(), Some("system" | "developer"))
        );
        segs.push(Seg {
            start: canonical.len(),
            kind: if is_sys_role {
                SegKind::SystemMsg
            } else {
                SegKind::Msg
            },
            index: idx,
        });
        item.emit_compact(&mut canonical, Some("cache_control"));
        canonical.push(b'\n');
    }
    let model = match root.member("model") {
        MemberLookup::Found(v) => v.as_str().map(str::to_owned),
        _ => None,
    };

    Ok(Request {
        canonical,
        segs,
        model,
    })
}

fn tools_reordered(a: &Request, b: &Request) -> bool {
    let mut x = a.tool_slices();
    let mut y = b.tool_slices();
    if x.len() != y.len() || x == y {
        return false;
    }
    x.sort_unstable();
    y.sort_unstable();
    x == y
}

fn volatile_at(cur: &Request, prev: &Request, off: usize) -> Option<SpanKind> {
    let cur_from = cur.segs[cur.seg_at(off)].start;
    if let Some(k) = find_volatile_covering(&cur.canonical, cur_from, off) {
        return Some(k);
    }
    let prev_from = prev.segs[prev.seg_at(off)].start;
    find_volatile_covering(&prev.canonical, prev_from, off)
}

fn read_bounded_line<R: BufRead>(reader: &mut R, buf: &mut Vec<u8>) -> Result<bool, ()> {
    buf.clear();
    let mut total = 0usize;
    loop {
        let avail = reader.fill_buf().map_err(|_| ())?;
        if avail.is_empty() {
            return Ok(total > 0);
        }
        if let Some(pos) = avail.iter().position(|&b| b == b'\n') {
            let take = pos + 1;
            if total + pos > MAX_LINE {
                return Err(());
            }
            buf.extend_from_slice(&avail[..take]);
            reader.consume(take);
            return Ok(true);
        }
        let len = avail.len();
        if total + len > MAX_LINE {
            return Err(());
        }
        buf.extend_from_slice(avail);
        total += len;
        reader.consume(len);
    }
}

fn fmt_json_float(v: f64) -> String {
    if v == 0.0 {
        return "0".to_string();
    }
    // High-precision decimal without trailing noise; exact within 1e-12.
    let s = format!("{v:.12}");
    let trimmed = s.trim_end_matches('0').trim_end_matches('.');
    trimmed.to_string()
}

fn audit_trace<R: BufRead>(
    opts: &AuditOpts<'_>,
    reader: &mut R,
    first_line: Vec<u8>,
) -> (i32, Vec<u8>, String) {
    let mut prev: Option<Request> = None;
    let mut requests = 0usize;
    let mut bytes_total = 0usize;
    let mut hit_bytes = 0usize;
    let mut ideal_hit_bytes = 0usize;
    let mut uncached_bytes = 0usize;
    let mut ideal_uncached_bytes = 0usize;
    let mut events_count = 0usize;
    let mut actual_cost = 0.0f64;
    let mut ideal_cost = 0.0f64;
    let mut events_buf = Vec::new();

    let mut line_buf = first_line;
    let mut lineno = 1usize;
    let mut have_line = true;

    while have_line {
        let trimmed = line_buf.strip_suffix(b"\n").unwrap_or(&line_buf);
        if !trimmed.is_empty() {
            let cur = match build_request(trimmed) {
                Ok(r) => r,
                Err(why) => {
                    eprintln!(
                        "agent-hook prefix-audit: {}: line {lineno}: {why}",
                        opts.path
                    );
                    return (2, Vec::new(), String::new());
                }
            };
            let cn = cur.canonical.len();
            let mut lcp = 0usize;
            let mut ideal_lcp = 0usize;
            if let Some(ref p) = prev {
                let m = p.canonical.len().min(cn);
                ideal_lcp = m;
                let model_change = match (&p.model, &cur.model) {
                    (Some(pm), Some(cm)) => pm != cm,
                    _ => false,
                };
                if !model_change {
                    lcp = p
                        .canonical
                        .iter()
                        .zip(cur.canonical.iter())
                        .take_while(|(a, b)| a == b)
                        .count();
                }
                if lcp < ideal_lcp {
                    let si = cur.seg_at(lcp);
                    let pi = p.seg_at(lcp);
                    let cause = if model_change {
                        "model-change"
                    } else if cur.segs[si].kind == SegKind::Tool || p.segs[pi].kind == SegKind::Tool
                    {
                        if tools_reordered(p, &cur) {
                            "tool-reorder"
                        } else {
                            "tool-change"
                        }
                    } else if cur.segs[si].kind.is_system() || p.segs[pi].kind.is_system() {
                        "system-edit"
                    } else {
                        "history-edit"
                    };
                    let vk = volatile_at(&cur, p, lcp);
                    let label = cur.seg_label(si);
                    let lost = ideal_lcp - lcp;
                    if opts.json {
                        if events_count > 0 {
                            events_buf.push(b',');
                        }
                        let vol_json = match vk {
                            Some(k) => format!("\"{}\"", k.as_str()),
                            None => "null".to_string(),
                        };
                        let entry = format!(
                            "{{\"turn\":{},\"offset\":{lcp},\"segment\":\"{label}\",\"cause\":\"{cause}\",\"volatile\":{vol_json},\"lost_bytes\":{lost}}}",
                            requests + 1
                        );
                        events_buf.extend_from_slice(entry.as_bytes());
                    } else {
                        let vol_txt = match vk {
                            Some(k) => format!(" ({})", k.as_str()),
                            None => String::new(),
                        };
                        let entry = format!(
                            "  turn {}  offset {lcp}  {label}  {cause}{vol_txt}  lost {lost} bytes\n",
                            requests + 1
                        );
                        events_buf.extend_from_slice(entry.as_bytes());
                    }
                    events_count += 1;
                }
            }

            requests += 1;
            bytes_total += cn;
            hit_bytes += lcp;
            ideal_hit_bytes += ideal_lcp;
            uncached_bytes += cn - lcp;
            ideal_uncached_bytes += cn - ideal_lcp;
            actual_cost +=
                opts.pricing.read * (lcp as f64) + opts.pricing.write * ((cn - lcp) as f64);
            ideal_cost += opts.pricing.read * (ideal_lcp as f64)
                + opts.pricing.write * ((cn - ideal_lcp) as f64);
            prev = Some(cur);
        }

        lineno += 1;
        match read_bounded_line(reader, &mut line_buf) {
            Ok(got) => have_line = got,
            Err(()) => {
                eprintln!(
                    "agent-hook prefix-audit: {}: line {lineno}: unreadable or over 64 MiB",
                    opts.path
                );
                return (2, Vec::new(), String::new());
            }
        }
    }

    let summary = format!(
        "{}: {requests} requests, {events_count} prefix {}",
        opts.path,
        if events_count == 1 {
            "invalidation"
        } else {
            "invalidations"
        }
    );

    let mut out = Vec::with_capacity(events_buf.len() + 512);
    if opts.json {
        let reuse_json = if ideal_hit_bytes > 0 {
            fmt_json_float((hit_bytes as f64) / (ideal_hit_bytes as f64))
        } else {
            "null".to_string()
        };
        let mult_json = if ideal_cost > 0.0 {
            fmt_json_float(actual_cost / ideal_cost)
        } else {
            "null".to_string()
        };
        let head = format!("{{\"mode\":\"trace\",\"requests\":{requests},\"invalidations\":[");
        out.extend_from_slice(head.as_bytes());
        out.extend_from_slice(&events_buf);
        let tail = format!(
            "],\"bytes_total\":{bytes_total},\"hit_bytes\":{hit_bytes},\"ideal_hit_bytes\":{ideal_hit_bytes},\
             \"uncached_bytes\":{uncached_bytes},\"ideal_uncached_bytes\":{ideal_uncached_bytes},\
             \"reuse\":{reuse_json},\"cost_multiplier\":{mult_json},\
             \"pricing\":{{\"name\":\"{}\",\"read\":{},\"write\":{}}}}}\n",
            opts.pricing.name,
            fmt_json_float(opts.pricing.read),
            fmt_json_float(opts.pricing.write)
        );
        out.extend_from_slice(tail.as_bytes());
    } else {
        out.extend_from_slice(summary.as_bytes());
        out.push(b'\n');
        out.extend_from_slice(&events_buf);
        let reuse_txt = if ideal_hit_bytes > 0 {
            format!("{:.3}", (hit_bytes as f64) / (ideal_hit_bytes as f64))
        } else {
            "null".to_string()
        };
        let mult_txt = if ideal_cost > 0.0 {
            format!("{:.3}", actual_cost / ideal_cost)
        } else {
            "null".to_string()
        };
        let tail = format!(
            "reuse {reuse_txt} of an append-only ideal; uncached {uncached_bytes} bytes (~{} tokens) vs {ideal_uncached_bytes} ideal; cost {mult_txt}x ideal ({}: read {:.2}, write {:.2})\n",
            uncached_bytes / 4,
            opts.pricing.name,
            opts.pricing.read,
            opts.pricing.write
        );
        out.extend_from_slice(tail.as_bytes());
    }

    let rc = if events_count > 0 { 1 } else { 0 };
    (rc, out, summary)
}

fn run_audit_reader<R: BufRead>(opts: &AuditOpts<'_>, reader: &mut R) -> (i32, Vec<u8>, String) {
    let mut first_line = Vec::new();
    let got = match read_bounded_line(reader, &mut first_line) {
        Ok(g) => g,
        Err(()) => {
            eprintln!("agent-hook prefix-audit: {}: unreadable", opts.path);
            return (2, Vec::new(), String::new());
        }
    };

    if got {
        let trimmed = first_line.strip_suffix(b"\n").unwrap_or(&first_line);
        if let Ok(root) = parse_strict(trimmed)
            && root.is_obj()
            && !root.has_dup_keys()
            && matches!(
                pick_member(&root, "messages", Some("contents")),
                MemberLookup::Found(v) if v.as_arr().is_some()
            )
        {
            return audit_trace(opts, reader, first_line);
        }
    }

    // Instruction file: read up to MAX_TEXT + 1 bytes total.
    let mut text = first_line;
    let mut chunk = [0u8; 65536];
    while text.len() <= MAX_TEXT {
        let to_read = (MAX_TEXT + 1 - text.len()).min(chunk.len());
        match reader.read(&mut chunk[..to_read]) {
            Ok(0) => break,
            Ok(n) => text.extend_from_slice(&chunk[..n]),
            Err(_) => {
                eprintln!("agent-hook prefix-audit: {}: unreadable", opts.path);
                return (2, Vec::new(), String::new());
            }
        }
    }
    if text.len() > MAX_TEXT || text.contains(&0) || std::str::from_utf8(&text).is_err() {
        eprintln!(
            "agent-hook prefix-audit: {}: not text (over 4 MiB, a NUL byte or invalid UTF-8)",
            opts.path
        );
        return (2, Vec::new(), String::new());
    }
    audit_text(opts, &text)
}

fn parse_nonneg_finite(s: &str) -> Option<f64> {
    let v = s.parse::<f64>().ok()?;
    if v.is_finite() && v >= 0.0 {
        Some(v)
    } else {
        None
    }
}

pub fn handle_prefix_audit(args: &[String]) -> i32 {
    let mut json = false;
    let mut check = false;
    let mut pricing = PRESETS[0];
    let mut preset_set = false;
    let mut custom_set = false;
    let mut path: Option<&str> = None;
    let mut bad = false;

    let mut i = 0usize;
    while i < args.len() {
        match args[i].as_str() {
            "--json" => {
                json = true;
                i += 1;
            }
            "--check" => {
                check = true;
                i += 1;
            }
            "--pricing" if i + 1 < args.len() => {
                if let Some(p) = PRESETS.iter().find(|p| p.name == args[i + 1]) {
                    pricing = *p;
                    preset_set = true;
                } else {
                    bad = true;
                }
                i += 2;
            }
            "--read" if i + 1 < args.len() => {
                if let Some(v) = parse_nonneg_finite(&args[i + 1]) {
                    pricing.read = v;
                    custom_set = true;
                } else {
                    bad = true;
                }
                i += 2;
            }
            "--write" if i + 1 < args.len() => {
                if let Some(v) = parse_nonneg_finite(&args[i + 1]) {
                    pricing.write = v;
                    custom_set = true;
                } else {
                    bad = true;
                }
                i += 2;
            }
            a if path.is_none() && (!a.starts_with('-') || a == "-") => {
                path = Some(a);
                i += 1;
            }
            _ => {
                bad = true;
                i += 1;
            }
        }
    }

    if custom_set {
        pricing.name = "custom";
    }
    if bad || path.is_none() || (custom_set && preset_set) || pricing.write <= 0.0 {
        eprint!("{AUDIT_USAGE}");
        return if check { 0 } else { 2 };
    }

    let opts = AuditOpts {
        json,
        check,
        pricing,
        path: path.unwrap(),
    };

    let (rc, out, summary) = if opts.path == "-" {
        let stdin = io::stdin();
        let mut reader = BufReader::new(stdin.lock());
        run_audit_reader(&opts, &mut reader)
    } else {
        match File::open(opts.path) {
            Ok(f) => {
                let mut reader = BufReader::new(f);
                run_audit_reader(&opts, &mut reader)
            }
            Err(e) => {
                eprintln!("agent-hook prefix-audit: {}: {e}", opts.path);
                (2, Vec::new(), String::new())
            }
        }
    };

    if opts.check {
        if rc == 1 {
            eprintln!("{summary}");
            return 1;
        }
        return 0;
    }

    if rc != 2 {
        let mut stdout = io::stdout().lock();
        if stdout.write_all(&out).is_err() || stdout.flush().is_err() {
            return 2;
        }
    }
    rc
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detects_volatile_spans_in_instruction_files() {
        let doc = b"# Guide\nGenerated at 2026-12-04T21:15:00\nid=550e8400-e29b-41d4-a716-446655440000\n M src/main.rs\n";
        let spans = scan_volatile_spans(doc);
        assert_eq!(spans.len(), 3);
        assert_eq!(spans[0].kind, SpanKind::Timestamp);
        assert_eq!(spans[1].kind, SpanKind::Uuid);
        assert_eq!(spans[2].kind, SpanKind::GitStatus);
    }

    #[test]
    fn traces_detect_tool_reorder_and_ignore_cache_control() {
        let trace = concat!(
            "{\"model\":\"claude\",\"tools\":[{\"name\":\"a\"},{\"name\":\"b\"}],\"system\":[{\"text\":\"sys\",\"cache_control\":{\"type\":\"ephemeral\"}}],\"messages\":[{\"role\":\"user\",\"content\":\"hi\"}]}\n",
            "{\"model\":\"claude\",\"tools\":[{\"name\":\"b\"},{\"name\":\"a\"}],\"system\":[{\"text\":\"sys\"}],\"messages\":[{\"role\":\"user\",\"content\":\"hi\"},{\"role\":\"assistant\",\"content\":\"ok\"}]}\n",
        );
        let opts = AuditOpts {
            json: true,
            check: false,
            pricing: PRESETS[0],
            path: "-",
        };
        let mut reader = BufReader::new(trace.as_bytes());
        let (rc, out, _) = run_audit_reader(&opts, &mut reader);
        assert_eq!(rc, 1);
        let txt = String::from_utf8(out).unwrap();
        assert!(txt.contains("\"cause\":\"tool-reorder\""));
    }

    #[test]
    fn openai_system_role_message_edit_reports_system_edit() {
        let trace = concat!(
            "{\"model\":\"gpt-5\",\"messages\":[{\"role\":\"system\",\"content\":\"Rules v1\"},{\"role\":\"user\",\"content\":\"hi\"}]}\n",
            "{\"model\":\"gpt-5\",\"messages\":[{\"role\":\"system\",\"content\":\"Rules v2\"},{\"role\":\"user\",\"content\":\"hi\"},{\"role\":\"assistant\",\"content\":\"ok\"}]}\n",
        );
        let opts = AuditOpts {
            json: true,
            check: false,
            pricing: PRESETS[1],
            path: "-",
        };
        let mut reader = BufReader::new(trace.as_bytes());
        let (rc, out, _) = run_audit_reader(&opts, &mut reader);
        assert_eq!(rc, 1);
        let txt = String::from_utf8(out).unwrap();
        assert!(txt.contains("\"segment\":\"messages[0]\""));
        assert!(txt.contains("\"cause\":\"system-edit\""));
    }
}
