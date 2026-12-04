//! Deterministic build, test, and diff output compactor.
//!
//! Removes only two kinds of lines:
//! 1. Consecutive identical copies (runs >= 4).
//! 2. Pass-shaped noise lines of known tools (cargo, pytest, pip, jest, npm, make, C/C++ compile
//!    commands) and generated diff hunks (lockfiles, `.min.js`, `.min.css`, `.map`).
//!
//! Outside generated-diff hunks, every line holding a guard word or a `file:line` location
//! survives verbatim (consecutive identical copies collapse to first + count + last so retry
//! error storms cannot flood context while the exact failure text and count stay visible). Both
//! filter mode (`cmd | agent-hook compact`) and Claude Code `PostToolUse(Bash)` hook mode
//! (`agent-hook compact --hook`) fail open on oversized (> 4 MiB), non-UTF-8, or NUL-containing
//! input.

use crate::strict_json::{MemberLookup, emit_json_string, parse_strict};
use std::io::{self, Read, Write};
use std::sync::OnceLock;

const MAX_STDIN: usize = 4 * 1024 * 1024;
const ESC: u8 = 0x1B;

pub const MODE_PYTEST: u8 = 1 << 0;
pub const MODE_CARGO: u8 = 1 << 1;
pub const MODE_JEST: u8 = 1 << 2;
pub const MODE_MAKE: u8 = 1 << 3;
pub const MODE_DIFF: u8 = 1 << 4;
pub const MODE_AUTO: u8 = MODE_PYTEST | MODE_CARGO | MODE_JEST | MODE_MAKE | MODE_DIFF;

const COMPACT_USAGE: &str =
    "usage: agent-hook compact [--mode auto|pytest|cargo|jest|make|diff] [--hook]\n";

const GUARD_WORDS: &[&[u8]] = &[
    b"error",
    b"fail",
    b"fatal",
    b"panic",
    b"exception",
    b"traceback",
    b"assert",
    b"abort",
    b"warn",
    b"denied",
    b"refused",
    b"not found",
    b"no such",
    b"cannot",
    b"can't",
    b"unable",
    b"invalid",
    b"undefined",
    b"unexpected",
    b"segmentation",
    b"core dumped",
    b"killed",
    b"signal",
    b"timeout",
    b"timed out",
    b"exit",
    b"expected",
    b"mismatch",
    b"conflict",
    b"deprecat",
    b"critical",
    b"missing",
    b"broken",
    b"leak",
    b"overflow",
    b"violation",
    "\u{2717}".as_bytes(),
    "\u{2715}".as_bytes(),
    "\u{2718}".as_bytes(),
    "\u{00D7}".as_bytes(),
    "\u{274C}".as_bytes(),
];

struct GuardTables {
    fold: [u8; 256],
    by_first: [[i8; 8]; 256],
    tri: [u8; 65536 / 8],
}

#[inline]
fn tri_hash(a: u8, b: u8, c: u8) -> usize {
    (((a as usize) << 9) ^ ((b as usize) << 4) ^ (c as usize) ^ ((a as usize) >> 3)) & 0xFFFF
}

fn guard_tables() -> &'static GuardTables {
    static TABLES: OnceLock<GuardTables> = OnceLock::new();
    TABLES.get_or_init(|| {
        let mut fold = [0u8; 256];
        for (i, slot) in fold.iter_mut().enumerate() {
            let c = i as u8;
            *slot = if c.is_ascii_uppercase() { c + 32 } else { c };
        }
        let mut by_first = [[-1i8; 8]; 256];
        let mut tri = [0u8; 65536 / 8];
        for (g, &w) in GUARD_WORDS.iter().enumerate() {
            for v in 0u8..8 {
                for c in 0u16..256 {
                    if w.len() > 2 && (c as u8) != w[2] {
                        continue;
                    }
                    let mut x = [w[0], w[1], c as u8];
                    for (j, byte) in x.iter_mut().enumerate() {
                        if ((v >> j) & 1) != 0 && byte.is_ascii_lowercase() {
                            *byte -= 32;
                        }
                    }
                    let k = tri_hash(x[0], x[1], x[2]);
                    tri[k >> 3] |= 1u8 << (k & 7);
                }
            }
            let row = &mut by_first[w[0] as usize];
            for slot in row.iter_mut() {
                if *slot < 0 {
                    *slot = g as i8;
                    break;
                }
            }
        }
        GuardTables {
            fold,
            by_first,
            tri,
        }
    })
}

fn has_location(s: &[u8]) -> bool {
    let n = s.len();
    if n < 2 {
        return false;
    }
    let mut i = 0usize;
    while i + 1 < n {
        let Some(rel) = s[i..n - 1].iter().position(|&b| b == b':') else {
            return false;
        };
        let p = i + rel;
        if s[p + 1].is_ascii_digit() {
            let mut q = p;
            while q > 0 && s[q - 1] != b' ' && s[q - 1] != b'\t' {
                if s[q - 1] == b'.' || s[q - 1] == b'/' {
                    return true;
                }
                q -= 1;
            }
        }
        i = p + 1;
    }
    false
}

fn has_guard_raw(s: &[u8]) -> bool {
    let t = guard_tables();
    let n = s.len();
    for i in 0..n.saturating_sub(1) {
        let c2 = if i + 2 < n { s[i + 2] } else { 0 };
        let k = tri_hash(s[i], s[i + 1], c2);
        if (t.tri[k >> 3] & (1u8 << (k & 7))) == 0 {
            continue;
        }
        let first = t.fold[s[i] as usize] as usize;
        for &g in &t.by_first[first] {
            if g < 0 {
                break;
            }
            let w = GUARD_WORDS[g as usize];
            if n - i >= w.len()
                && w.iter()
                    .enumerate()
                    .all(|(j, &wb)| t.fold[s[i + j] as usize] == wb)
            {
                return true;
            }
        }
    }
    has_location(s)
}

fn has_guard_noflags(s: &[u8]) -> bool {
    let mut buf = s.to_vec();
    let mut i = 0usize;
    while i < buf.len() {
        if buf[i] == b' ' || buf[i] == b'\t' {
            i += 1;
            continue;
        }
        let mut j = i;
        while j < buf.len() && buf[j] != b' ' && buf[j] != b'\t' {
            j += 1;
        }
        if buf[i] == b'-' {
            buf[i..j].fill(b' ');
        }
        i = j;
    }
    has_guard_raw(&buf)
}

fn strip_progress(s: &[u8]) -> usize {
    let n = s.len();
    if n < 2 || s[n - 1] != b']' || s[n - 2] != b'%' {
        return n;
    }
    let mut i = n - 2;
    let mut digits = 0usize;
    while i > 0 && s[i - 1].is_ascii_digit() && digits < 4 {
        i -= 1;
        digits += 1;
    }
    if !(1..=3).contains(&digits) {
        return n;
    }
    while i > 0 && s[i - 1] == b' ' {
        i -= 1;
    }
    if i == 0 || s[i - 1] != b'[' {
        return n;
    }
    i -= 1;
    let sp = i;
    while i > 0 && s[i - 1] == b' ' {
        i -= 1;
    }
    if i < sp { i } else { n }
}

fn contains_bytes(haystack: &[u8], needle: &[u8]) -> bool {
    if needle.is_empty() {
        return true;
    }
    haystack.windows(needle.len()).any(|w| w == needle)
}

fn starts_any(s: &[u8], prefixes: &[&[u8]]) -> bool {
    prefixes.iter().any(|p| s.starts_with(p))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
enum NoiseClass {
    CargoProgress = 0,
    CargoTestOk = 1,
    PytestPass = 2,
    PytestProgress = 3,
    PipProgress = 4,
    JestPass = 5,
    NpmNoise = 6,
    MakeDir = 7,
    MakeQuiet = 8,
    CompileCmd = 9,
}

const ALL_CLASSES: &[(NoiseClass, u8)] = &[
    (NoiseClass::CargoProgress, MODE_CARGO),
    (NoiseClass::CargoTestOk, MODE_CARGO),
    (NoiseClass::PytestPass, MODE_PYTEST),
    (NoiseClass::PytestProgress, MODE_PYTEST),
    (NoiseClass::PipProgress, MODE_PYTEST),
    (NoiseClass::JestPass, MODE_JEST),
    (NoiseClass::NpmNoise, MODE_JEST),
    (NoiseClass::MakeDir, MODE_MAKE),
    (NoiseClass::MakeQuiet, MODE_MAKE),
    (NoiseClass::CompileCmd, MODE_MAKE),
];

fn class_match(c: NoiseClass, s: &[u8], t: &[u8]) -> bool {
    const CARGO: &[&[u8]] = &[
        b"Compiling ",
        b"Checking ",
        b"Downloaded ",
        b"Downloading ",
        b"Fresh ",
        b"Updating ",
        b"Locking ",
        b"Adding ",
        b"Blocking ",
        b"Building ",
        b"Documenting ",
    ];
    const PIP: &[&[u8]] = &[
        b"Collecting ",
        b"Downloading ",
        b"Using cached ",
        b"Requirement already satisfied: ",
        b"Installing collected packages: ",
    ];
    const JEST: &[&[u8]] = &["\u{2713} ".as_bytes(), "\u{221A} ".as_bytes(), b"PASS "];
    const NPM: &[&[u8]] = &[
        b"npm http ",
        b"npm timing ",
        b"npm sill ",
        b"npm verb ",
        b"npm info ",
    ];
    const QUIET: &[&[u8]] = &[
        b"CC ",
        b"CXX ",
        b"LD ",
        b"AR ",
        b"AS ",
        b"GEN ",
        b"CCLD ",
        b"CXXLD ",
        b"INSTALL ",
        b"RANLIB ",
        b"HOSTCC ",
        b"LINK ",
    ];
    const CC: &[&[u8]] = &[b"cc ", b"gcc ", b"clang ", b"c++ ", b"g++ ", b"clang++ "];

    match c {
        NoiseClass::CargoProgress => starts_any(t, CARGO),
        NoiseClass::CargoTestOk => s.starts_with(b"test ") && s.ends_with(b" ... ok"),
        NoiseClass::PytestPass => {
            contains_bytes(s, b"::") && s[..strip_progress(s)].ends_with(b" PASSED")
        }
        NoiseClass::PytestProgress => {
            let m = strip_progress(t);
            let mut i = 0usize;
            while i < m && t[i] != b' ' && t[i] != b'\t' {
                i += 1;
            }
            let mut j = i;
            while j < m && t[j] == b' ' {
                j += 1;
            }
            let mut k = j;
            while k < m && (t[k] == b'.' || t[k] == b's') {
                k += 1;
            }
            i > 0 && j > i && k > j && k == m
        }
        NoiseClass::PipProgress => starts_any(t, PIP),
        NoiseClass::JestPass => starts_any(t, JEST),
        NoiseClass::NpmNoise => starts_any(s, NPM),
        NoiseClass::MakeDir => {
            s.starts_with(b"make")
                && (contains_bytes(s, b": Entering directory ")
                    || contains_bytes(s, b": Leaving directory "))
        }
        NoiseClass::MakeQuiet => starts_any(t, QUIET),
        NoiseClass::CompileCmd => {
            starts_any(t, CC) && (contains_bytes(s, b" -c ") || contains_bytes(s, b" -o "))
        }
    }
}

fn line_key(s: &[u8], mode: u8) -> Option<NoiseClass> {
    let lead = s
        .iter()
        .position(|&b| b != b' ' && b != b'\t')
        .unwrap_or(s.len());
    let t = &s[lead..];
    for &(class, class_mode) in ALL_CLASSES {
        if (class_mode & mode) == 0 || !class_match(class, s, t) {
            continue;
        }
        let guarded = if class == NoiseClass::CompileCmd {
            has_guard_noflags(s)
        } else {
            has_guard_raw(s)
        };
        return if guarded { None } else { Some(class) };
    }
    None
}

/// Step 1: Drop well-formed ECMA-48 escape sequences (CSI, OSC, and other ESC sequences).
fn strip_escapes(input: &[u8]) -> Vec<u8> {
    let n = input.len();
    let mut out = Vec::with_capacity(n);
    let mut keep = 0usize;
    let mut osc_none = usize::MAX;
    let mut i = 0usize;
    while i < n {
        let Some(rel) = input[i..].iter().position(|&b| b == ESC) else {
            break;
        };
        i += rel;
        let mut j = i + 1;
        let mut end = 0usize;
        if j < n && input[j] == b'[' {
            j += 1;
            while j < n && (0x30..=0x3F).contains(&input[j]) {
                j += 1;
            }
            while j < n && (0x20..=0x2F).contains(&input[j]) {
                j += 1;
            }
            if j < n && (0x40..=0x7E).contains(&input[j]) {
                end = j + 1;
            }
        } else if j < n && input[j] == b']' {
            if i + 2 < osc_none {
                let mut k = i + 2;
                while k < n {
                    if input[k] == 0x07 {
                        end = k + 1;
                        break;
                    }
                    if input[k] == ESC && k + 1 < n && input[k + 1] == b'\\' {
                        end = k + 2;
                        break;
                    }
                    k += 1;
                }
                if end == 0 {
                    osc_none = i + 2;
                }
            }
        } else {
            while j < n && (0x20..=0x2F).contains(&input[j]) {
                j += 1;
            }
            if j < n && (0x30..=0x7E).contains(&input[j]) {
                end = j + 1;
            }
        }
        if end == 0 {
            i += 1;
            continue;
        }
        out.extend_from_slice(&input[keep..i]);
        keep = end;
        i = end;
    }
    out.extend_from_slice(&input[keep..]);
    out
}

enum LineText<'a> {
    Borrowed(&'a [u8]),
    Owned(Vec<u8>),
}

impl<'a> LineText<'a> {
    fn as_bytes(&self) -> &[u8] {
        match self {
            LineText::Borrowed(b) => b,
            LineText::Owned(v) => v.as_slice(),
        }
    }

    fn is_marker(&self) -> bool {
        matches!(self, LineText::Owned(_))
    }
}

struct Line<'a> {
    text: LineText<'a>,
    key: Option<NoiseClass>,
}

/// Step 2: Split on `\n`, and collapse `\r` progress redraws while keeping any guarded piece.
fn split_lines(s: &[u8]) -> Vec<Line<'_>> {
    let mut lines = Vec::new();
    let n = s.len();
    let mut a = 0usize;
    while a < n {
        let b = s[a..].iter().position(|&c| c == b'\n').map_or(n, |p| a + p);
        let mut last_a = 0usize;
        let mut last_len = 0usize;
        let mut pieces = 0usize;
        let mut p = a;
        while p <= b {
            let q = s[p..b]
                .iter()
                .position(|&c| c == b'\r')
                .map_or(b, |r| p + r);
            if q > p {
                if pieces > 0 && has_guard_raw(&s[last_a..last_a + last_len]) {
                    lines.push(Line {
                        text: LineText::Borrowed(&s[last_a..last_a + last_len]),
                        key: None,
                    });
                }
                last_a = p;
                last_len = q - p;
                pieces += 1;
            }
            p = q + 1;
        }
        let final_slice = if pieces > 0 {
            &s[last_a..last_a + last_len]
        } else {
            &s[a..a]
        };
        lines.push(Line {
            text: LineText::Borrowed(final_slice),
            key: None,
        });
        a = b + 1;
    }
    lines
}

fn is_generated_diff_path(s: &[u8]) -> bool {
    const LOCKS: &[&[u8]] = &[
        b"package-lock.json",
        b"npm-shrinkwrap.json",
        b"yarn.lock",
        b"pnpm-lock.yaml",
        b"bun.lock",
        b"Cargo.lock",
        b"poetry.lock",
        b"Pipfile.lock",
        b"uv.lock",
        b"go.sum",
        b"Gemfile.lock",
        b"composer.lock",
        b"flake.lock",
    ];
    let mut found = None;
    for i in 0..=s.len().saturating_sub(3) {
        if &s[i..i + 3] == b" b/" {
            found = Some(i + 3);
        }
    }
    let Some(p) = found else {
        return false;
    };
    let path = &s[p..];
    let base = path
        .iter()
        .rposition(|&b| b == b'/')
        .map_or(0, |idx| idx + 1);
    let fname = &path[base..];
    if LOCKS.contains(&fname) {
        return true;
    }
    path.ends_with(b".min.js") || path.ends_with(b".min.css") || path.ends_with(b".map")
}

/// Step 3: Collapse generated-file diff hunks (>= 4 lines after `+++ `).
fn collapse_generated<'a>(input: Vec<Line<'a>>) -> Vec<Line<'a>> {
    let mut out = Vec::with_capacity(input.len());
    let mut i = 0usize;
    let n = input.len();
    while i < n {
        let bytes = input[i].text.as_bytes();
        if !bytes.starts_with(b"diff --git ") || !is_generated_diff_path(bytes) {
            out.push(Line {
                text: LineText::Borrowed(match &input[i].text {
                    LineText::Borrowed(b) => b,
                    LineText::Owned(_) => unreachable!(),
                }),
                key: None,
            });
            i += 1;
            continue;
        }
        let mut end = i + 1;
        while end < n && !input[end].text.as_bytes().starts_with(b"diff --git ") {
            end += 1;
        }
        let mut h = i + 1;
        while h < end && !input[h].text.as_bytes().starts_with(b"+++ ") {
            h += 1;
        }
        let count = if h < end { end - h - 1 } else { 0 };
        if count < 4 {
            while i < end {
                out.push(Line {
                    text: LineText::Borrowed(match &input[i].text {
                        LineText::Borrowed(b) => b,
                        LineText::Owned(_) => unreachable!(),
                    }),
                    key: None,
                });
                i += 1;
            }
            continue;
        }
        while i <= h {
            out.push(Line {
                text: LineText::Borrowed(match &input[i].text {
                    LineText::Borrowed(b) => b,
                    LineText::Owned(_) => unreachable!(),
                }),
                key: None,
            });
            i += 1;
        }
        let mut add = 0usize;
        let mut del = 0usize;
        while i < end {
            let line = input[i].text.as_bytes();
            if line.first() == Some(&b'+') {
                add += 1;
            } else if line.first() == Some(&b'-') {
                del += 1;
            }
            i += 1;
        }
        let marker = format!("[... {count} lines of generated diff collapsed (+{add} -{del}) ...]");
        out.push(Line {
            text: LineText::Owned(marker.into_bytes()),
            key: None,
        });
    }
    out
}

fn same_key(a: &Line<'_>, b: &Line<'_>) -> bool {
    if a.key != b.key {
        return false;
    }
    a.key.is_some() || a.text.as_bytes() == b.text.as_bytes()
}

pub fn compact_text(input: &[u8], mode: u8) -> Vec<u8> {
    let clean = strip_escapes(input);
    let ends_nl = clean.last() == Some(&b'\n');
    let mut lines = split_lines(&clean);
    if (mode & MODE_DIFF) != 0 {
        lines = collapse_generated(lines);
    }
    for line in &mut lines {
        if !line.text.is_marker() {
            line.key = line_key(line.text.as_bytes(), mode);
        }
    }

    let mut out = Vec::with_capacity(clean.len().min(65536));
    let mut i = 0usize;
    while i < lines.len() {
        let mut j = i + 1;
        while j < lines.len() && same_key(&lines[i], &lines[j]) {
            j += 1;
        }
        let run = j - i;
        if run >= 4 {
            let removed: usize = lines[i + 1..j - 1]
                .iter()
                .map(|l| l.text.as_bytes().len() + 1)
                .sum();
            let marker = format!("[... {} similar lines collapsed ...]", run - 2);
            if marker.len() + 1 < removed {
                out.extend_from_slice(lines[i].text.as_bytes());
                out.push(b'\n');
                out.extend_from_slice(marker.as_bytes());
                out.push(b'\n');
                out.extend_from_slice(lines[j - 1].text.as_bytes());
                out.push(b'\n');
                i = j;
                continue;
            }
        }
        for line in &lines[i..j] {
            out.extend_from_slice(line.text.as_bytes());
            out.push(b'\n');
        }
        i = j;
    }
    if !ends_nl && !out.is_empty() {
        out.pop();
    }
    out
}

/// Read up to `MAX_STDIN + 1` bytes from stdin so oversized inputs can fail open without buffering
/// unbounded memory.
fn read_bounded_stdin() -> io::Result<(Vec<u8>, bool)> {
    let mut stdin = io::stdin().lock();
    let mut buf = Vec::with_capacity(16384);
    let mut chunk = [0u8; 65536];
    let mut more = false;
    loop {
        let remaining = (MAX_STDIN + 1).saturating_sub(buf.len());
        if remaining == 0 {
            more = true;
            break;
        }
        let to_read = remaining.min(chunk.len());
        let n = stdin.read(&mut chunk[..to_read])?;
        if n == 0 {
            break;
        }
        buf.extend_from_slice(&chunk[..n]);
    }
    Ok((buf, more))
}

fn passthrough(prefix: &[u8]) -> i32 {
    let mut stdout = io::stdout().lock();
    if stdout.write_all(prefix).is_err() {
        return 1;
    }
    let mut stdin = io::stdin().lock();
    if io::copy(&mut stdin, &mut stdout).is_err() {
        return 1;
    }
    if stdout.flush().is_err() {
        return 1;
    }
    0
}

fn run_filter(mode: u8) -> i32 {
    let (buf, more) = match read_bounded_stdin() {
        Ok(v) => v,
        Err(_) => return passthrough(&[]),
    };
    if more || buf.len() > MAX_STDIN || buf.contains(&0) || std::str::from_utf8(&buf).is_err() {
        return passthrough(&buf);
    }
    let out = compact_text(&buf, mode);
    let mut stdout = io::stdout().lock();
    if stdout.write_all(&out).is_err() || stdout.flush().is_err() {
        return 1;
    }
    0
}

fn compact_hook_payload(buf: &[u8], mode: u8) -> Option<Vec<u8>> {
    if buf.len() > MAX_STDIN {
        return None;
    }
    let root = parse_strict(buf).ok()?;
    if !root.is_obj() || root.has_dup_keys() {
        return None;
    }
    let MemberLookup::Found(ev) = root.member("hook_event_name") else {
        return None;
    };
    if ev.as_str() != Some("PostToolUse") {
        return None;
    }
    let MemberLookup::Found(tool) = root.member("tool_name") else {
        return None;
    };
    if tool.as_str() != Some("Bash") {
        return None;
    }
    let MemberLookup::Found(resp) = root.member("tool_response") else {
        return None;
    };
    if !resp.is_obj() || resp.has_dup_keys() {
        return None;
    }
    let members = resp.as_obj()?;

    let mut strings = 0usize;
    let mut compacted_stdout: Option<Vec<u8>> = None;
    let mut compacted_stderr: Option<Vec<u8>> = None;

    for (name, target) in [
        ("stdout", &mut compacted_stdout),
        ("stderr", &mut compacted_stderr),
    ] {
        if let MemberLookup::Found(v) = resp.member(name)
            && let Some(s) = v.as_str()
        {
            strings += 1;
            if s.as_bytes().contains(&0) {
                continue;
            }
            let c = compact_text(s.as_bytes(), mode);
            if c.as_slice() != s.as_bytes() {
                *target = Some(c);
            }
        }
    }

    if strings == 0 || (compacted_stdout.is_none() && compacted_stderr.is_none()) {
        return None;
    }

    let mut reply = Vec::with_capacity(buf.len().min(65536));
    reply.extend_from_slice(
        br#"{"hookSpecificOutput":{"hookEventName":"PostToolUse","updatedToolOutput":{"#,
    );
    for (idx, (k, v)) in members.iter().enumerate() {
        if idx > 0 {
            reply.push(b',');
        }
        emit_json_string(&mut reply, k.as_bytes());
        reply.push(b':');
        if k == "stdout"
            && let Some(c) = compacted_stdout.as_deref()
        {
            emit_json_string(&mut reply, c);
        } else if k == "stderr"
            && let Some(c) = compacted_stderr.as_deref()
        {
            emit_json_string(&mut reply, c);
        } else {
            v.emit_compact(&mut reply, None);
        }
    }
    reply.extend_from_slice(b"}}}\n");
    Some(reply)
}

fn run_hook(mode: u8) -> i32 {
    let Ok((buf, more)) = read_bounded_stdin() else {
        return 0;
    };
    if more {
        return 0;
    }
    if let Some(reply) = compact_hook_payload(&buf, mode) {
        let mut stdout = io::stdout().lock();
        let _ = stdout.write_all(&reply);
        let _ = stdout.flush();
    }
    0
}

pub fn handle_compact(args: &[String]) -> i32 {
    let mut mode = MODE_AUTO;
    let mut as_hook = false;
    let mut bad = false;
    let mut i = 0usize;
    while i < args.len() {
        match args[i].as_str() {
            "--hook" => {
                as_hook = true;
                i += 1;
            }
            "--mode" if i + 1 < args.len() => {
                match args[i + 1].as_str() {
                    "auto" => mode = MODE_AUTO,
                    "pytest" => mode = MODE_PYTEST,
                    "cargo" => mode = MODE_CARGO,
                    "jest" => mode = MODE_JEST,
                    "make" => mode = MODE_MAKE,
                    "diff" => mode = MODE_DIFF,
                    _ => bad = true,
                }
                i += 2;
            }
            _ => {
                bad = true;
                i += 1;
            }
        }
    }
    if bad {
        if as_hook {
            return 0;
        }
        eprint!("{COMPACT_USAGE}");
        let _ = passthrough(&[]);
        return 2;
    }
    if as_hook {
        run_hook(mode)
    } else {
        run_filter(mode)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn compacts_cargo_passes_and_keeps_failures() {
        let input = "\
running 7 tests
test a::t1 ... ok
test a::t2 ... ok
test a::t3 ... ok
test a::t4 ... ok
test a::t5 ... ok
test a::fail_case ... FAILED
test a::t6 ... ok
";
        let out = String::from_utf8(compact_text(input.as_bytes(), MODE_AUTO)).unwrap();
        assert!(out.contains("[... 3 similar lines collapsed ...]"));
        assert!(out.contains("test a::fail_case ... FAILED"));
    }

    #[test]
    fn hook_mode_preserves_member_order_and_fails_open_on_dups() {
        let body = format!(
            "{{\"hook_event_name\":\"PostToolUse\",\"tool_name\":\"Bash\",\"tool_response\":{{\"interrupted\":false,\"stdout\":\"{}\\n\",\"stderr\":\"\"}}}}",
            (0..6)
                .map(|i| format!("test t{i} ... ok"))
                .collect::<Vec<_>>()
                .join("\\n")
        );
        let reply =
            String::from_utf8(compact_hook_payload(body.as_bytes(), MODE_AUTO).unwrap()).unwrap();
        let idx_interrupted = reply.find("\"interrupted\":false").unwrap();
        let idx_stdout = reply.find("\"stdout\":").unwrap();
        let idx_stderr = reply.find("\"stderr\":\"\"").unwrap();
        assert!(idx_interrupted < idx_stdout && idx_stdout < idx_stderr);
        assert!(reply.contains("[... 4 similar lines collapsed ...]"));

        // Duplicate key on tool_response must fail open (return None).
        let dup = br#"{"hook_event_name":"PostToolUse","tool_name":"Bash","tool_response":{"stdout":"a\na\na\na\n","stdout":"b\nb\nb\nb\n"}}"#;
        assert!(compact_hook_payload(dup, MODE_AUTO).is_none());
    }
}
