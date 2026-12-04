//! Shared quote-aware shell lexer, heredoc masker, pipeline parser, and FNV-1a helper.

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SimpleCmd {
    pub tokens: Vec<String>,
    pub redirects: Vec<String>,
    pub read_redirects: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Pipeline {
    pub cmds: Vec<SimpleCmd>,
}

#[derive(Debug, Clone)]
pub struct ParseResult {
    pub pipelines: Vec<Pipeline>,
    pub depth_exceeded: bool,
}

#[derive(Debug, Clone)]
pub struct HeredocMaskResult {
    pub masked: String,
    pub unquoted_substitutions: Vec<String>,
    pub unquoted_substitution_spans: Vec<(usize, usize)>,
    pub depth_exceeded: bool,
}

#[derive(Debug, Clone)]
struct PendingHeredoc {
    delim: String,
    quoted: bool,
    strip_tabs: bool,
    body_start: Option<usize>,
    body_end: usize,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CaseState {
    ExpectWord,
    ExpectIn,
    InPatternStart,
    InPatternCont,
    InBody,
}

#[derive(Debug, Clone, Copy)]
struct CaseFrame {
    depth: u32,
    state: CaseState,
}

#[derive(Debug, Clone)]
struct PendingDelim {
    delim: String,
    quoted: bool,
    strip_tabs: bool,
    in_double: bool,
    saw_delim: bool,
}

#[derive(Debug, Clone)]
enum HeredocQuoteCtx {
    Single,
    AnsiSingle,
    Double,
    CmdSubst {
        paren_depth: u32,
        case_stack: Vec<CaseFrame>,
        at_cmd_pos: bool,
    },
    Arith {
        paren_depth: u32,
    },
    ParamExp {
        brace_depth: u32,
    },
    Bracket {
        bracket_depth: u32,
    },
    Backtick,
}

pub fn fnv1a_update(h: &mut u64, bytes: &[u8]) {
    for &b in bytes {
        *h ^= b as u64;
        *h = h.wrapping_mul(0x100000001b3);
    }
}

pub fn fnv1a_hex(bytes: &[u8]) -> String {
    let mut h: u64 = 0xcbf29ce484222325;
    fnv1a_update(&mut h, bytes);
    format!("{h:016x}")
}

/// Mask heredoc bodies with ASCII spaces of identical byte length so byte offsets stay valid.
/// Carries single/double quote state across lines, parses full POSIX delimiters, and extracts
/// any `$(...)` / `` `...` `` substitutions inside unquoted heredoc bodies.
pub fn mask_heredoc_bodies_detailed(command: &str) -> HeredocMaskResult {
    let mut out = String::with_capacity(command.len());
    let mut pending: Vec<PendingHeredoc> = Vec::new();
    let mut pending_delim: Option<PendingDelim> = None;
    let mut unquoted_substitutions = Vec::new();
    let mut unquoted_substitution_spans = Vec::new();
    let mut depth_exceeded = false;
    let mut quote_stack: Vec<HeredocQuoteCtx> = Vec::new();
    let mut offset = 0usize;

    for (idx, line) in command.split('\n').enumerate() {
        if idx > 0 {
            out.push('\n');
            offset += 1;
        }
        let line_start = offset;
        let line_end = line_start + line.len();
        offset = line_end;

        if pending_delim.is_none() && !pending.is_empty() {
            for _ in 0..line.len() {
                out.push(' ');
            }
            let line_no_cr = line.strip_suffix('\r').unwrap_or(line);
            let candidate = if pending[0].strip_tabs {
                line_no_cr.trim_start_matches('\t')
            } else {
                line_no_cr
            };
            if candidate == pending[0].delim {
                let finished = pending.remove(0);
                if !finished.quoted
                    && let Some(bs) = finished.body_start
                    && bs < finished.body_end
                    && !collect_inline_substitutions(
                        command,
                        bs,
                        finished.body_end,
                        &mut unquoted_substitutions,
                        &mut unquoted_substitution_spans,
                    )
                {
                    depth_exceeded = true;
                }
            } else if !pending[0].quoted {
                if pending[0].body_start.is_none() {
                    pending[0].body_start = Some(line_start);
                }
                pending[0].body_end = line_end;
            }
            continue;
        }
        out.push_str(line);
        extract_heredoc_delims_stateful(line, &mut quote_stack, &mut pending_delim, &mut pending);
    }

    if let Some(pd) = pending_delim
        && pd.saw_delim
    {
        pending.push(PendingHeredoc {
            delim: pd.delim,
            quoted: pd.quoted,
            strip_tabs: pd.strip_tabs,
            body_start: None,
            body_end: 0,
        });
    }

    for unclosed in pending {
        if !unclosed.quoted
            && let Some(bs) = unclosed.body_start
            && bs < unclosed.body_end
            && !collect_inline_substitutions(
                command,
                bs,
                unclosed.body_end,
                &mut unquoted_substitutions,
                &mut unquoted_substitution_spans,
            )
        {
            depth_exceeded = true;
        }
    }

    HeredocMaskResult {
        masked: out,
        unquoted_substitutions,
        unquoted_substitution_spans,
        depth_exceeded,
    }
}

fn collect_inline_substitutions(
    full_text: &str,
    range_start: usize,
    range_end: usize,
    out: &mut Vec<String>,
    spans: &mut Vec<(usize, usize)>,
) -> bool {
    let slice = &full_text[range_start..range_end];
    let bytes = slice.as_bytes();
    let len = bytes.len();
    let mut i = 0;
    while i < len {
        if bytes[i] == b'\\'
            && i + 1 < len
            && let Some(ch) = slice[i + 1..].chars().next()
        {
            i += 1 + ch.len_utf8();
            continue;
        }
        if bytes[i] == b'$' && bytes.get(i + 1) == Some(&b'(') && bytes.get(i + 2) != Some(&b'(') {
            if let Some((sub, next_i)) = scan_cmd_subst(slice, i + 2) {
                out.push(sub.to_string());
                spans.push((range_start + i + 2, range_start + i + 2 + sub.len()));
                i = next_i;
                continue;
            }
            return false;
        }
        if bytes[i] == b'`'
            && let Some((sub, next_i)) = scan_backtick_subst(slice, i + 1)
        {
            out.push(unescape_backtick(sub, false));
            spans.push((range_start + i + 1, range_start + i + 1 + sub.len()));
            i = next_i;
            continue;
        }
        if let Some(ch) = slice[i..].chars().next() {
            i += ch.len_utf8();
        } else {
            i += 1;
        }
    }
    true
}

/// Decode a Bash ANSI-C single-quoted string starting at the first byte after `$'`.
/// Locates the unescaped closing `'` first (matching Bash tokenization), then decodes escapes
/// strictly within the slice (truncating at the first NUL byte).
pub fn decode_ansi_c(src: &str, start_after_quote: usize) -> (String, usize) {
    let bytes = src.as_bytes();
    let len = bytes.len();

    let mut end = start_after_quote;
    while end < len {
        if bytes[end] == b'\\' && end + 1 < len {
            if let Some(ch) = src[end + 1..].chars().next() {
                end += 1 + ch.len_utf8();
            } else {
                end += 1;
            }
            continue;
        }
        if bytes[end] == b'\'' {
            break;
        }
        if let Some(ch) = src[end..].chars().next() {
            end += ch.len_utf8();
        } else {
            end += 1;
        }
    }
    let next_i = if end < len && bytes[end] == b'\'' {
        end + 1
    } else {
        len
    };

    let body = &src[start_after_quote..end];
    let bbytes = body.as_bytes();
    let blen = bbytes.len();
    let mut i = 0;
    let mut out = String::new();
    let mut truncated = false;

    while i < blen {
        let b = bbytes[i];
        if b == b'\\' && i + 1 < blen {
            i += 1;
            let esc = bbytes[i];
            match esc {
                b'a' => {
                    if !truncated {
                        out.push('\x07');
                    }
                    i += 1;
                }
                b'b' => {
                    if !truncated {
                        out.push('\x08');
                    }
                    i += 1;
                }
                b'e' | b'E' => {
                    if !truncated {
                        out.push('\x1b');
                    }
                    i += 1;
                }
                b'f' => {
                    if !truncated {
                        out.push('\x0c');
                    }
                    i += 1;
                }
                b'n' => {
                    if !truncated {
                        out.push('\n');
                    }
                    i += 1;
                }
                b'r' => {
                    if !truncated {
                        out.push('\r');
                    }
                    i += 1;
                }
                b't' => {
                    if !truncated {
                        out.push('\t');
                    }
                    i += 1;
                }
                b'v' => {
                    if !truncated {
                        out.push('\x0b');
                    }
                    i += 1;
                }
                b'\\' | b'\'' | b'"' | b'?' => {
                    if !truncated {
                        out.push(esc as char);
                    }
                    i += 1;
                }
                b'x' => {
                    i += 1;
                    let hex_start = i;
                    while i < blen && i - hex_start < 2 && bbytes[i].is_ascii_hexdigit() {
                        i += 1;
                    }
                    if i > hex_start
                        && let Ok(val) = u8::from_str_radix(&body[hex_start..i], 16)
                    {
                        if val == 0 {
                            truncated = true;
                        } else if !truncated {
                            out.push(val as char);
                        }
                    } else if !truncated {
                        out.push_str("\\x");
                    }
                }
                b'u' | b'U' => {
                    let max_digits = if esc == b'u' { 4 } else { 8 };
                    i += 1;
                    let hex_start = i;
                    while i < blen && i - hex_start < max_digits && bbytes[i].is_ascii_hexdigit() {
                        i += 1;
                    }
                    if i > hex_start
                        && let Ok(val) = u32::from_str_radix(&body[hex_start..i], 16)
                        && let Some(ch) = char::from_u32(val)
                    {
                        if val == 0 {
                            truncated = true;
                        } else if !truncated {
                            out.push(ch);
                        }
                    } else if !truncated {
                        out.push('\\');
                        out.push(esc as char);
                        out.push_str(&body[hex_start..i]);
                    }
                }
                b'0'..=b'7' => {
                    let oct_start = i;
                    while i < blen && i - oct_start < 3 && (b'0'..=b'7').contains(&bbytes[i]) {
                        i += 1;
                    }
                    if let Ok(val) = u16::from_str_radix(&body[oct_start..i], 8) {
                        let byte = (val & 0xff) as u8;
                        if byte == 0 {
                            truncated = true;
                        } else if !truncated {
                            out.push(byte as char);
                        }
                    }
                }
                b'c' => {
                    if i + 1 < blen {
                        if bbytes[i + 1] == b'\\' && i + 2 < blen && bbytes[i + 2] == b'\\' {
                            if !truncated {
                                out.push('\x1c');
                            }
                            i += 3;
                        } else if let Some(ch) = body[i + 1..].chars().next() {
                            let ctrl = bbytes[i + 1].to_ascii_uppercase() ^ 0x40;
                            if ctrl == 0 {
                                truncated = true;
                            } else if !truncated {
                                out.push(ctrl as char);
                            }
                            i += 1 + ch.len_utf8();
                        } else {
                            i += 1;
                        }
                    } else {
                        if !truncated {
                            out.push_str("\\c");
                        }
                        i += 1;
                    }
                }
                _ => {
                    if !truncated {
                        out.push('\\');
                    }
                    if let Some(ch) = body[i..].chars().next() {
                        if !truncated {
                            out.push(ch);
                        }
                        i += ch.len_utf8();
                    } else {
                        i += 1;
                    }
                }
            }
            continue;
        }
        if let Some(ch) = body[i..].chars().next() {
            if ch == '\0' {
                truncated = true;
            } else if !truncated {
                out.push(ch);
            }
            i += ch.len_utf8();
        } else {
            i += 1;
        }
    }
    (out, next_i)
}

fn unescape_backtick(raw: &str, in_double: bool) -> String {
    let mut out = String::with_capacity(raw.len());
    let len = raw.len();
    let mut i = 0;
    while i < len {
        let ch = raw[i..].chars().next().unwrap();
        if ch == '\\' && i + 1 < len {
            let next = raw[i + 1..].chars().next().unwrap();
            if matches!(next, '$' | '`' | '\\') || (in_double && next == '"') {
                out.push(next);
                i += 1 + next.len_utf8();
                continue;
            }
        }
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

fn is_cmd_pos_keyword(word: &str) -> bool {
    matches!(
        word,
        "if" | "then" | "elif" | "else" | "while" | "until" | "do" | "!" | "{"
    )
}

fn is_in_case_pattern(case_stack: &[CaseFrame], depth: u32) -> bool {
    case_stack.last().is_some_and(|top| {
        top.depth == depth
            && matches!(
                top.state,
                CaseState::InPatternStart | CaseState::InPatternCont
            )
    })
}

fn advance_case_nonword_token(case_stack: &mut [CaseFrame], depth: u32) {
    if let Some(top) = case_stack.last_mut()
        && top.depth == depth
    {
        match top.state {
            CaseState::ExpectWord => top.state = CaseState::ExpectIn,
            CaseState::InPatternStart => top.state = CaseState::InPatternCont,
            _ => {}
        }
    }
}

fn update_case_keyword(
    word: &str,
    depth: u32,
    at_cmd_pos: &mut bool,
    case_stack: &mut Vec<CaseFrame>,
) {
    if let Some(top) = case_stack.last_mut()
        && top.depth == depth
    {
        match top.state {
            CaseState::ExpectWord => {
                top.state = CaseState::ExpectIn;
                *at_cmd_pos = false;
                return;
            }
            CaseState::ExpectIn => {
                if word == "in" {
                    top.state = CaseState::InPatternStart;
                }
                *at_cmd_pos = false;
                return;
            }
            CaseState::InPatternStart => {
                if word == "esac" {
                    case_stack.pop();
                } else {
                    top.state = CaseState::InPatternCont;
                }
                *at_cmd_pos = false;
                return;
            }
            CaseState::InPatternCont => {
                *at_cmd_pos = false;
                return;
            }
            CaseState::InBody => {}
        }
    }

    let was_cmd_pos = *at_cmd_pos;
    match word {
        "case" if was_cmd_pos => {
            case_stack.push(CaseFrame {
                depth,
                state: CaseState::ExpectWord,
            });
            *at_cmd_pos = false;
        }
        "esac"
            if was_cmd_pos
                && case_stack
                    .last()
                    .is_some_and(|top| top.depth == depth && top.state == CaseState::InBody) =>
        {
            case_stack.pop();
            *at_cmd_pos = false;
        }
        _ => {
            *at_cmd_pos = is_cmd_pos_keyword(word);
        }
    }
}

pub fn scan_arith_subst(text: &str, start: usize) -> Option<(&str, usize)> {
    scan_arith_subst_depth(text, start, 0)
}

fn scan_param_exp_depth(text: &str, start: usize, rec_depth: u8) -> Option<(&str, usize)> {
    if rec_depth > MAX_SCAN_DEPTH {
        return None;
    }
    let bytes = text.as_bytes();
    let len = bytes.len();
    let mut i = start;
    let mut brace_depth = 1u32;
    let mut in_single = false;
    let mut in_ansi_single = false;
    let mut in_double = false;

    while i < len {
        let b = bytes[i];
        if in_single {
            if b == b'\'' {
                in_single = false;
            }
            if let Some(ch) = text[i..].chars().next() {
                i += ch.len_utf8();
            } else {
                i += 1;
            }
            continue;
        }
        if in_ansi_single {
            if b == b'\\'
                && i + 1 < len
                && let Some(ch) = text[i + 1..].chars().next()
            {
                i += 1 + ch.len_utf8();
                continue;
            }
            if b == b'\'' {
                in_ansi_single = false;
            }
            if let Some(ch) = text[i..].chars().next() {
                i += ch.len_utf8();
            } else {
                i += 1;
            }
            continue;
        }
        if in_double {
            if b == b'\\'
                && i + 1 < len
                && let Some(ch) = text[i + 1..].chars().next()
            {
                i += 1 + ch.len_utf8();
                continue;
            }
            if b == b'"' {
                in_double = false;
                i += 1;
                continue;
            }
            if b == b'$' && bytes.get(i + 1) == Some(&b'{') {
                let (_, next_i) = scan_param_exp_depth(text, i + 2, rec_depth + 1)?;
                i = next_i;
                continue;
            }
            if b == b'$' && bytes.get(i + 1) == Some(&b'(') {
                let (_, next_i) = if bytes.get(i + 2) == Some(&b'(') {
                    scan_arith_subst_depth(text, i + 3, rec_depth + 1)?
                } else {
                    scan_cmd_subst_depth(text, i + 2, rec_depth + 1)?
                };
                i = next_i;
                continue;
            }
            if b == b'`'
                && let Some((_, next_i)) = scan_backtick_subst(text, i + 1)
            {
                i = next_i;
                continue;
            }
            if let Some(ch) = text[i..].chars().next() {
                i += ch.len_utf8();
            } else {
                i += 1;
            }
            continue;
        }

        match b {
            b'$' if bytes.get(i + 1) == Some(&b'\'') => {
                in_ansi_single = true;
                i += 2;
            }
            b'$' if bytes.get(i + 1) == Some(&b'{') => {
                brace_depth += 1;
                i += 2;
            }
            b'$' if bytes.get(i + 1) == Some(&b'(') && bytes.get(i + 2) == Some(&b'(') => {
                let (_, next_i) = scan_arith_subst_depth(text, i + 3, rec_depth + 1)?;
                i = next_i;
            }
            b'$' if bytes.get(i + 1) == Some(&b'(') => {
                let (_, next_i) = scan_cmd_subst_depth(text, i + 2, rec_depth + 1)?;
                i = next_i;
            }
            b'\'' => {
                in_single = true;
                i += 1;
            }
            b'"' => {
                in_double = true;
                i += 1;
            }
            b'\\' => {
                if let Some(ch) = text.get(i + 1..).and_then(|s| s.chars().next()) {
                    i += 1 + ch.len_utf8();
                } else {
                    i += 1;
                }
            }
            b'`' => {
                if let Some((_, next_i)) = scan_backtick_subst(text, i + 1) {
                    i = next_i;
                } else {
                    i += 1;
                }
            }
            b'}' => {
                brace_depth -= 1;
                if brace_depth == 0 {
                    return Some((&text[start..i], i + 1));
                }
                i += 1;
            }
            _ => {
                if let Some(ch) = text[i..].chars().next() {
                    i += ch.len_utf8();
                } else {
                    i += 1;
                }
            }
        }
    }
    Some((&text[start..], len))
}

fn scan_arith_subst_depth(text: &str, start: usize, rec_depth: u8) -> Option<(&str, usize)> {
    if rec_depth > MAX_SCAN_DEPTH {
        return None;
    }
    let bytes = text.as_bytes();
    let len = bytes.len();
    let mut i = start;
    let mut depth = 2u32;
    let mut in_single = false;
    let mut in_ansi_single = false;
    let mut in_double = false;

    while i < len {
        let b = bytes[i];
        if in_single {
            if b == b'\'' {
                in_single = false;
            }
            if let Some(ch) = text[i..].chars().next() {
                i += ch.len_utf8();
            } else {
                i += 1;
            }
            continue;
        }
        if in_ansi_single {
            if b == b'\\'
                && i + 1 < len
                && let Some(ch) = text[i + 1..].chars().next()
            {
                i += 1 + ch.len_utf8();
                continue;
            }
            if b == b'\'' {
                in_ansi_single = false;
            }
            if let Some(ch) = text[i..].chars().next() {
                i += ch.len_utf8();
            } else {
                i += 1;
            }
            continue;
        }
        if in_double {
            if b == b'\\'
                && i + 1 < len
                && let Some(ch) = text[i + 1..].chars().next()
            {
                i += 1 + ch.len_utf8();
                continue;
            }
            if b == b'"' {
                in_double = false;
                i += 1;
                continue;
            }
            if b == b'$' && bytes.get(i + 1) == Some(&b'{') {
                let (_, next_i) = scan_param_exp_depth(text, i + 2, rec_depth + 1)?;
                i = next_i;
                continue;
            }
            if b == b'$' && bytes.get(i + 1) == Some(&b'(') {
                let (_, next_i) = if bytes.get(i + 2) == Some(&b'(') {
                    scan_arith_subst_depth(text, i + 3, rec_depth + 1)?
                } else {
                    scan_cmd_subst_depth(text, i + 2, rec_depth + 1)?
                };
                i = next_i;
                continue;
            }
            if b == b'`'
                && let Some((_, next_i)) = scan_backtick_subst(text, i + 1)
            {
                i = next_i;
                continue;
            }
            if let Some(ch) = text[i..].chars().next() {
                i += ch.len_utf8();
            } else {
                i += 1;
            }
            continue;
        }

        match b {
            b'$' if bytes.get(i + 1) == Some(&b'\'') => {
                in_ansi_single = true;
                i += 2;
            }
            b'$' if bytes.get(i + 1) == Some(&b'(') && bytes.get(i + 2) == Some(&b'(') => {
                let (_, next_i) = scan_arith_subst_depth(text, i + 3, rec_depth + 1)?;
                i = next_i;
            }
            b'$' if bytes.get(i + 1) == Some(&b'(') => {
                let (_, next_i) = scan_cmd_subst_depth(text, i + 2, rec_depth + 1)?;
                i = next_i;
            }
            b'\'' => {
                in_single = true;
                i += 1;
            }
            b'"' => {
                in_double = true;
                i += 1;
            }
            b'\\' => {
                if let Some(ch) = text.get(i + 1..).and_then(|s| s.chars().next()) {
                    i += 1 + ch.len_utf8();
                } else {
                    i += 1;
                }
            }
            b'`' => {
                if let Some((_, next_i)) = scan_backtick_subst(text, i + 1) {
                    i = next_i;
                } else {
                    i += 1;
                }
            }
            b'(' => {
                depth += 1;
                i += 1;
            }
            b')' => {
                depth -= 1;
                if depth == 0 {
                    return Some((&text[start..i], i + 1));
                }
                i += 1;
            }
            _ => {
                if let Some(ch) = text[i..].chars().next() {
                    i += ch.len_utf8();
                } else {
                    i += 1;
                }
            }
        }
    }
    Some((&text[start..], len))
}

const MAX_SCAN_DEPTH: u8 = 12;

/// Scan from the first byte after `$(` to its matching `)`, respecting nested quotes, escapes,
/// ANSI-C `$'...'`, `#` comments, `case ... esac` patterns, and nested parens/substitutions.
/// Returns `None` if recursive command-substitution nesting exceeds `MAX_SCAN_DEPTH`.
pub fn scan_cmd_subst(text: &str, start: usize) -> Option<(&str, usize)> {
    scan_cmd_subst_depth(text, start, 0)
}

fn scan_cmd_subst_depth(text: &str, start: usize, rec_depth: u8) -> Option<(&str, usize)> {
    if rec_depth > MAX_SCAN_DEPTH {
        return None;
    }
    let bytes = text.as_bytes();
    let len = bytes.len();
    let mut i = start;
    let mut depth = 1u32;
    let mut in_single = false;
    let mut in_ansi_single = false;
    let mut in_double = false;
    let mut at_word_start = true;
    let mut at_cmd_pos = true;
    let mut word_start: Option<usize> = None;
    let mut case_stack: Vec<CaseFrame> = Vec::new();

    let flush_word = |end_idx: usize,
                      word_start: &mut Option<usize>,
                      depth: u32,
                      at_cmd_pos: &mut bool,
                      case_stack: &mut Vec<CaseFrame>| {
        if let Some(ws) = word_start.take() {
            update_case_keyword(&text[ws..end_idx], depth, at_cmd_pos, case_stack);
        }
    };

    while i < len {
        let b = bytes[i];
        if in_single {
            if b == b'\'' {
                in_single = false;
                at_word_start = false;
            }
            if let Some(ch) = text[i..].chars().next() {
                i += ch.len_utf8();
            } else {
                i += 1;
            }
            continue;
        }
        if in_ansi_single {
            if b == b'\\'
                && i + 1 < len
                && let Some(ch) = text[i + 1..].chars().next()
            {
                i += 1 + ch.len_utf8();
                continue;
            }
            if b == b'\'' {
                in_ansi_single = false;
                at_word_start = false;
            }
            if let Some(ch) = text[i..].chars().next() {
                i += ch.len_utf8();
            } else {
                i += 1;
            }
            continue;
        }
        if in_double {
            if b == b'\\'
                && i + 1 < len
                && let Some(ch) = text[i + 1..].chars().next()
            {
                i += 1 + ch.len_utf8();
                continue;
            }
            if b == b'"' {
                in_double = false;
                at_word_start = false;
                i += 1;
                continue;
            }
            if b == b'$' && bytes.get(i + 1) == Some(&b'{') {
                let (_, next_i) = scan_param_exp_depth(text, i + 2, rec_depth + 1)?;
                i = next_i;
                continue;
            }
            if b == b'$' && bytes.get(i + 1) == Some(&b'(') {
                let (_, next_i) = if bytes.get(i + 2) == Some(&b'(') {
                    scan_arith_subst_depth(text, i + 3, rec_depth + 1)?
                } else {
                    scan_cmd_subst_depth(text, i + 2, rec_depth + 1)?
                };
                i = next_i;
                continue;
            }
            if b == b'`'
                && let Some((_, next_i)) = scan_backtick_subst(text, i + 1)
            {
                i = next_i;
                continue;
            }
            if let Some(ch) = text[i..].chars().next() {
                i += ch.len_utf8();
            } else {
                i += 1;
            }
            continue;
        }

        match b {
            b'$' if bytes.get(i + 1) == Some(&b'{') => {
                word_start = None;
                at_word_start = false;
                at_cmd_pos = false;
                advance_case_nonword_token(&mut case_stack, depth);
                let (_, next_i) = scan_param_exp_depth(text, i + 2, rec_depth + 1)?;
                i = next_i;
            }
            b'$' if bytes.get(i + 1) == Some(&b'\'') => {
                word_start = None;
                in_ansi_single = true;
                at_word_start = false;
                at_cmd_pos = false;
                advance_case_nonword_token(&mut case_stack, depth);
                i += 2;
            }
            b'$' if bytes.get(i + 1) == Some(&b'(') && bytes.get(i + 2) == Some(&b'(') => {
                word_start = None;
                at_word_start = false;
                at_cmd_pos = false;
                advance_case_nonword_token(&mut case_stack, depth);
                let (_, next_i) = scan_arith_subst_depth(text, i + 3, rec_depth + 1)?;
                i = next_i;
            }
            b'$' if bytes.get(i + 1) == Some(&b'(') => {
                word_start = None;
                at_word_start = false;
                at_cmd_pos = false;
                advance_case_nonword_token(&mut case_stack, depth);
                let (_, next_i) = scan_cmd_subst_depth(text, i + 2, rec_depth + 1)?;
                i = next_i;
            }
            b'\'' => {
                word_start = None;
                in_single = true;
                at_word_start = false;
                at_cmd_pos = false;
                advance_case_nonword_token(&mut case_stack, depth);
                i += 1;
            }
            b'"' => {
                word_start = None;
                in_double = true;
                at_word_start = false;
                at_cmd_pos = false;
                advance_case_nonword_token(&mut case_stack, depth);
                i += 1;
            }
            b'\\' => {
                word_start = None;
                at_word_start = false;
                at_cmd_pos = false;
                advance_case_nonword_token(&mut case_stack, depth);
                if let Some(ch) = text.get(i + 1..).and_then(|s| s.chars().next()) {
                    i += 1 + ch.len_utf8();
                } else {
                    i += 1;
                }
            }
            b'`' => {
                word_start = None;
                at_word_start = false;
                at_cmd_pos = false;
                advance_case_nonword_token(&mut case_stack, depth);
                if let Some((_, next_i)) = scan_backtick_subst(text, i + 1) {
                    i = next_i;
                } else {
                    i += 1;
                }
            }
            b'#' if at_word_start => {
                word_start = None;
                while i < len && bytes[i] != b'\n' {
                    i += 1;
                }
                if i < len && bytes[i] == b'\n' {
                    i += 1;
                    if !is_in_case_pattern(&case_stack, depth) {
                        at_cmd_pos = true;
                    }
                }
                at_word_start = true;
            }
            b' ' | b'\t' | b'\r' => {
                flush_word(i, &mut word_start, depth, &mut at_cmd_pos, &mut case_stack);
                at_word_start = true;
                i += 1;
            }
            b'\n' => {
                flush_word(i, &mut word_start, depth, &mut at_cmd_pos, &mut case_stack);
                at_word_start = true;
                if !is_in_case_pattern(&case_stack, depth) {
                    at_cmd_pos = true;
                }
                i += 1;
            }
            b';' => {
                flush_word(i, &mut word_start, depth, &mut at_cmd_pos, &mut case_stack);
                at_word_start = true;
                at_cmd_pos = true;
                if bytes.get(i + 1) == Some(&b';') {
                    if let Some(top) = case_stack.last_mut()
                        && top.depth == depth
                        && top.state == CaseState::InBody
                    {
                        top.state = CaseState::InPatternStart;
                    }
                    i += if bytes.get(i + 2) == Some(&b'&') {
                        3
                    } else {
                        2
                    };
                } else if bytes.get(i + 1) == Some(&b'&') {
                    if let Some(top) = case_stack.last_mut()
                        && top.depth == depth
                        && top.state == CaseState::InBody
                    {
                        top.state = CaseState::InPatternStart;
                    }
                    i += 2;
                } else {
                    i += 1;
                }
            }
            b'|' => {
                flush_word(i, &mut word_start, depth, &mut at_cmd_pos, &mut case_stack);
                at_word_start = true;
                if let Some(top) = case_stack.last_mut()
                    && top.depth == depth
                    && matches!(
                        top.state,
                        CaseState::InPatternStart | CaseState::InPatternCont
                    )
                {
                    top.state = CaseState::InPatternCont;
                    at_cmd_pos = false;
                } else {
                    at_cmd_pos = true;
                }
                i += 1;
            }
            b'&' => {
                flush_word(i, &mut word_start, depth, &mut at_cmd_pos, &mut case_stack);
                at_word_start = true;
                if !is_in_case_pattern(&case_stack, depth) {
                    at_cmd_pos = true;
                }
                i += 1;
            }
            b'(' => {
                flush_word(i, &mut word_start, depth, &mut at_cmd_pos, &mut case_stack);
                at_word_start = true;
                if let Some(top) = case_stack.last_mut()
                    && top.depth == depth
                    && matches!(
                        top.state,
                        CaseState::InPatternStart | CaseState::InPatternCont
                    )
                {
                    top.state = CaseState::InPatternCont;
                } else {
                    depth += 1;
                    at_cmd_pos = true;
                }
                i += 1;
            }
            b')' => {
                flush_word(i, &mut word_start, depth, &mut at_cmd_pos, &mut case_stack);
                at_word_start = true;
                if let Some(top) = case_stack.last_mut()
                    && top.depth == depth
                    && matches!(
                        top.state,
                        CaseState::InPatternStart | CaseState::InPatternCont
                    )
                {
                    top.state = CaseState::InBody;
                    at_cmd_pos = true;
                    i += 1;
                    continue;
                }
                depth -= 1;
                if depth == 0 {
                    return Some((&text[start..i], i + 1));
                }
                at_cmd_pos = true;
                i += 1;
            }
            _ => {
                if at_word_start {
                    word_start = Some(i);
                    at_word_start = false;
                }
                if let Some(ch) = text[i..].chars().next() {
                    i += ch.len_utf8();
                } else {
                    i += 1;
                }
            }
        }
    }
    Some((&text[start..], len))
}

pub fn scan_backtick_subst(text: &str, start: usize) -> Option<(&str, usize)> {
    let bytes = text.as_bytes();
    let len = bytes.len();
    let mut i = start;
    while i < len {
        if bytes[i] == b'\\'
            && i + 1 < len
            && let Some(ch) = text[i + 1..].chars().next()
        {
            i += 1 + ch.len_utf8();
            continue;
        }
        if bytes[i] == b'`' {
            return Some((&text[start..i], i + 1));
        }
        if let Some(ch) = text[i..].chars().next() {
            i += ch.len_utf8();
        } else {
            i += 1;
        }
    }
    Some((&text[start..], len))
}

fn has_array_assignment_bracket(line: &str, open_idx: usize) -> bool {
    let bytes = line.as_bytes();
    let len = bytes.len();
    let mut i = open_idx + 1;
    let mut depth = 1u32;
    let mut in_single = false;
    let mut in_double = false;
    while i < len {
        let b = bytes[i];
        if in_single {
            if b == b'\'' {
                in_single = false;
            }
            i += 1;
            continue;
        }
        if in_double {
            if b == b'\\' && i + 1 < len {
                i += 2;
                continue;
            }
            if b == b'"' {
                in_double = false;
            }
            i += 1;
            continue;
        }
        match b {
            b'\'' => in_single = true,
            b'"' => in_double = true,
            b'\\' if i + 1 < len => {
                i += 2;
                continue;
            }
            b'[' => depth += 1,
            b']' => {
                depth -= 1;
                if depth == 0 {
                    return bytes.get(i + 1) == Some(&b'=')
                        || (bytes.get(i + 1) == Some(&b'+') && bytes.get(i + 2) == Some(&b'='));
                }
            }
            _ => {}
        }
        i += 1;
    }
    false
}

fn consume_heredoc_delim_segment(line: &str, mut i: usize, pd: &mut PendingDelim) -> (usize, bool) {
    let bytes = line.as_bytes();
    let len = bytes.len();
    while i < len {
        if pd.in_double {
            if bytes[i] == b'"' {
                pd.in_double = false;
                i += 1;
                continue;
            }
            if bytes[i] == b'\\' {
                if i + 1 == len || (i + 2 == len && bytes[i + 1] == b'\r') {
                    return (len, true);
                }
                let ch = line[i + 1..].chars().next().unwrap();
                if matches!(ch, '"' | '\\' | '$' | '`' | '\n') {
                    pd.delim.push(ch);
                    i += 1 + ch.len_utf8();
                    continue;
                }
                pd.delim.push('\\');
                i += 1;
                continue;
            }
            let ch = line[i..].chars().next().unwrap();
            pd.delim.push(ch);
            i += ch.len_utf8();
            continue;
        }

        if matches!(
            bytes[i],
            b' ' | b'\t' | b'\r' | b';' | b'|' | b'&' | b'(' | b')' | b'<' | b'>'
        ) {
            break;
        }
        pd.saw_delim = true;
        if bytes[i] == b'$' && bytes.get(i + 1) == Some(&b'\'') {
            pd.quoted = true;
            let (dec, next_i) = decode_ansi_c(line, i + 2);
            pd.delim.push_str(&dec);
            i = next_i;
        } else if bytes[i] == b'\'' {
            pd.quoted = true;
            i += 1;
            while i < len && bytes[i] != b'\'' {
                let ch = line[i..].chars().next().unwrap();
                pd.delim.push(ch);
                i += ch.len_utf8();
            }
            if i < len && bytes[i] == b'\'' {
                i += 1;
            }
        } else if bytes[i] == b'"' {
            pd.quoted = true;
            pd.in_double = true;
            i += 1;
        } else if bytes[i] == b'\\' {
            if i + 1 == len || (i + 2 == len && bytes[i + 1] == b'\r') {
                return (len, true);
            }
            pd.quoted = true;
            let ch = line[i + 1..].chars().next().unwrap();
            pd.delim.push(ch);
            i += 1 + ch.len_utf8();
        } else {
            let ch = line[i..].chars().next().unwrap();
            pd.delim.push(ch);
            i += ch.len_utf8();
        }
    }
    (i, false)
}

fn extract_heredoc_delims_stateful(
    line: &str,
    quote_stack: &mut Vec<HeredocQuoteCtx>,
    pending_delim: &mut Option<PendingDelim>,
    pending: &mut Vec<PendingHeredoc>,
) {
    let bytes = line.as_bytes();
    let len = bytes.len();
    let mut i = 0;

    if let Some(mut pd) = pending_delim.take() {
        let (next_i, continued) = consume_heredoc_delim_segment(line, 0, &mut pd);
        if continued {
            *pending_delim = Some(pd);
            return;
        }
        if pd.saw_delim {
            pending.push(PendingHeredoc {
                delim: pd.delim,
                quoted: pd.quoted,
                strip_tabs: pd.strip_tabs,
                body_start: None,
                body_end: 0,
            });
        }
        i = next_i;
    }
    let mut at_word_start = !matches!(
        quote_stack.last(),
        Some(
            HeredocQuoteCtx::Single
                | HeredocQuoteCtx::AnsiSingle
                | HeredocQuoteCtx::Double
                | HeredocQuoteCtx::Backtick
        )
    );
    let mut word_start: Option<usize> = None;

    if let Some(HeredocQuoteCtx::CmdSubst { at_cmd_pos, .. }) = quote_stack.last_mut() {
        *at_cmd_pos = true;
    }

    let flush_case_word =
        |end_idx: usize, word_start: &mut Option<usize>, quote_stack: &mut [HeredocQuoteCtx]| {
            if let Some(ws) = word_start.take()
                && let Some(HeredocQuoteCtx::CmdSubst {
                    paren_depth,
                    case_stack,
                    at_cmd_pos,
                }) = quote_stack.last_mut()
            {
                update_case_keyword(&line[ws..end_idx], *paren_depth, at_cmd_pos, case_stack);
            }
        };

    while i < len {
        let b = bytes[i];
        match quote_stack.last_mut() {
            Some(HeredocQuoteCtx::Single) => {
                if b == b'\'' {
                    quote_stack.pop();
                    at_word_start = false;
                }
                if let Some(ch) = line[i..].chars().next() {
                    i += ch.len_utf8();
                } else {
                    i += 1;
                }
                continue;
            }
            Some(HeredocQuoteCtx::AnsiSingle) => {
                if b == b'\\'
                    && i + 1 < len
                    && let Some(ch) = line[i + 1..].chars().next()
                {
                    i += 1 + ch.len_utf8();
                    continue;
                }
                if b == b'\'' {
                    quote_stack.pop();
                    at_word_start = false;
                }
                if let Some(ch) = line[i..].chars().next() {
                    i += ch.len_utf8();
                } else {
                    i += 1;
                }
                continue;
            }
            Some(HeredocQuoteCtx::Double) => {
                if b == b'\\'
                    && i + 1 < len
                    && let Some(ch) = line[i + 1..].chars().next()
                {
                    i += 1 + ch.len_utf8();
                    continue;
                }
                if b == b'"' {
                    quote_stack.pop();
                    at_word_start = false;
                    i += 1;
                    continue;
                }
                if b == b'$' && bytes.get(i + 1) == Some(&b'{') {
                    quote_stack.push(HeredocQuoteCtx::ParamExp { brace_depth: 1 });
                    i += 2;
                    continue;
                }
                if b == b'$' && bytes.get(i + 1) == Some(&b'(') && bytes.get(i + 2) == Some(&b'(') {
                    quote_stack.push(HeredocQuoteCtx::Arith { paren_depth: 2 });
                    i += 3;
                    continue;
                }
                if b == b'$' && bytes.get(i + 1) == Some(&b'(') {
                    quote_stack.push(HeredocQuoteCtx::CmdSubst {
                        paren_depth: 1,
                        case_stack: Vec::new(),
                        at_cmd_pos: true,
                    });
                    at_word_start = true;
                    word_start = None;
                    i += 2;
                    continue;
                }
                if b == b'`' {
                    quote_stack.push(HeredocQuoteCtx::Backtick);
                    i += 1;
                    continue;
                }
                if let Some(ch) = line[i..].chars().next() {
                    i += ch.len_utf8();
                } else {
                    i += 1;
                }
                continue;
            }
            Some(HeredocQuoteCtx::Backtick) => {
                if b == b'\\'
                    && i + 1 < len
                    && let Some(ch) = line[i + 1..].chars().next()
                {
                    i += 1 + ch.len_utf8();
                    continue;
                }
                if b == b'`' {
                    quote_stack.pop();
                    at_word_start = false;
                    i += 1;
                    continue;
                }
                if let Some(ch) = line[i..].chars().next() {
                    i += ch.len_utf8();
                } else {
                    i += 1;
                }
                continue;
            }
            Some(HeredocQuoteCtx::Arith { paren_depth }) => {
                if b == b'\\'
                    && i + 1 < len
                    && let Some(ch) = line[i + 1..].chars().next()
                {
                    i += 1 + ch.len_utf8();
                    continue;
                }
                if b == b'\'' {
                    quote_stack.push(HeredocQuoteCtx::Single);
                    i += 1;
                    continue;
                }
                if b == b'"' {
                    quote_stack.push(HeredocQuoteCtx::Double);
                    i += 1;
                    continue;
                }
                if b == b'$' && bytes.get(i + 1) == Some(&b'\'') {
                    quote_stack.push(HeredocQuoteCtx::AnsiSingle);
                    i += 2;
                    continue;
                }
                if b == b'$' && bytes.get(i + 1) == Some(&b'(') && bytes.get(i + 2) != Some(&b'(') {
                    quote_stack.push(HeredocQuoteCtx::CmdSubst {
                        paren_depth: 1,
                        case_stack: Vec::new(),
                        at_cmd_pos: true,
                    });
                    at_word_start = true;
                    word_start = None;
                    i += 2;
                    continue;
                }
                if b == b'`' {
                    quote_stack.push(HeredocQuoteCtx::Backtick);
                    i += 1;
                    continue;
                }
                if b == b'(' {
                    *paren_depth += 1;
                    i += 1;
                    continue;
                }
                if b == b')' {
                    if *paren_depth > 1 {
                        *paren_depth -= 1;
                    } else {
                        quote_stack.pop();
                        at_word_start = false;
                    }
                    i += 1;
                    continue;
                }
                if let Some(ch) = line[i..].chars().next() {
                    i += ch.len_utf8();
                } else {
                    i += 1;
                }
                continue;
            }
            Some(HeredocQuoteCtx::ParamExp { brace_depth }) => {
                if b == b'\\'
                    && i + 1 < len
                    && let Some(ch) = line[i + 1..].chars().next()
                {
                    i += 1 + ch.len_utf8();
                    continue;
                }
                if b == b'\'' {
                    quote_stack.push(HeredocQuoteCtx::Single);
                    i += 1;
                    continue;
                }
                if b == b'"' {
                    quote_stack.push(HeredocQuoteCtx::Double);
                    i += 1;
                    continue;
                }
                if b == b'$' && bytes.get(i + 1) == Some(&b'\'') {
                    quote_stack.push(HeredocQuoteCtx::AnsiSingle);
                    i += 2;
                    continue;
                }
                if b == b'$' && bytes.get(i + 1) == Some(&b'(') && bytes.get(i + 2) == Some(&b'(') {
                    quote_stack.push(HeredocQuoteCtx::Arith { paren_depth: 2 });
                    i += 3;
                    continue;
                }
                if b == b'$' && bytes.get(i + 1) == Some(&b'(') {
                    quote_stack.push(HeredocQuoteCtx::CmdSubst {
                        paren_depth: 1,
                        case_stack: Vec::new(),
                        at_cmd_pos: true,
                    });
                    at_word_start = true;
                    word_start = None;
                    i += 2;
                    continue;
                }
                if b == b'`' {
                    quote_stack.push(HeredocQuoteCtx::Backtick);
                    i += 1;
                    continue;
                }
                if b == b'$' && bytes.get(i + 1) == Some(&b'{') {
                    *brace_depth += 1;
                    i += 2;
                    continue;
                }
                if b == b'}' {
                    if *brace_depth > 1 {
                        *brace_depth -= 1;
                    } else {
                        quote_stack.pop();
                        at_word_start = false;
                    }
                    i += 1;
                    continue;
                }
                if let Some(ch) = line[i..].chars().next() {
                    i += ch.len_utf8();
                } else {
                    i += 1;
                }
                continue;
            }
            Some(HeredocQuoteCtx::Bracket { bracket_depth }) => {
                if b == b'\\'
                    && i + 1 < len
                    && let Some(ch) = line[i + 1..].chars().next()
                {
                    i += 1 + ch.len_utf8();
                    continue;
                }
                if b == b'\'' {
                    quote_stack.push(HeredocQuoteCtx::Single);
                    i += 1;
                    continue;
                }
                if b == b'"' {
                    quote_stack.push(HeredocQuoteCtx::Double);
                    i += 1;
                    continue;
                }
                if b == b'$' && bytes.get(i + 1) == Some(&b'\'') {
                    quote_stack.push(HeredocQuoteCtx::AnsiSingle);
                    i += 2;
                    continue;
                }
                if b == b'$' && bytes.get(i + 1) == Some(&b'(') && bytes.get(i + 2) == Some(&b'(') {
                    quote_stack.push(HeredocQuoteCtx::Arith { paren_depth: 2 });
                    i += 3;
                    continue;
                }
                if b == b'$' && bytes.get(i + 1) == Some(&b'(') {
                    quote_stack.push(HeredocQuoteCtx::CmdSubst {
                        paren_depth: 1,
                        case_stack: Vec::new(),
                        at_cmd_pos: true,
                    });
                    at_word_start = true;
                    word_start = None;
                    i += 2;
                    continue;
                }
                if b == b'`' {
                    quote_stack.push(HeredocQuoteCtx::Backtick);
                    i += 1;
                    continue;
                }
                if b == b'[' {
                    *bracket_depth += 1;
                    i += 1;
                    continue;
                }
                if b == b']' {
                    if *bracket_depth > 1 {
                        *bracket_depth -= 1;
                    } else {
                        quote_stack.pop();
                        at_word_start = false;
                    }
                    i += 1;
                    continue;
                }
                if let Some(ch) = line[i..].chars().next() {
                    i += ch.len_utf8();
                } else {
                    i += 1;
                }
                continue;
            }
            None | Some(HeredocQuoteCtx::CmdSubst { .. }) => {}
        }

        match b {
            b'$' if bytes.get(i + 1) == Some(&b'{') => {
                word_start = None;
                if let Some(HeredocQuoteCtx::CmdSubst {
                    paren_depth,
                    case_stack,
                    ..
                }) = quote_stack.last_mut()
                {
                    advance_case_nonword_token(case_stack, *paren_depth);
                }
                quote_stack.push(HeredocQuoteCtx::ParamExp { brace_depth: 1 });
                at_word_start = false;
                i += 2;
            }
            b'[' if !at_word_start && has_array_assignment_bracket(line, i) => {
                word_start = None;
                quote_stack.push(HeredocQuoteCtx::Bracket { bracket_depth: 1 });
                at_word_start = false;
                i += 1;
            }
            b'$' if bytes.get(i + 1) == Some(&b'\'') => {
                word_start = None;
                if let Some(HeredocQuoteCtx::CmdSubst {
                    paren_depth,
                    case_stack,
                    ..
                }) = quote_stack.last_mut()
                {
                    advance_case_nonword_token(case_stack, *paren_depth);
                }
                quote_stack.push(HeredocQuoteCtx::AnsiSingle);
                at_word_start = false;
                i += 2;
            }
            b'$' if bytes.get(i + 1) == Some(&b'(') && bytes.get(i + 2) == Some(&b'(') => {
                word_start = None;
                if let Some(HeredocQuoteCtx::CmdSubst {
                    paren_depth,
                    case_stack,
                    ..
                }) = quote_stack.last_mut()
                {
                    advance_case_nonword_token(case_stack, *paren_depth);
                }
                quote_stack.push(HeredocQuoteCtx::Arith { paren_depth: 2 });
                at_word_start = false;
                i += 3;
            }
            b'(' if at_word_start && bytes.get(i + 1) == Some(&b'(') => {
                flush_case_word(i, &mut word_start, quote_stack);
                quote_stack.push(HeredocQuoteCtx::Arith { paren_depth: 2 });
                at_word_start = false;
                i += 2;
            }
            b'\'' => {
                word_start = None;
                if let Some(HeredocQuoteCtx::CmdSubst {
                    paren_depth,
                    case_stack,
                    ..
                }) = quote_stack.last_mut()
                {
                    advance_case_nonword_token(case_stack, *paren_depth);
                }
                quote_stack.push(HeredocQuoteCtx::Single);
                at_word_start = false;
                i += 1;
            }
            b'"' => {
                word_start = None;
                if let Some(HeredocQuoteCtx::CmdSubst {
                    paren_depth,
                    case_stack,
                    ..
                }) = quote_stack.last_mut()
                {
                    advance_case_nonword_token(case_stack, *paren_depth);
                }
                quote_stack.push(HeredocQuoteCtx::Double);
                at_word_start = false;
                i += 1;
            }
            b'\\' => {
                word_start = None;
                at_word_start = false;
                if let Some(HeredocQuoteCtx::CmdSubst {
                    paren_depth,
                    case_stack,
                    ..
                }) = quote_stack.last_mut()
                {
                    advance_case_nonword_token(case_stack, *paren_depth);
                }
                if let Some(ch) = line.get(i + 1..).and_then(|s| s.chars().next()) {
                    i += 1 + ch.len_utf8();
                } else {
                    i += 1;
                }
            }
            b'$' if bytes.get(i + 1) == Some(&b'(') => {
                word_start = None;
                if let Some(HeredocQuoteCtx::CmdSubst {
                    paren_depth,
                    case_stack,
                    ..
                }) = quote_stack.last_mut()
                {
                    advance_case_nonword_token(case_stack, *paren_depth);
                }
                quote_stack.push(HeredocQuoteCtx::CmdSubst {
                    paren_depth: 1,
                    case_stack: Vec::new(),
                    at_cmd_pos: true,
                });
                at_word_start = true;
                i += 2;
            }
            b'`' => {
                word_start = None;
                if let Some(HeredocQuoteCtx::CmdSubst {
                    paren_depth,
                    case_stack,
                    ..
                }) = quote_stack.last_mut()
                {
                    advance_case_nonword_token(case_stack, *paren_depth);
                }
                quote_stack.push(HeredocQuoteCtx::Backtick);
                at_word_start = false;
                i += 1;
            }
            b'#' if at_word_start => break,
            b' ' | b'\t' | b'\r' => {
                flush_case_word(i, &mut word_start, quote_stack);
                at_word_start = true;
                i += 1;
            }
            b'|' => {
                flush_case_word(i, &mut word_start, quote_stack);
                at_word_start = true;
                if let Some(HeredocQuoteCtx::CmdSubst {
                    paren_depth,
                    case_stack,
                    at_cmd_pos,
                }) = quote_stack.last_mut()
                {
                    if let Some(top) = case_stack.last_mut()
                        && top.depth == *paren_depth
                        && matches!(
                            top.state,
                            CaseState::InPatternStart | CaseState::InPatternCont
                        )
                    {
                        top.state = CaseState::InPatternCont;
                        *at_cmd_pos = false;
                    } else {
                        *at_cmd_pos = true;
                    }
                }
                i += 1;
            }
            b'&' => {
                flush_case_word(i, &mut word_start, quote_stack);
                at_word_start = true;
                if let Some(HeredocQuoteCtx::CmdSubst {
                    paren_depth,
                    case_stack,
                    at_cmd_pos,
                }) = quote_stack.last_mut()
                    && !is_in_case_pattern(case_stack, *paren_depth)
                {
                    *at_cmd_pos = true;
                }
                i += 1;
            }
            b';' => {
                flush_case_word(i, &mut word_start, quote_stack);
                at_word_start = true;
                if let Some(HeredocQuoteCtx::CmdSubst {
                    paren_depth,
                    case_stack,
                    at_cmd_pos,
                }) = quote_stack.last_mut()
                {
                    *at_cmd_pos = true;
                    if bytes.get(i + 1) == Some(&b';') {
                        if let Some(top) = case_stack.last_mut()
                            && top.depth == *paren_depth
                            && top.state == CaseState::InBody
                        {
                            top.state = CaseState::InPatternStart;
                        }
                        i += if bytes.get(i + 2) == Some(&b'&') {
                            3
                        } else {
                            2
                        };
                        continue;
                    } else if bytes.get(i + 1) == Some(&b'&') {
                        if let Some(top) = case_stack.last_mut()
                            && top.depth == *paren_depth
                            && top.state == CaseState::InBody
                        {
                            top.state = CaseState::InPatternStart;
                        }
                        i += 2;
                        continue;
                    }
                }
                i += 1;
            }
            b'(' => {
                flush_case_word(i, &mut word_start, quote_stack);
                at_word_start = true;
                if let Some(HeredocQuoteCtx::CmdSubst {
                    paren_depth,
                    case_stack,
                    at_cmd_pos,
                }) = quote_stack.last_mut()
                {
                    if let Some(top) = case_stack.last_mut()
                        && top.depth == *paren_depth
                        && matches!(
                            top.state,
                            CaseState::InPatternStart | CaseState::InPatternCont
                        )
                    {
                        top.state = CaseState::InPatternCont;
                    } else {
                        *paren_depth += 1;
                        *at_cmd_pos = true;
                    }
                }
                i += 1;
            }
            b')' => {
                flush_case_word(i, &mut word_start, quote_stack);
                at_word_start = true;
                let mut should_pop = false;
                if let Some(HeredocQuoteCtx::CmdSubst {
                    paren_depth,
                    case_stack,
                    at_cmd_pos,
                }) = quote_stack.last_mut()
                {
                    if let Some(top) = case_stack.last_mut()
                        && top.depth == *paren_depth
                        && matches!(
                            top.state,
                            CaseState::InPatternStart | CaseState::InPatternCont
                        )
                    {
                        top.state = CaseState::InBody;
                        *at_cmd_pos = true;
                    } else if *paren_depth > 1 {
                        *paren_depth -= 1;
                        *at_cmd_pos = true;
                    } else {
                        should_pop = true;
                    }
                }
                if should_pop {
                    quote_stack.pop();
                    at_word_start = false;
                }
                i += 1;
            }
            b'<' if i + 1 < len && bytes[i + 1] == b'<' => {
                flush_case_word(i, &mut word_start, quote_stack);
                if bytes.get(i + 2) == Some(&b'<') {
                    at_word_start = false;
                    i += 3;
                    continue;
                }
                i += 2;
                let strip_tabs = bytes.get(i) == Some(&b'-');
                if strip_tabs {
                    i += 1;
                }
                while i < len && matches!(bytes[i], b' ' | b'\t') {
                    i += 1;
                }
                let mut pd = PendingDelim {
                    delim: String::new(),
                    quoted: false,
                    strip_tabs,
                    in_double: false,
                    saw_delim: false,
                };
                let (next_i, continued) = consume_heredoc_delim_segment(line, i, &mut pd);
                if continued {
                    *pending_delim = Some(pd);
                    return;
                }
                i = next_i;
                if pd.saw_delim {
                    pending.push(PendingHeredoc {
                        delim: pd.delim,
                        quoted: pd.quoted,
                        strip_tabs: pd.strip_tabs,
                        body_start: None,
                        body_end: 0,
                    });
                }
                at_word_start = false;
            }
            _ => {
                if at_word_start {
                    word_start = Some(i);
                    at_word_start = false;
                }
                if let Some(ch) = line[i..].chars().next() {
                    i += ch.len_utf8();
                } else {
                    i += 1;
                }
            }
        }
    }
    flush_case_word(len, &mut word_start, quote_stack);
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum RedirExpect {
    None,
    Write,
    Read,
    Discard,
}

pub fn parse_pipelines(input: &str) -> Vec<Pipeline> {
    parse_pipelines_checked(input, 0).pipelines
}

pub fn parse_pipelines_checked(input: &str, depth: u8) -> ParseResult {
    if depth > 4 {
        return ParseResult {
            pipelines: Vec::new(),
            depth_exceeded: true,
        };
    }
    let masked_res = mask_heredoc_bodies_detailed(input);
    let mut res = parse_pipelines_inner(&masked_res.masked, depth);
    if masked_res.depth_exceeded {
        res.depth_exceeded = true;
    }
    for sub in &masked_res.unquoted_substitutions {
        let sub_res = parse_pipelines_checked(sub, depth + 1);
        res.pipelines.extend(sub_res.pipelines);
        res.depth_exceeded |= sub_res.depth_exceeded;
    }
    res
}

fn parse_pipelines_inner(masked: &str, depth: u8) -> ParseResult {
    if depth > 4 {
        return ParseResult {
            pipelines: Vec::new(),
            depth_exceeded: true,
        };
    }
    let bytes = masked.as_bytes();
    let len = bytes.len();
    let mut pipelines = Vec::new();
    let mut depth_exceeded = false;
    let mut current_pipeline: Vec<SimpleCmd> = Vec::new();
    let mut current_tokens: Vec<String> = Vec::new();
    let mut current_redirects: Vec<String> = Vec::new();
    let mut current_reads: Vec<String> = Vec::new();
    let mut expect_redir = RedirExpect::None;

    let mut cur = String::new();
    let mut has_cur = false;
    let mut in_single = false;
    let mut in_double = false;
    let mut expect_pipe_rhs = false;
    let mut i = 0;

    let flush_token = |cur: &mut String,
                       has_cur: &mut bool,
                       tokens: &mut Vec<String>,
                       redirects: &mut Vec<String>,
                       reads: &mut Vec<String>,
                       expect: &mut RedirExpect| {
        if *has_cur {
            let tok = std::mem::take(cur);
            *has_cur = false;
            match *expect {
                RedirExpect::Write => {
                    redirects.push(tok);
                    *expect = RedirExpect::None;
                }
                RedirExpect::Read => {
                    reads.push(tok);
                    *expect = RedirExpect::None;
                }
                RedirExpect::Discard => {
                    *expect = RedirExpect::None;
                }
                RedirExpect::None => tokens.push(tok),
            }
        }
    };

    let flush_cmd = |tokens: &mut Vec<String>,
                     redirects: &mut Vec<String>,
                     reads: &mut Vec<String>,
                     pipeline: &mut Vec<SimpleCmd>| {
        if !tokens.is_empty() || !redirects.is_empty() || !reads.is_empty() {
            pipeline.push(SimpleCmd {
                tokens: std::mem::take(tokens),
                redirects: std::mem::take(redirects),
                read_redirects: std::mem::take(reads),
            });
        }
    };

    let flush_pipeline = |pipeline: &mut Vec<SimpleCmd>, pipelines: &mut Vec<Pipeline>| {
        if !pipeline.is_empty() {
            pipelines.push(Pipeline {
                cmds: std::mem::take(pipeline),
            });
        }
    };

    while i < len {
        let ch = masked[i..].chars().next().unwrap();
        let ch_len = ch.len_utf8();

        if in_single {
            if ch == '\'' {
                in_single = false;
            } else {
                cur.push(ch);
                has_cur = true;
            }
            i += ch_len;
            continue;
        }
        if in_double {
            if ch == '"' {
                in_double = false;
                i += 1;
            } else if ch == '\\' && i + 1 < len {
                let next = masked[i + 1..].chars().next().unwrap();
                if matches!(next, '"' | '\\' | '$' | '`' | '\n') {
                    cur.push(next);
                    i += 1 + next.len_utf8();
                } else {
                    cur.push('\\');
                    i += 1;
                }
                has_cur = true;
            } else if ch == '$'
                && bytes.get(i + 1) == Some(&b'(')
                && bytes.get(i + 2) == Some(&b'(')
            {
                if let Some((sub, next_i)) = scan_arith_subst(masked, i + 3) {
                    let sub_res = parse_pipelines_inner(sub, depth + 1);
                    pipelines.extend(sub_res.pipelines);
                    depth_exceeded |= sub_res.depth_exceeded;
                    cur.push_str(&format!("$(({sub}))"));
                    has_cur = true;
                    i = next_i;
                } else {
                    depth_exceeded = true;
                    break;
                }
            } else if ch == '$' && bytes.get(i + 1) == Some(&b'(') {
                if let Some((sub, next_i)) = scan_cmd_subst(masked, i + 2) {
                    let sub_res = parse_pipelines_inner(sub, depth + 1);
                    pipelines.extend(sub_res.pipelines);
                    depth_exceeded |= sub_res.depth_exceeded;
                    cur.push_str(&format!("$({sub})"));
                    has_cur = true;
                    i = next_i;
                } else {
                    depth_exceeded = true;
                    break;
                }
            } else if ch == '`' {
                if let Some((sub, next_i)) = scan_backtick_subst(masked, i + 1) {
                    let unescaped = unescape_backtick(sub, true);
                    let sub_res = parse_pipelines_checked(&unescaped, depth + 1);
                    pipelines.extend(sub_res.pipelines);
                    depth_exceeded |= sub_res.depth_exceeded;
                    cur.push_str(&format!("`{sub}`"));
                    has_cur = true;
                    i = next_i;
                } else {
                    i += 1;
                }
            } else {
                cur.push(ch);
                has_cur = true;
                i += ch_len;
            }
            continue;
        }

        match ch {
            '$' if bytes.get(i + 1) == Some(&b'\'') => {
                let (dec, next_i) = decode_ansi_c(masked, i + 2);
                cur.push_str(&dec);
                has_cur = true;
                expect_pipe_rhs = false;
                i = next_i;
            }
            '\'' => {
                in_single = true;
                has_cur = true;
                expect_pipe_rhs = false;
                i += 1;
            }
            '"' => {
                in_double = true;
                has_cur = true;
                expect_pipe_rhs = false;
                i += 1;
            }
            '\\' => {
                if i + 1 < len {
                    let next = masked[i + 1..].chars().next().unwrap();
                    if next != '\n' {
                        cur.push(next);
                        has_cur = true;
                        expect_pipe_rhs = false;
                    }
                    i += 1 + next.len_utf8();
                } else {
                    i += 1;
                }
            }
            '#' if !has_cur => {
                while i < len && bytes[i] != b'\n' {
                    i += 1;
                }
                if i < len && bytes[i] == b'\n' {
                    if !expect_pipe_rhs {
                        expect_redir = RedirExpect::None;
                        flush_cmd(
                            &mut current_tokens,
                            &mut current_redirects,
                            &mut current_reads,
                            &mut current_pipeline,
                        );
                        flush_pipeline(&mut current_pipeline, &mut pipelines);
                    }
                    i += 1;
                }
            }
            ' ' | '\t' | '\r' => {
                flush_token(
                    &mut cur,
                    &mut has_cur,
                    &mut current_tokens,
                    &mut current_redirects,
                    &mut current_reads,
                    &mut expect_redir,
                );
                i += 1;
            }
            '\n' => {
                flush_token(
                    &mut cur,
                    &mut has_cur,
                    &mut current_tokens,
                    &mut current_redirects,
                    &mut current_reads,
                    &mut expect_redir,
                );
                if !expect_pipe_rhs {
                    expect_redir = RedirExpect::None;
                    flush_cmd(
                        &mut current_tokens,
                        &mut current_redirects,
                        &mut current_reads,
                        &mut current_pipeline,
                    );
                    flush_pipeline(&mut current_pipeline, &mut pipelines);
                }
                i += 1;
            }
            ';' | '(' | ')' => {
                flush_token(
                    &mut cur,
                    &mut has_cur,
                    &mut current_tokens,
                    &mut current_redirects,
                    &mut current_reads,
                    &mut expect_redir,
                );
                expect_redir = RedirExpect::None;
                expect_pipe_rhs = false;
                flush_cmd(
                    &mut current_tokens,
                    &mut current_redirects,
                    &mut current_reads,
                    &mut current_pipeline,
                );
                flush_pipeline(&mut current_pipeline, &mut pipelines);
                i += 1;
            }
            '$' if bytes.get(i + 1) == Some(&b'(') && bytes.get(i + 2) == Some(&b'(') => {
                expect_pipe_rhs = false;
                if let Some((sub, next_i)) = scan_arith_subst(masked, i + 3) {
                    let sub_res = parse_pipelines_inner(sub, depth + 1);
                    pipelines.extend(sub_res.pipelines);
                    depth_exceeded |= sub_res.depth_exceeded;
                    cur.push_str(&format!("$(({sub}))"));
                    has_cur = true;
                    i = next_i;
                } else {
                    depth_exceeded = true;
                    break;
                }
            }
            '$' if bytes.get(i + 1) == Some(&b'(') => {
                expect_pipe_rhs = false;
                if let Some((sub, next_i)) = scan_cmd_subst(masked, i + 2) {
                    let sub_res = parse_pipelines_inner(sub, depth + 1);
                    pipelines.extend(sub_res.pipelines);
                    depth_exceeded |= sub_res.depth_exceeded;
                    cur.push_str(&format!("$({sub})"));
                    has_cur = true;
                    i = next_i;
                } else {
                    depth_exceeded = true;
                    break;
                }
            }
            '`' => {
                expect_pipe_rhs = false;
                if let Some((sub, next_i)) = scan_backtick_subst(masked, i + 1) {
                    let unescaped = unescape_backtick(sub, false);
                    let sub_res = parse_pipelines_checked(&unescaped, depth + 1);
                    pipelines.extend(sub_res.pipelines);
                    depth_exceeded |= sub_res.depth_exceeded;
                    cur.push_str(&format!("`{sub}`"));
                    has_cur = true;
                    i = next_i;
                } else {
                    i += 1;
                }
            }
            '&' => {
                if bytes.get(i + 1) == Some(&b'>') {
                    flush_token(
                        &mut cur,
                        &mut has_cur,
                        &mut current_tokens,
                        &mut current_redirects,
                        &mut current_reads,
                        &mut expect_redir,
                    );
                    i += 2;
                    if bytes.get(i) == Some(&b'>') {
                        i += 1;
                    }
                    expect_redir = RedirExpect::Write;
                    expect_pipe_rhs = false;
                } else {
                    flush_token(
                        &mut cur,
                        &mut has_cur,
                        &mut current_tokens,
                        &mut current_redirects,
                        &mut current_reads,
                        &mut expect_redir,
                    );
                    expect_redir = RedirExpect::None;
                    expect_pipe_rhs = false;
                    i += if bytes.get(i + 1) == Some(&b'&') {
                        2
                    } else {
                        1
                    };
                    flush_cmd(
                        &mut current_tokens,
                        &mut current_redirects,
                        &mut current_reads,
                        &mut current_pipeline,
                    );
                    flush_pipeline(&mut current_pipeline, &mut pipelines);
                }
            }
            '|' => {
                flush_token(
                    &mut cur,
                    &mut has_cur,
                    &mut current_tokens,
                    &mut current_redirects,
                    &mut current_reads,
                    &mut expect_redir,
                );
                expect_redir = RedirExpect::None;
                if bytes.get(i + 1) == Some(&b'|') {
                    i += 2;
                    expect_pipe_rhs = false;
                    flush_cmd(
                        &mut current_tokens,
                        &mut current_redirects,
                        &mut current_reads,
                        &mut current_pipeline,
                    );
                    flush_pipeline(&mut current_pipeline, &mut pipelines);
                } else {
                    i += if bytes.get(i + 1) == Some(&b'&') {
                        2
                    } else {
                        1
                    };
                    flush_cmd(
                        &mut current_tokens,
                        &mut current_redirects,
                        &mut current_reads,
                        &mut current_pipeline,
                    );
                    expect_pipe_rhs = true;
                }
            }
            '>' if bytes.get(i + 1) == Some(&b'(') => {
                expect_pipe_rhs = false;
                if let Some((sub, next_i)) = scan_cmd_subst(masked, i + 2) {
                    let sub_res = parse_pipelines_inner(sub, depth + 1);
                    pipelines.extend(sub_res.pipelines);
                    depth_exceeded |= sub_res.depth_exceeded;
                    cur.push_str(&format!(">({sub})"));
                    has_cur = true;
                    i = next_i;
                } else {
                    depth_exceeded = true;
                    break;
                }
            }
            '>' => {
                expect_pipe_rhs = false;
                if has_cur && cur.bytes().all(|b| b.is_ascii_digit()) {
                    cur.clear();
                    has_cur = false;
                } else {
                    flush_token(
                        &mut cur,
                        &mut has_cur,
                        &mut current_tokens,
                        &mut current_redirects,
                        &mut current_reads,
                        &mut expect_redir,
                    );
                }
                i += 1;
                if bytes.get(i) == Some(&b'&') {
                    i += 1;
                    let fd_start = i;
                    while i < len && (bytes[i].is_ascii_digit() || bytes[i] == b'-') {
                        i += 1;
                    }
                    let is_fd_dup = i > fd_start
                        && (i == len
                            || matches!(
                                bytes[i],
                                b' ' | b'\t' | b'\r' | b'\n' | b';' | b'|' | b'&' | b')'
                            ));
                    if is_fd_dup {
                        expect_redir = RedirExpect::None;
                    } else {
                        i = fd_start;
                        expect_redir = RedirExpect::Write;
                    }
                } else {
                    if matches!(bytes.get(i), Some(b'>' | b'|')) {
                        i += 1;
                    }
                    expect_redir = RedirExpect::Write;
                }
            }
            '<' if bytes.get(i + 1) == Some(&b'(') => {
                expect_pipe_rhs = false;
                if let Some((sub, next_i)) = scan_cmd_subst(masked, i + 2) {
                    let sub_res = parse_pipelines_inner(sub, depth + 1);
                    pipelines.extend(sub_res.pipelines);
                    depth_exceeded |= sub_res.depth_exceeded;
                    cur.push_str(&format!("<({sub})"));
                    has_cur = true;
                    i = next_i;
                } else {
                    depth_exceeded = true;
                    break;
                }
            }
            '<' => {
                expect_pipe_rhs = false;
                if has_cur && cur.bytes().all(|b| b.is_ascii_digit()) {
                    cur.clear();
                    has_cur = false;
                } else {
                    flush_token(
                        &mut cur,
                        &mut has_cur,
                        &mut current_tokens,
                        &mut current_redirects,
                        &mut current_reads,
                        &mut expect_redir,
                    );
                }
                i += 1;
                if bytes.get(i) == Some(&b'<') {
                    i += 1;
                    if matches!(bytes.get(i), Some(b'<' | b'-')) {
                        i += 1;
                    }
                    expect_redir = RedirExpect::Discard;
                } else if bytes.get(i) == Some(&b'>') {
                    i += 1;
                    expect_redir = RedirExpect::Write;
                } else if bytes.get(i) == Some(&b'&') {
                    i += 1;
                    while i < len && (bytes[i].is_ascii_digit() || bytes[i] == b'-') {
                        i += 1;
                    }
                    expect_redir = RedirExpect::None;
                } else {
                    expect_redir = RedirExpect::Read;
                }
            }
            _ => {
                expect_pipe_rhs = false;
                cur.push(ch);
                has_cur = true;
                i += ch_len;
            }
        }
    }

    flush_token(
        &mut cur,
        &mut has_cur,
        &mut current_tokens,
        &mut current_redirects,
        &mut current_reads,
        &mut expect_redir,
    );
    flush_cmd(
        &mut current_tokens,
        &mut current_redirects,
        &mut current_reads,
        &mut current_pipeline,
    );
    flush_pipeline(&mut current_pipeline, &mut pipelines);
    ParseResult {
        pipelines,
        depth_exceeded,
    }
}

pub fn is_env_assignment(tok: &str) -> bool {
    if tok.starts_with('-') || tok.starts_with('/') {
        return false;
    }
    let Some((key, _)) = tok.split_once('=') else {
        return false;
    };
    !key.is_empty() && key.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
}

pub fn is_cmd_subst_token(tok: &str) -> bool {
    let bytes = tok.as_bytes();
    let len = bytes.len();
    if len < 2 {
        return false;
    }
    let mut i = 0;
    while i < len {
        if bytes[i] == b'$'
            && bytes.get(i + 1) == Some(&b'(')
            && let Some((_, next_i)) = scan_cmd_subst(tok, i + 2)
            && next_i > i + 2
            && bytes.get(next_i - 1) == Some(&b')')
        {
            i = next_i;
            continue;
        }
        if bytes[i] == b'`'
            && let Some((_, next_i)) = scan_backtick_subst(tok, i + 1)
            && next_i > i + 1
            && bytes.get(next_i - 1) == Some(&b'`')
        {
            i = next_i;
            continue;
        }
        return false;
    }
    true
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EnvShortOpt<'a> {
    None,
    FlagOnly,
    TakesNextArg,
    SplitAttached(&'a str),
    SplitNextArg,
}

pub fn parse_env_short_opt(f: &str) -> EnvShortOpt<'_> {
    if f == "-" {
        return EnvShortOpt::FlagOnly;
    }
    let Some(short) = f.strip_prefix('-') else {
        return EnvShortOpt::None;
    };
    if short.is_empty() || short.starts_with('-') {
        return EnvShortOpt::None;
    }
    let bytes = short.as_bytes();
    for (idx, &b) in bytes.iter().enumerate() {
        match b {
            b'u' | b'C' | b'a' => {
                return if idx + 1 == bytes.len() {
                    EnvShortOpt::TakesNextArg
                } else {
                    EnvShortOpt::FlagOnly
                };
            }
            b'S' => {
                return if idx + 1 < bytes.len() {
                    EnvShortOpt::SplitAttached(&short[idx + 1..])
                } else {
                    EnvShortOpt::SplitNextArg
                };
            }
            _ => {}
        }
    }
    EnvShortOpt::FlagOnly
}

pub fn short_opt_takes_next_arg(flag: &str, value_opts: &[u8]) -> bool {
    let Some(short) = flag.strip_prefix('-') else {
        return false;
    };
    if short.is_empty() || short.starts_with('-') {
        return false;
    }
    let bytes = short.as_bytes();
    for (idx, &b) in bytes.iter().enumerate() {
        if value_opts.contains(&b) {
            return idx + 1 == bytes.len();
        }
    }
    false
}

/// Parse a POSIX/Bash shell option flag for `-c` and whether it consumes the next argument (`-o`/`+o`/`-O`/`+O`/`--rcfile`/`--init-file`).
pub fn parse_shell_c_flag(a: &str) -> (bool, bool) {
    if matches!(a, "--rcfile" | "--init-file") {
        return (false, true);
    }
    if a.starts_with("--") || a.starts_with("++") {
        return (false, false);
    }
    let (is_dash, short) = if let Some(s) = a.strip_prefix('-') {
        (true, s)
    } else if let Some(s) = a.strip_prefix('+') {
        (false, s)
    } else {
        return (false, false);
    };
    let mut saw_c = false;
    let mut takes_arg = false;
    for &b in short.as_bytes() {
        if is_dash && b == b'c' {
            saw_c = true;
        }
        if b == b'o' || b == b'O' {
            takes_arg = true;
            break;
        }
    }
    (saw_c, takes_arg)
}

pub fn unwrap_command(tokens: &[String]) -> Option<(&str, &[String])> {
    let mut i = 0;
    while i < tokens.len() {
        let tok = tokens[i].as_str();
        if matches!(
            tok,
            "if" | "then" | "elif" | "else" | "while" | "until" | "do" | "!" | "{" | "}"
        ) {
            i += 1;
            continue;
        }
        if is_env_assignment(tok) || is_cmd_subst_token(tok) {
            i += 1;
            continue;
        }
        let base = basename(tok);
        match base {
            "sudo" | "doas" => {
                i += 1;
                while i < tokens.len() {
                    let f = tokens[i].as_str();
                    if f == "--" {
                        i += 1;
                        break;
                    } else if is_cmd_subst_token(f) {
                        i += 1;
                    } else if matches!(
                        f,
                        "--user"
                            | "--group"
                            | "--close-from"
                            | "--chdir"
                            | "--chroot"
                            | "--other-user"
                            | "--prompt"
                            | "--host"
                            | "--command-timeout"
                            | "--role"
                            | "--type"
                    ) || short_opt_takes_next_arg(f, b"ugCDRUphTrt")
                    {
                        i += 2;
                    } else if f.starts_with('-') {
                        i += 1;
                    } else {
                        break;
                    }
                }
            }
            "env" => {
                let env_idx = i;
                i += 1;
                while i < tokens.len() {
                    let f = tokens[i].as_str();
                    if f == "--" {
                        i += 1;
                        break;
                    } else if is_cmd_subst_token(f) {
                        i += 1;
                    } else if f == "--split-string" || f.starts_with("--split-string=") {
                        return Some(("env", &tokens[env_idx + 1..]));
                    } else if matches!(f, "--unset" | "--chdir" | "--argv0") {
                        i += 2;
                    } else if f.starts_with("--") || is_env_assignment(f) {
                        i += 1;
                    } else {
                        match parse_env_short_opt(f) {
                            EnvShortOpt::SplitAttached(_) | EnvShortOpt::SplitNextArg => {
                                return Some(("env", &tokens[env_idx + 1..]));
                            }
                            EnvShortOpt::TakesNextArg => i += 2,
                            EnvShortOpt::FlagOnly => i += 1,
                            EnvShortOpt::None => break,
                        }
                    }
                }
            }
            "command" | "builtin" | "time" | "nohup" => {
                i += 1;
                while i < tokens.len() {
                    let f = tokens[i].as_str();
                    if f == "--" {
                        i += 1;
                        break;
                    } else if is_cmd_subst_token(f) || f.starts_with('-') {
                        i += 1;
                    } else {
                        break;
                    }
                }
            }
            "exec" => {
                i += 1;
                while i < tokens.len() {
                    let f = tokens[i].as_str();
                    if f == "--" {
                        i += 1;
                        break;
                    } else if is_cmd_subst_token(f) {
                        i += 1;
                    } else if short_opt_takes_next_arg(f, b"a") {
                        i += 2;
                    } else if f.starts_with('-') {
                        i += 1;
                    } else {
                        break;
                    }
                }
            }
            "nice" => {
                i += 1;
                while i < tokens.len() {
                    let f = tokens[i].as_str();
                    if f == "--" {
                        i += 1;
                        break;
                    } else if is_cmd_subst_token(f) {
                        i += 1;
                    } else if f == "--adjustment" || short_opt_takes_next_arg(f, b"n") {
                        i += 2;
                    } else if f.starts_with('-') {
                        i += 1;
                    } else {
                        break;
                    }
                }
            }
            "timeout" => {
                i += 1;
                while i < tokens.len() {
                    let f = tokens[i].as_str();
                    if f == "--" {
                        i += 1;
                        break;
                    } else if is_cmd_subst_token(f) {
                        i += 1;
                    } else if matches!(f, "--kill-after" | "--signal")
                        || short_opt_takes_next_arg(f, b"ks")
                    {
                        i += 2;
                    } else if f.starts_with('-') {
                        i += 1;
                    } else {
                        break;
                    }
                }
                while i < tokens.len() && is_cmd_subst_token(tokens[i].as_str()) {
                    i += 1;
                }
                if i < tokens.len() {
                    i += 1;
                }
            }
            _ => {
                return Some((base, &tokens[i + 1..]));
            }
        }
    }
    None
}

pub fn basename(path: &str) -> &str {
    path.rsplit('/').next().unwrap_or(path)
}

pub fn extract_nested_shell(exe: &str, args: &[String]) -> Option<String> {
    if matches!(exe, "sh" | "bash" | "zsh" | "dash" | "ksh") {
        let mut i = 0;
        let mut saw_c = false;
        while i < args.len() {
            let a = args[i].as_str();
            if is_cmd_subst_token(a) {
                i += 1;
                continue;
            }
            if a == "--" {
                i += 1;
                break;
            }
            if a.starts_with('-') || a.starts_with('+') {
                let (flag_c, takes_arg) = parse_shell_c_flag(a);
                if flag_c {
                    saw_c = true;
                }
                i += if takes_arg { 2 } else { 1 };
            } else {
                break;
            }
        }
        if saw_c {
            return args.get(i).cloned();
        }
    } else if exe == "eval" && !args.is_empty() {
        let mut i = 0;
        while i < args.len() && is_cmd_subst_token(args[i].as_str()) {
            i += 1;
        }
        if args.get(i).map(String::as_str) == Some("--") {
            i += 1;
        }
        let rest = &args[i..];
        if !rest.is_empty() {
            return Some(rest.join(" "));
        }
    }
    None
}

pub fn split_env_s_words(payload: &str) -> Vec<String> {
    let mut words = Vec::new();
    let mut cur = String::new();
    let mut has_cur = false;
    let mut in_single = false;
    let mut in_double = false;
    let bytes = payload.as_bytes();
    let len = bytes.len();
    let mut i = 0;

    while i < len {
        let ch = payload[i..].chars().next().unwrap();
        let ch_len = ch.len_utf8();
        if in_single {
            if ch == '\'' {
                in_single = false;
            } else {
                cur.push(ch);
                has_cur = true;
            }
            i += ch_len;
            continue;
        }
        if in_double {
            if ch == '"' {
                in_double = false;
                i += 1;
                continue;
            }
            if ch == '\\' && i + 1 < len {
                let next = payload[i + 1..].chars().next().unwrap();
                match next {
                    '_' => cur.push(' '),
                    't' => cur.push('\t'),
                    'n' => cur.push('\n'),
                    'r' => cur.push('\r'),
                    _ => cur.push(next),
                }
                has_cur = true;
                i += 1 + next.len_utf8();
                continue;
            }
            cur.push(ch);
            has_cur = true;
            i += ch_len;
            continue;
        }

        match ch {
            '\'' => {
                in_single = true;
                has_cur = true;
                i += 1;
            }
            '"' => {
                in_double = true;
                has_cur = true;
                i += 1;
            }
            '\\' if i + 1 < len => {
                let next = payload[i + 1..].chars().next().unwrap();
                match next {
                    '_' => {
                        if has_cur {
                            words.push(std::mem::take(&mut cur));
                            has_cur = false;
                        }
                    }
                    't' => {
                        cur.push('\t');
                        has_cur = true;
                    }
                    'n' => {
                        cur.push('\n');
                        has_cur = true;
                    }
                    'r' => {
                        cur.push('\r');
                        has_cur = true;
                    }
                    _ => {
                        cur.push(next);
                        has_cur = true;
                    }
                }
                i += 1 + next.len_utf8();
            }
            '#' if !has_cur => break,
            ' ' | '\t' | '\r' | '\n' => {
                if has_cur {
                    words.push(std::mem::take(&mut cur));
                    has_cur = false;
                }
                i += 1;
            }
            _ => {
                cur.push(ch);
                has_cur = true;
                i += ch_len;
            }
        }
    }
    if has_cur {
        words.push(cur);
    }
    words
}

/// Expand `env -S` / `env --split-string` into literal argv tokens without re-lexing trailing arguments as shell code.
pub fn expand_env_split_args(args: &[String]) -> Option<Vec<String>> {
    let mut i = 0;
    while i < args.len() {
        let f = args[i].as_str();
        if f == "--" {
            break;
        } else if is_cmd_subst_token(f) {
            i += 1;
        } else if let Some(val) = f.strip_prefix("--split-string=") {
            let mut tokens = vec!["env".to_string()];
            tokens.extend(split_env_s_words(val));
            tokens.extend(args[i + 1..].iter().cloned());
            return Some(tokens);
        } else if f == "--split-string" {
            let payload = args.get(i + 1)?;
            let mut tokens = vec!["env".to_string()];
            tokens.extend(split_env_s_words(payload));
            tokens.extend(args[i + 2..].iter().cloned());
            return Some(tokens);
        } else if matches!(f, "--unset" | "--chdir" | "--argv0") {
            i += 2;
        } else if f.starts_with("--") || is_env_assignment(f) {
            i += 1;
        } else {
            match parse_env_short_opt(f) {
                EnvShortOpt::SplitAttached(attached) => {
                    let mut tokens = vec!["env".to_string()];
                    tokens.extend(split_env_s_words(attached));
                    tokens.extend(args[i + 1..].iter().cloned());
                    return Some(tokens);
                }
                EnvShortOpt::SplitNextArg => {
                    let payload = args.get(i + 1)?;
                    let mut tokens = vec!["env".to_string()];
                    tokens.extend(split_env_s_words(payload));
                    tokens.extend(args[i + 2..].iter().cloned());
                    return Some(tokens);
                }
                EnvShortOpt::TakesNextArg => i += 2,
                EnvShortOpt::FlagOnly => i += 1,
                EnvShortOpt::None => break,
            }
        }
    }
    None
}
