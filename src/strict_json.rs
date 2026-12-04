//! Strict RFC 8259 JSON parser and canonical compact emitter.
//!
//! Guarantees:
//! - Rejects invalid UTF-8, UTF-8 BOM, lone UTF-16 surrogates, unescaped control bytes,
//!   trailing commas, leading zeros in numbers, trailing garbage, and nesting deeper than 64.
//! - Preserves exact object member insertion order and exact number lexemes.
//! - Supports duplicate-key detection and canonical compact emission with optional recursive
//!   key stripping (e.g. omitting `"cache_control"`).

pub const MAX_JSON_DEPTH: usize = 64;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum JVal {
    Null,
    Bool(bool),
    Num(String),
    Str(String),
    Arr(Vec<JVal>),
    Obj(Vec<(String, JVal)>),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MemberLookup<'a> {
    Missing,
    Found(&'a JVal),
    Duplicate,
}

impl JVal {
    pub fn as_str(&self) -> Option<&str> {
        match self {
            JVal::Str(s) => Some(s.as_str()),
            _ => None,
        }
    }

    pub fn as_arr(&self) -> Option<&[JVal]> {
        match self {
            JVal::Arr(v) => Some(v.as_slice()),
            _ => None,
        }
    }

    pub fn as_obj(&self) -> Option<&[(String, JVal)]> {
        match self {
            JVal::Obj(v) => Some(v.as_slice()),
            _ => None,
        }
    }

    pub fn is_obj(&self) -> bool {
        matches!(self, JVal::Obj(_))
    }

    pub fn has_dup_keys(&self) -> bool {
        let JVal::Obj(members) = self else {
            return false;
        };
        if members.len() < 2 {
            return false;
        }
        let mut keys: Vec<&str> = members.iter().map(|(k, _)| k.as_str()).collect();
        keys.sort_unstable();
        keys.windows(2).any(|w| w[0] == w[1])
    }

    /// Recursively checks objects and arrays for any duplicate key, returning the dotted path
    /// (e.g. `hooks.PostToolUse` or `top-level 'foo'`) of the first duplicate found.
    pub fn first_dup_key_path(&self) -> Option<String> {
        self.find_dup_key_path("")
    }

    fn find_dup_key_path(&self, prefix: &str) -> Option<String> {
        match self {
            JVal::Obj(members) => {
                if members.len() >= 2 {
                    let mut seen = std::collections::HashSet::with_capacity(members.len());
                    for (k, _) in members {
                        if !seen.insert(k.as_str()) {
                            return Some(if prefix.is_empty() {
                                k.clone()
                            } else {
                                format!("{prefix}.{k}")
                            });
                        }
                    }
                }
                for (k, v) in members {
                    let child = if prefix.is_empty() {
                        k.clone()
                    } else {
                        format!("{prefix}.{k}")
                    };
                    if let Some(dup) = v.find_dup_key_path(&child) {
                        return Some(dup);
                    }
                }
                None
            }
            JVal::Arr(items) => {
                for (idx, item) in items.iter().enumerate() {
                    let child = format!("{prefix}[{idx}]");
                    if let Some(dup) = item.find_dup_key_path(&child) {
                        return Some(dup);
                    }
                }
                None
            }
            _ => None,
        }
    }

    pub fn member(&self, key: &str) -> MemberLookup<'_> {
        let JVal::Obj(members) = self else {
            return MemberLookup::Missing;
        };
        let mut found: Option<&JVal> = None;
        for (k, v) in members {
            if k == key {
                if found.is_some() {
                    return MemberLookup::Duplicate;
                }
                found = Some(v);
            }
        }
        match found {
            Some(v) => MemberLookup::Found(v),
            None => MemberLookup::Missing,
        }
    }

    pub fn emit_compact(&self, out: &mut Vec<u8>, skip_key: Option<&str>) {
        match self {
            JVal::Null => out.extend_from_slice(b"null"),
            JVal::Bool(false) => out.extend_from_slice(b"false"),
            JVal::Bool(true) => out.extend_from_slice(b"true"),
            JVal::Num(raw) => out.extend_from_slice(raw.as_bytes()),
            JVal::Str(s) => emit_json_string(out, s.as_bytes()),
            JVal::Arr(items) => {
                out.push(b'[');
                for (i, item) in items.iter().enumerate() {
                    if i > 0 {
                        out.push(b',');
                    }
                    item.emit_compact(out, skip_key);
                }
                out.push(b']');
            }
            JVal::Obj(members) => {
                out.push(b'{');
                let mut first = true;
                for (k, v) in members {
                    if skip_key == Some(k.as_str()) {
                        continue;
                    }
                    if !first {
                        out.push(b',');
                    }
                    first = false;
                    emit_json_string(out, k.as_bytes());
                    out.push(b':');
                    v.emit_compact(out, skip_key);
                }
                out.push(b'}');
            }
        }
    }
}

pub fn emit_json_string(out: &mut Vec<u8>, bytes: &[u8]) {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    out.push(b'"');
    let mut run_start = 0usize;
    for (i, &c) in bytes.iter().enumerate() {
        if c >= 0x20 && c != b'"' && c != b'\\' {
            continue;
        }
        if i > run_start {
            out.extend_from_slice(&bytes[run_start..i]);
        }
        match c {
            b'"' => out.extend_from_slice(b"\\\""),
            b'\\' => out.extend_from_slice(b"\\\\"),
            0x08 => out.extend_from_slice(b"\\b"),
            0x0c => out.extend_from_slice(b"\\f"),
            b'\n' => out.extend_from_slice(b"\\n"),
            b'\r' => out.extend_from_slice(b"\\r"),
            b'\t' => out.extend_from_slice(b"\\t"),
            _ => {
                out.extend_from_slice(&[
                    b'\\',
                    b'u',
                    b'0',
                    b'0',
                    HEX[(c >> 4) as usize],
                    HEX[(c & 0x0f) as usize],
                ]);
            }
        }
        run_start = i + 1;
    }
    if run_start < bytes.len() {
        out.extend_from_slice(&bytes[run_start..]);
    }
    out.push(b'"');
}

struct Parser<'a> {
    b: &'a [u8],
    pos: usize,
    depth: usize,
}

impl<'a> Parser<'a> {
    fn skip_ws(&mut self) {
        while self.pos < self.b.len() && matches!(self.b[self.pos], b' ' | b'\t' | b'\n' | b'\r') {
            self.pos += 1;
        }
    }

    fn parse_value(&mut self) -> Result<JVal, ()> {
        self.skip_ws();
        let &c = self.b.get(self.pos).ok_or(())?;
        match c {
            b'{' => self.parse_object(),
            b'[' => self.parse_array(),
            b'"' => self.parse_string().map(JVal::Str),
            b't' => {
                if self.b[self.pos..].starts_with(b"true") {
                    self.pos += 4;
                    Ok(JVal::Bool(true))
                } else {
                    Err(())
                }
            }
            b'f' => {
                if self.b[self.pos..].starts_with(b"false") {
                    self.pos += 5;
                    Ok(JVal::Bool(false))
                } else {
                    Err(())
                }
            }
            b'n' => {
                if self.b[self.pos..].starts_with(b"null") {
                    self.pos += 4;
                    Ok(JVal::Null)
                } else {
                    Err(())
                }
            }
            _ => self.parse_number(),
        }
    }

    fn parse_object(&mut self) -> Result<JVal, ()> {
        self.depth += 1;
        if self.depth > MAX_JSON_DEPTH {
            return Err(());
        }
        self.pos += 1; // '{'
        self.skip_ws();
        if self.b.get(self.pos) == Some(&b'}') {
            self.pos += 1;
            self.depth -= 1;
            return Ok(JVal::Obj(Vec::new()));
        }
        let mut members = Vec::new();
        loop {
            self.skip_ws();
            if self.b.get(self.pos) != Some(&b'"') {
                return Err(());
            }
            let key = self.parse_string()?;
            self.skip_ws();
            if self.b.get(self.pos) != Some(&b':') {
                return Err(());
            }
            self.pos += 1;
            let val = self.parse_value()?;
            members.push((key, val));
            self.skip_ws();
            match self.b.get(self.pos) {
                Some(&b',') => {
                    self.pos += 1;
                }
                Some(&b'}') => {
                    self.pos += 1;
                    self.depth -= 1;
                    return Ok(JVal::Obj(members));
                }
                _ => return Err(()),
            }
        }
    }

    fn parse_array(&mut self) -> Result<JVal, ()> {
        self.depth += 1;
        if self.depth > MAX_JSON_DEPTH {
            return Err(());
        }
        self.pos += 1; // '['
        self.skip_ws();
        if self.b.get(self.pos) == Some(&b']') {
            self.pos += 1;
            self.depth -= 1;
            return Ok(JVal::Arr(Vec::new()));
        }
        let mut items = Vec::new();
        loop {
            let val = self.parse_value()?;
            items.push(val);
            self.skip_ws();
            match self.b.get(self.pos) {
                Some(&b',') => {
                    self.pos += 1;
                }
                Some(&b']') => {
                    self.pos += 1;
                    self.depth -= 1;
                    return Ok(JVal::Arr(items));
                }
                _ => return Err(()),
            }
        }
    }

    fn parse_string(&mut self) -> Result<String, ()> {
        self.pos += 1; // opening '"'
        let start = self.pos;
        let mut has_escape = false;
        while self.pos < self.b.len() {
            let c = self.b[self.pos];
            if c == b'"' {
                let raw = &self.b[start..self.pos];
                self.pos += 1;
                if !has_escape {
                    // Whole buffer already validated as UTF-8.
                    let s = std::str::from_utf8(raw).map_err(|_| ())?;
                    return Ok(s.to_owned());
                }
                return decode_escaped_string(raw);
            }
            if c < 0x20 {
                return Err(());
            }
            if c == b'\\' {
                has_escape = true;
                self.pos += 2;
                if self.pos > self.b.len() {
                    return Err(());
                }
            } else {
                self.pos += 1;
            }
        }
        Err(())
    }

    fn parse_number(&mut self) -> Result<JVal, ()> {
        let start = self.pos;
        if self.b.get(self.pos) == Some(&b'-') {
            self.pos += 1;
        }
        match self.b.get(self.pos) {
            Some(&b'0') => {
                self.pos += 1;
            }
            Some(b'1'..=b'9') => {
                while self.pos < self.b.len() && self.b[self.pos].is_ascii_digit() {
                    self.pos += 1;
                }
            }
            _ => return Err(()),
        }
        if self.b.get(self.pos) == Some(&b'.') {
            self.pos += 1;
            if !self.b.get(self.pos).is_some_and(u8::is_ascii_digit) {
                return Err(());
            }
            while self.pos < self.b.len() && self.b[self.pos].is_ascii_digit() {
                self.pos += 1;
            }
        }
        if matches!(self.b.get(self.pos), Some(b'e' | b'E')) {
            self.pos += 1;
            if matches!(self.b.get(self.pos), Some(b'+' | b'-')) {
                self.pos += 1;
            }
            if !self.b.get(self.pos).is_some_and(u8::is_ascii_digit) {
                return Err(());
            }
            while self.pos < self.b.len() && self.b[self.pos].is_ascii_digit() {
                self.pos += 1;
            }
        }
        let s = std::str::from_utf8(&self.b[start..self.pos]).map_err(|_| ())?;
        Ok(JVal::Num(s.to_owned()))
    }
}

fn hex4(slice: &[u8]) -> Result<u32, ()> {
    if slice.len() < 4 {
        return Err(());
    }
    let mut v = 0u32;
    for &c in &slice[..4] {
        v <<= 4;
        v |= match c {
            b'0'..=b'9' => (c - b'0') as u32,
            b'a'..=b'f' => (c - b'a' + 10) as u32,
            b'A'..=b'F' => (c - b'A' + 10) as u32,
            _ => return Err(()),
        };
    }
    Ok(v)
}

fn decode_escaped_string(raw: &[u8]) -> Result<String, ()> {
    let mut out = Vec::with_capacity(raw.len());
    let mut i = 0usize;
    while i < raw.len() {
        let c = raw[i];
        if c < 0x20 {
            return Err(());
        }
        if c != b'\\' {
            out.push(c);
            i += 1;
            continue;
        }
        i += 1;
        let &esc = raw.get(i).ok_or(())?;
        i += 1;
        match esc {
            b'"' => out.push(b'"'),
            b'\\' => out.push(b'\\'),
            b'/' => out.push(b'/'),
            b'b' => out.push(0x08),
            b'f' => out.push(0x0c),
            b'n' => out.push(b'\n'),
            b'r' => out.push(b'\r'),
            b't' => out.push(b'\t'),
            b'u' => {
                let mut cp = hex4(raw.get(i..).ok_or(())?)?;
                i += 4;
                if (0xDC00..=0xDFFF).contains(&cp) {
                    return Err(());
                }
                if (0xD800..=0xDBFF).contains(&cp) {
                    if raw.get(i..i + 2) != Some(b"\\u") {
                        return Err(());
                    }
                    let lo = hex4(raw.get(i + 2..).ok_or(())?)?;
                    if !(0xDC00..=0xDFFF).contains(&lo) {
                        return Err(());
                    }
                    i += 6;
                    cp = 0x10000 + ((cp - 0xD800) << 10) + (lo - 0xDC00);
                }
                let ch = char::from_u32(cp).ok_or(())?;
                let mut buf = [0u8; 4];
                out.extend_from_slice(ch.encode_utf8(&mut buf).as_bytes());
            }
            _ => return Err(()),
        }
    }
    String::from_utf8(out).map_err(|_| ())
}

pub fn parse_strict(input: &[u8]) -> Result<JVal, ()> {
    if std::str::from_utf8(input).is_err() {
        return Err(());
    }
    if input.starts_with(&[0xEF, 0xBB, 0xBF]) {
        return Err(());
    }
    let mut p = Parser {
        b: input,
        pos: 0,
        depth: 0,
    };
    let val = p.parse_value()?;
    p.skip_ws();
    if p.pos != p.b.len() {
        return Err(());
    }
    Ok(val)
}
