//! Pure-Rust port of `guard_self_match.py`:
//! Keeps `pkill -f` / `pgrep -f` from matching the agent's own shell command line
//! by bracketing the first character of each regex alternative (`manage.py` -> `[m]anage.py`
//! when quoted, or `\[m]anage.py` when unquoted to prevent shell glob expansion).
//! Heredoc bodies are masked and ignored. Patterns that cannot be safely rewritten
//! (e.g. starting with `$`, `.`, `(`) return `SelfMatchOutcome::Unrewritable(DENY_REASON)`.

pub const DENY_REASON: &str = "pkill -f / pgrep -f also matches this command's own shell, because its command line contains the pattern, and this pattern could not be rewritten automatically. Use one of:\n\
- pgrep -x <name> / pkill -x <name> (exact process name)\n\
- kill \"$(cat <pidfile>)\" with a PID you saved when starting it\n\
- systemctl --user stop <unit>\n\
- bracket one character so the pattern cannot match itself: pgrep -f '[m]anage.py test'";

#[derive(Debug, PartialEq, Eq)]
pub enum SelfMatchOutcome {
    Unchanged,
    Rewritten(String),
    Unrewritable(&'static str),
}

pub fn rewrite_self_match(command: &str) -> SelfMatchOutcome {
    // Ultra-fast path: 99.9% of commands never mention pkill or pgrep.
    if !command.contains("pkill") && !command.contains("pgrep") {
        return SelfMatchOutcome::Unchanged;
    }

    let scanned = mask_heredoc_bodies(command);
    let mut insertions: Vec<(usize, &'static str, String)> = Vec::new();

    for cmd_end in find_pkill_pgrep_ends(&scanned) {
        let spans = words_after(&scanned, cmd_end);
        if let Some((begin, end)) = pattern_span(&scanned, &spans) {
            match bracket_insertions(&scanned, begin, end) {
                Ok(ins) => insertions.extend(ins),
                Err(()) => return SelfMatchOutcome::Unrewritable(DENY_REASON),
            }
        }
    }

    if insertions.is_empty() {
        return SelfMatchOutcome::Unchanged;
    }

    insertions.sort_by_key(|a| std::cmp::Reverse(a.0));
    let mut result = command.to_string();
    for (byte_idx, opening, closing) in insertions {
        // Safe because we preserved byte offsets in mask_heredoc_bodies and char is ASCII
        if let Some(ch) = result[byte_idx..].chars().next() {
            let next_idx = byte_idx + ch.len_utf8();
            let mut replacement = String::with_capacity(opening.len() + closing.len());
            replacement.push_str(opening);
            replacement.push_str(&closing);
            result.replace_range(byte_idx..next_idx, &replacement);
        }
    }
    SelfMatchOutcome::Rewritten(result)
}

fn is_word_or_dot_or_dash(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_' || b == b'.' || b == b'-'
}

fn is_word_char(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

fn is_bracketable(c: char) -> bool {
    c.is_ascii_alphanumeric()
        || matches!(c, '_' | '/' | ':' | '@' | '%' | ',' | '=' | '+' | '-')
}

/// Mask heredoc bodies with ASCII spaces of equal byte length so byte offsets stay identical.
fn mask_heredoc_bodies(command: &str) -> String {
    let mut out = String::with_capacity(command.len());
    let mut pending: Vec<String> = Vec::new();
    let lines: Vec<&str> = command.split('\n').collect();

    for (idx, line) in lines.iter().enumerate() {
        if idx > 0 {
            out.push('\n');
        }
        if !pending.is_empty() {
            for _ in 0..line.len() {
                out.push(' ');
            }
            if line.trim() == pending[0] {
                pending.remove(0);
            }
            continue;
        }
        out.push_str(line);
        extract_heredoc_delims(line, &mut pending);
    }
    out
}

fn extract_heredoc_delims(line: &str, pending: &mut Vec<String>) {
    let bytes = line.as_bytes();
    let mut i = 0;
    while i + 1 < bytes.len() {
        if bytes[i] == b'<' && bytes[i + 1] == b'<' {
            // Skip `<<<` herestrings
            if bytes.get(i + 2) == Some(&b'<') {
                i += 3;
                continue;
            }
            i += 2;
            if bytes.get(i) == Some(&b'-') {
                i += 1;
            }
            while i < bytes.len() && matches!(bytes[i], b' ' | b'\t') {
                i += 1;
            }
            let quote = if i < bytes.len() && matches!(bytes[i], b'\'' | b'"') {
                let q = bytes[i];
                i += 1;
                Some(q)
            } else {
                None
            };
            let start = i;
            while i < bytes.len() && is_word_char(bytes[i]) {
                i += 1;
            }
            if i > start {
                let delim = &line[start..i];
                let ok = match quote {
                    Some(q) => {
                        if bytes.get(i) == Some(&q) {
                            i += 1;
                            true
                        } else {
                            false
                        }
                    }
                    None => true,
                };
                if ok {
                    pending.push(delim.to_string());
                }
            }
        } else {
            i += 1;
        }
    }
}

/// Find end byte indices of `pkill` or `pgrep` not bounded by `[\w.-]`.
fn find_pkill_pgrep_ends(text: &str) -> Vec<usize> {
    let bytes = text.as_bytes();
    let mut ends = Vec::new();
    let mut i = 0;
    while i + 5 <= bytes.len() {
        if &bytes[i..i + 5] == b"pkill" || &bytes[i..i + 5] == b"pgrep" {
            let prev_ok = i == 0 || !is_word_or_dot_or_dash(bytes[i - 1]);
            let next_ok = i + 5 == bytes.len() || !is_word_or_dot_or_dash(bytes[i + 5]);
            if prev_ok && next_ok {
                ends.push(i + 5);
                i += 5;
                continue;
            }
        }
        i += 1;
    }
    ends
}

fn is_separator(b: u8) -> bool {
    matches!(b, b';' | b'|' | b'&' | b'\n' | b')')
}

fn words_after(text: &str, start: usize) -> Vec<(usize, usize)> {
    let bytes = text.as_bytes();
    let end = bytes.len();
    let mut spans = Vec::new();
    let mut i = start;

    while i < end {
        if bytes[i] == b'\\' && bytes.get(i + 1) == Some(&b'\n') {
            i += 2;
            continue;
        }
        if matches!(bytes[i], b' ' | b'\t') {
            i += 1;
            continue;
        }
        if is_separator(bytes[i]) {
            break;
        }
        let begin = i;
        while i < end && !matches!(bytes[i], b' ' | b'\t') && !is_separator(bytes[i]) {
            if matches!(bytes[i], b'\'' | b'"') {
                let q = bytes[i];
                if let Some(rel) = text[i + 1..].find(q as char) {
                    i = i + 1 + rel + 1;
                } else {
                    i = end;
                }
            } else if bytes[i] == b'\\' {
                i = (i + 2).min(end);
            } else {
                i += 1;
            }
        }
        spans.push((begin, i.min(end)));
    }
    spans
}

fn is_full_option(word: &str) -> bool {
    if word == "--full" {
        return true;
    }
    let Some(rest) = word.strip_prefix('-') else {
        return false;
    };
    !rest.is_empty() && rest.bytes().all(|b| b.is_ascii_alphabetic()) && rest.contains('f')
}

/// Matches `\d*(?:>>?|<|>&|&>)` at start of word; returns `(matches_prefix, matches_full)`.
fn match_redirect(word: &str) -> (bool, bool) {
    let bytes = word.as_bytes();
    let mut i = 0;
    while i < bytes.len() && bytes[i].is_ascii_digit() {
        i += 1;
    }
    let rest = &word[i..];
    let op_len = if rest.starts_with(">>") || rest.starts_with(">&") || rest.starts_with("&>") {
        2
    } else if rest.starts_with('>') || rest.starts_with('<') {
        1
    } else {
        return (false, false);
    };
    (true, i + op_len == word.len())
}

fn pattern_span(text: &str, spans: &[(usize, usize)]) -> Option<(usize, usize)> {
    if !spans.iter().any(|&(b, e)| is_full_option(&text[b..e])) {
        return None;
    }
    let mut positional = None;
    let mut skip_next = false;
    for &(b, e) in spans {
        let word = &text[b..e];
        if skip_next {
            skip_next = false;
            continue;
        }
        let (is_redir_prefix, is_redir_full) = match_redirect(word);
        if is_redir_full {
            skip_next = true;
        } else if is_redir_prefix || word.starts_with('-') {
            continue;
        } else {
            positional = Some((b, e));
        }
    }
    positional
}

fn bracket_insertions(
    text: &str,
    begin: usize,
    end: usize,
) -> Result<Vec<(usize, &'static str, String)>, ()> {
    let mut insertions = Vec::new();
    let mut quote: Option<char> = None;
    let mut at_start = true;

    for (rel_idx, ch) in text[begin..end].char_indices() {
        let abs_idx = begin + rel_idx;
        if quote.is_none() && matches!(ch, '\'' | '"') {
            quote = Some(ch);
            continue;
        }
        if quote == Some(ch) {
            quote = None;
            continue;
        }
        if at_start && ch != '^' {
            if ch != '[' {
                if !is_bracketable(ch) {
                    return Err(());
                }
                let opening = if quote.is_some() { "[" } else { "\\[" };
                insertions.push((abs_idx, opening, format!("{ch}]")));
            }
            at_start = false;
        } else if ch == '|' {
            at_start = true;
        }
    }
    Ok(insertions)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn assert_rewrites(cmd: &str, expected: &str) {
        assert_eq!(
            rewrite_self_match(cmd),
            SelfMatchOutcome::Rewritten(expected.to_string()),
            "input: {cmd}"
        );
    }

    #[test]
    fn full_parity_with_test_guard_self_match() {
        assert_rewrites(
            r#"pkill -f "manage.py runserver 8000""#,
            r#"pkill -f "[m]anage.py runserver 8000""#,
        );
        assert_rewrites("pkill -f manage.py", r"pkill -f \[m]anage.py");
        assert_rewrites(
            r#"pgrep -af "wt-jinn|manage.py test" | head"#,
            r#"pgrep -af "[w]t-jinn|[m]anage.py test" | head"#,
        );
        assert_rewrites(
            r#"while pgrep -f "linux-shot $S/f4" >/dev/null; do sleep 2; done"#,
            r#"while pgrep -f "[l]inux-shot $S/f4" >/dev/null; do sleep 2; done"#,
        );
        assert_rewrites(
            "pgrep -u me -f foo 2>/dev/null",
            r"pgrep -u me -f \[f]oo 2>/dev/null",
        );
        assert_rewrites(
            "pgrep -f foo > /dev/null",
            r"pgrep -f \[f]oo > /dev/null",
        );
        assert_rewrites("pkill -9 -f celery", r"pkill -9 -f \[c]elery");
        assert_rewrites("pkill --full celery", r"pkill --full \[c]elery");
        assert_rewrites(r#"pgrep -f "^foo""#, r#"pgrep -f "^[f]oo""#);
        assert_rewrites(
            r#"ssh pc 'pkill -f "57688:127.0.0.1" ; echo ok'"#,
            r#"ssh pc 'pkill -f "[5]7688:127.0.0.1" ; echo ok'"#,
        );
        assert_rewrites("ssh pc 'pkill -f foo'", r"ssh pc 'pkill -f \[f]oo'");
        assert_rewrites(
            r#"pkill -f "a b"; pgrep -f c"#,
            r#"pkill -f "[a] b"; pgrep -f \[c]"#,
        );
        assert_rewrites(
            "cat <<EOF\npkill -f x\nEOF\npkill -f y",
            "cat <<EOF\npkill -f x\nEOF\npkill -f \\[y]",
        );

        for unchanged in [
            "pgrep -f '[m]anage.py'",
            "pgrep -x foo",
            "pkill celery",
            "echo pkill",
            "grep -n 'pkill -f' notes.md",
            "python3 - <<'EOF'\nprint('pkill -f / pgrep -f')\nEOF\necho done",
        ] {
            assert_eq!(
                rewrite_self_match(unchanged),
                SelfMatchOutcome::Unchanged,
                "expected unchanged: {unchanged}"
            );
        }

        for unrewritable in [r#"pgrep -f "$PAT""#, "pkill -f '.*celery'", "pkill -f '(a|b)'"] {
            assert!(
                matches!(
                    rewrite_self_match(unrewritable),
                    SelfMatchOutcome::Unrewritable(_)
                ),
                "expected unrewritable: {unrewritable}"
            );
        }
    }
}
