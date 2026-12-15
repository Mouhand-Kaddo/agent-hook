use super::{Changes, git};
use std::collections::HashMap;
use std::fs;
use std::path::Path;

fn directive<'a>(file: &str, line: &'a str) -> Option<&'a str> {
    if !has_suppression(file, line) {
        return None;
    }
    let python = file.ends_with(".py") || file.ends_with(".pyi");
    Some(
        find_comment_outside_strings(line, python)
            .unwrap_or(line)
            .trim(),
    )
}

pub(super) fn check(root: &Path, changes: &Changes) -> Result<(), String> {
    let mut fresh = Vec::new();
    let mut removed = HashMap::<String, usize>::new();
    let mut tracked = changes
        .files
        .iter()
        .filter(|p| !changes.untracked.contains(*p))
        .chain(&changes.deleted)
        .peekable();
    if let Some(head) = &changes.head
        && tracked.peek().is_some()
    {
        let out = git(root)
            .args([
                "-c",
                "diff.noprefix=false",
                "-c",
                "diff.mnemonicPrefix=false",
                "diff",
                "--no-color",
                "--no-ext-diff",
                "--no-textconv",
                "--find-renames",
                "--output-indicator-new=>",
                "--output-indicator-old=<",
                "-U0",
                head,
                "--",
            ])
            .args(tracked)
            .output()
            .map_err(|e| format!("git diff: {e}"))?;
        if !out.status.success() {
            return Err(format!("git diff failed ({})", out.status));
        }
        let text = String::from_utf8_lossy(&out.stdout);
        let mut file = "";
        let mut deleted = false;
        let mut hunk = HashMap::<&str, usize>::new();
        for line in text.lines() {
            if let Some(name) = line
                .strip_prefix("--- a/")
                .or_else(|| line.strip_prefix("+++ b/"))
            {
                file = name.trim_end_matches('\t');
                deleted = false;
            } else if line == "+++ /dev/null" {
                deleted = true;
            } else if line.starts_with("@@") {
                hunk.clear();
            } else if let Some(old) = line.strip_prefix('<')
                && let Some(key) = directive(file, old)
            {
                if deleted {
                    *removed.entry(old.trim().to_owned()).or_default() += 1;
                } else {
                    *hunk.entry(key).or_default() += 1;
                }
            } else if let Some(new) = line.strip_prefix('>')
                && let Some(key) = directive(file, new)
            {
                let count = hunk.entry(key).or_default();
                if *count > 0 {
                    *count -= 1;
                } else {
                    fresh.push(format!("{file}: {new}"));
                }
            }
        }
    }
    for file in &changes.files {
        if changes.head.is_some() && !changes.untracked.contains(file) {
            continue;
        }
        let source = fs::read_to_string(root.join(file)).map_err(|e| format!("{file}: {e}"))?;
        for line in source.lines().filter(|s| has_suppression(file, s)) {
            if let Some(count) = removed.get_mut(line.trim())
                && *count > 0
            {
                *count -= 1;
            } else {
                fresh.push(format!("{file}: {line}"));
            }
        }
    }
    if fresh.is_empty() {
        Ok(())
    } else {
        Err(fresh.join("\n"))
    }
}

fn find_comment_outside_strings(line: &str, python_style: bool) -> Option<&str> {
    let bytes = line.as_bytes();
    let len = bytes.len();
    let mut i = 0;
    let mut quote: Option<u8> = None;

    while i < len {
        let b = bytes[i];
        if let Some(q) = quote {
            if b == b'\\'
                && i + 1 < len
                && let Some(ch) = line[i + 1..].chars().next()
            {
                i += 1 + ch.len_utf8();
                continue;
            }
            if b == q {
                quote = None;
            }
            if let Some(ch) = line[i..].chars().next() {
                i += ch.len_utf8();
            } else {
                i += 1;
            }
            continue;
        }

        if matches!(b, b'\'' | b'"') || (!python_style && b == b'`') {
            quote = Some(b);
            i += 1;
            continue;
        }

        if python_style && b == b'#' {
            return Some(&line[i + 1..]);
        }
        if !python_style && b == b'/' && matches!(bytes.get(i + 1), Some(b'/' | b'*')) {
            return Some(&line[i + 2..]);
        }

        if let Some(ch) = line[i..].chars().next() {
            i += ch.len_utf8();
        } else {
            i += 1;
        }
    }
    None
}

pub fn has_suppression(file_path: &str, line: &str) -> bool {
    let ext = Path::new(file_path)
        .extension()
        .and_then(|e| e.to_str())
        .unwrap_or("");

    if ext == "rs" {
        let trimmed = line.trim_start();
        if trimmed.starts_with("#[allow(") || trimmed.starts_with("#![allow(") {
            return true;
        }
    }

    let comment_tail = match ext {
        "py" | "pyi" => find_comment_outside_strings(line, true),
        "ts" | "tsx" | "mts" | "cts" | "js" | "jsx" | "mjs" | "cjs" | "go" | "rs" => {
            find_comment_outside_strings(line, false)
        }
        _ => None,
    };

    let Some(comment) = comment_tail else {
        return false;
    };

    for tok in [
        "noqa",
        "eslint-disable",
        "@ts-ignore",
        "@ts-nocheck",
        "@ts-expect-error",
        "biome-ignore",
        "nolint",
        "nosec",
    ] {
        if contains_word(comment, tok) {
            return true;
        }
    }

    for prefix in ["type:", "ty:", "pyright:"] {
        for (idx, _) in comment.match_indices(prefix) {
            if idx > 0 {
                let prev = comment.as_bytes()[idx - 1];
                if prev.is_ascii_alphanumeric() || prev == b'_' {
                    continue;
                }
            }
            if comment[idx + prefix.len()..]
                .trim_start_matches(' ')
                .starts_with("ignore")
            {
                return true;
            }
        }
    }
    false
}

fn contains_word(haystack: &str, needle: &str) -> bool {
    for (idx, _) in haystack.match_indices(needle) {
        let before_ok = idx == 0 || {
            let b = haystack.as_bytes()[idx - 1];
            !(b.is_ascii_alphanumeric() || b == b'_')
        };
        let after_idx = idx + needle.len();
        let after_ok = after_idx == haystack.len() || {
            let b = haystack.as_bytes()[after_idx];
            !(b.is_ascii_alphanumeric() || b == b'_')
        };
        if before_ok && after_ok {
            return true;
        }
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detects_error_suppression_comments_without_false_positives() {
        for (file, hit) in [
            ("a.py", "x = foo()  # type: ignore[arg-type]"),
            ("a.py", "d = {'type:x': 1}  # type: ignore"),
            ("a.py", "x = foo()  # ty: ignore"),
            ("a.py", "x = foo()  # pyright: ignore"),
            ("a.py", "x = foo()  # noqa: E501"),
            ("a.ts", "// eslint-disable-next-line"),
            ("a.ts", "// @ts-expect-error legacy"),
            ("a.rs", "#[allow(dead_code)]"),
            ("a.rs", "#![allow(unused)]"),
            ("a.go", "//nolint:errcheck"),
        ] {
            assert!(
                has_suppression(file, hit),
                "expected suppression hit: {file}: {hit}"
            );
        }

        for (file, clean) in [
            (
                "a.ts",
                "const obj = { property: ignoreCase, empty: ignoreEmpty };",
            ),
            ("a.ts", "const url = \"https://example.test/noqa\";"),
            (
                "a.ts",
                "const url2 = `https://example.test/eslint-disable`;",
            ),
            ("a.py", "msg = 'https://example.test/#noqa'"),
            (
                "a.rs",
                "const LITERALS: &[&str] = &[\"noqa\", \"nolint\", \"#[allow(\"];",
            ),
            ("a.py", "msg = 'noqa is not a comment here'"),
            ("a.rs", "let allow_list = vec![1, 2];"),
        ] {
            assert!(
                !has_suppression(file, clean),
                "unexpected false positive: {file}: {clean}"
            );
        }
    }
}
