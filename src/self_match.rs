//! Pure-Rust port of `guard_self_match.py` with UTF-8-safe command-position parsing:
//! Keeps `pkill -f` / `pgrep -f` from matching the agent's own shell command line
//! by bracketing the first character of each regex alternative (`manage.py` -> `[m]anage.py`
//! when quoted, or `\[m]anage.py` when unquoted to prevent shell glob expansion).

use crate::shell::{
    EnvShortOpt, decode_ansi_c, is_cmd_subst_token, is_env_assignment,
    mask_heredoc_bodies_detailed, parse_env_short_opt, parse_shell_c_flag, scan_arith_subst,
    scan_backtick_subst, scan_cmd_subst, short_opt_takes_next_arg, split_env_s_words,
    unwrap_command,
};
use std::collections::HashSet;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ParseMode {
    Shell(u8),
    NoGlob,
}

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

#[derive(Debug, Clone)]
struct SpanToken {
    begin: usize,
    end: usize,
    unquoted: String,
    quote_wrapper: Option<(usize, usize)>,
}

pub fn rewrite_self_match(command: &str) -> SelfMatchOutcome {
    if !command.contains("pkill")
        && !command.contains("pgrep")
        && !command.contains('\\')
        && !command.contains('\'')
        && !command.contains('"')
    {
        return SelfMatchOutcome::Unchanged;
    }

    let masked_res = mask_heredoc_bodies_detailed(command);
    if masked_res.depth_exceeded {
        return SelfMatchOutcome::Unrewritable(DENY_REASON);
    }
    let mut insertions: Vec<(usize, &'static str, String)> = Vec::new();
    if collect_insertions(
        &masked_res.masked,
        0,
        masked_res.masked.len(),
        0,
        ParseMode::Shell(0),
        &mut insertions,
    )
    .is_err()
    {
        return SelfMatchOutcome::Unrewritable(DENY_REASON);
    }
    for (sub_start, sub_end) in masked_res.unquoted_substitution_spans {
        if collect_insertions(
            command,
            sub_start,
            sub_end,
            1,
            ParseMode::Shell(0),
            &mut insertions,
        )
        .is_err()
        {
            return SelfMatchOutcome::Unrewritable(DENY_REASON);
        }
    }

    if insertions.is_empty() {
        return SelfMatchOutcome::Unchanged;
    }

    insertions.sort_by_key(|a| std::cmp::Reverse(a.0));
    let mut seen_offsets = HashSet::new();
    let mut result = command.to_string();
    for (byte_idx, opening, closing) in insertions {
        if !seen_offsets.insert(byte_idx)
            || !result.is_char_boundary(byte_idx)
            || byte_idx >= result.len()
        {
            continue;
        }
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

fn collect_insertions(
    text: &str,
    range_start: usize,
    range_end: usize,
    depth: u8,
    parse_mode: ParseMode,
    insertions: &mut Vec<(usize, &'static str, String)>,
) -> Result<(), ()> {
    if range_start >= range_end {
        return Ok(());
    }
    if depth > 4 {
        let slice = &text[range_start..range_end];
        return if slice.contains("pkill") || slice.contains("pgrep") {
            Err(())
        } else {
            Ok(())
        };
    }

    let slice = &text[range_start..range_end];
    let (commands, embedded_subs, depth_exceeded) = split_simple_commands(slice, range_start);
    if depth_exceeded && (slice.contains("pkill") || slice.contains("pgrep")) {
        return Err(());
    }

    for (sub_start, sub_end) in embedded_subs {
        collect_insertions(text, sub_start, sub_end, depth + 1, parse_mode, insertions)?;
    }

    for cmd_tokens in commands {
        let Some((exe_idx, exe)) = find_command_head(&cmd_tokens) else {
            continue;
        };
        let args = &cmd_tokens[exe_idx + 1..];

        if matches!(exe, "pkill" | "pgrep") {
            if let Some((pat_begin, pat_end)) = pattern_span(text, args) {
                insertions.extend(bracket_insertions(text, pat_begin, pat_end, parse_mode)?);
            }
            continue;
        }

        if let Some((inner_start, inner_end, next_mode)) =
            extract_nested_exec_span(exe, args, parse_mode)?
        {
            collect_insertions(
                text,
                inner_start,
                inner_end,
                depth + 1,
                next_mode,
                insertions,
            )?;
        }
    }
    Ok(())
}

fn split_simple_commands(
    slice: &str,
    base_offset: usize,
) -> (Vec<Vec<SpanToken>>, Vec<(usize, usize)>, bool) {
    let bytes = slice.as_bytes();
    let len = bytes.len();
    let mut commands = Vec::new();
    let mut embedded_subs = Vec::new();
    let mut depth_exceeded = false;
    let mut cur_cmd: Vec<SpanToken> = Vec::new();
    let mut i = 0;

    while i < len {
        if bytes[i] == b'\\' && bytes.get(i + 1) == Some(&b'\n') {
            i += 2;
            continue;
        }
        if matches!(bytes[i], b' ' | b'\t' | b'\r') {
            i += 1;
            continue;
        }
        if bytes[i] == b'#' {
            while i < len && bytes[i] != b'\n' {
                i += 1;
            }
            continue;
        }
        if bytes[i] == b'&' && bytes.get(i + 1) == Some(&b'>') {
            let tok_start = i;
            i += 2;
            if bytes.get(i) == Some(&b'>') {
                i += 1;
            }
            let unquoted = slice[tok_start..i].to_string();
            cur_cmd.push(SpanToken {
                begin: base_offset + tok_start,
                end: base_offset + i,
                unquoted,
                quote_wrapper: None,
            });
            continue;
        }
        if matches!(bytes[i], b';' | b'|' | b'&' | b'\n' | b'(' | b')') {
            if !cur_cmd.is_empty() {
                commands.push(std::mem::take(&mut cur_cmd));
            }
            if (matches!(bytes[i], b'|' | b'&') && bytes.get(i + 1) == Some(&bytes[i]))
                || (bytes[i] == b'|' && bytes.get(i + 1) == Some(&b'&'))
            {
                i += 2;
            } else {
                i += 1;
            }
            continue;
        }
        if matches!(bytes[i], b'<' | b'>') && bytes.get(i + 1) != Some(&b'(') {
            let tok_start = i;
            if bytes[i] == b'<' {
                i += 1;
                if bytes.get(i) == Some(&b'<') {
                    i += 1;
                    if matches!(bytes.get(i), Some(b'<' | b'-')) {
                        i += 1;
                    }
                } else if bytes.get(i) == Some(&b'>') {
                    i += 1;
                } else if bytes.get(i) == Some(&b'&') {
                    i += 1;
                    let fd_start = i;
                    while i < len && (bytes[i].is_ascii_digit() || bytes[i] == b'-') {
                        i += 1;
                    }
                    if i == fd_start {
                        i = fd_start;
                    }
                }
            } else {
                i += 1;
                if matches!(bytes.get(i), Some(b'>' | b'|')) {
                    i += 1;
                } else if bytes.get(i) == Some(&b'&') {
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
                    if !is_fd_dup {
                        i = fd_start;
                    }
                }
            }
            cur_cmd.push(SpanToken {
                begin: base_offset + tok_start,
                end: base_offset + i,
                unquoted: slice[tok_start..i].to_string(),
                quote_wrapper: None,
            });
            continue;
        }

        let tok_start = i;
        let mut unquoted = String::new();
        let mut quote_wrapper: Option<(usize, usize)> = None;
        let mut segments = 0usize;

        while i < len {
            let b = bytes[i];
            if matches!(
                b,
                b' ' | b'\t' | b'\r' | b';' | b'|' | b'&' | b'\n' | b'(' | b')'
            ) {
                break;
            }
            if matches!(b, b'<' | b'>') {
                if bytes.get(i + 1) == Some(&b'(') {
                    segments += 1;
                    quote_wrapper = None;
                    let prefix = b as char;
                    if let Some((sub, next_i)) = scan_cmd_subst(slice, i + 2) {
                        embedded_subs.push((base_offset + i + 2, base_offset + i + 2 + sub.len()));
                        unquoted.push_str(&format!("{prefix}({sub})"));
                        i = next_i;
                    } else {
                        depth_exceeded = true;
                        break;
                    }
                    continue;
                }
                let all_digits_prefix =
                    i > tok_start && slice[tok_start..i].bytes().all(|c| c.is_ascii_digit());
                if !all_digits_prefix {
                    break;
                }
                if b == b'<' {
                    i += 1;
                    if bytes.get(i) == Some(&b'<') {
                        i += 1;
                        if matches!(bytes.get(i), Some(b'<' | b'-')) {
                            i += 1;
                        }
                    } else if bytes.get(i) == Some(&b'>') {
                        i += 1;
                    } else if bytes.get(i) == Some(&b'&') {
                        i += 1;
                        while i < len && (bytes[i].is_ascii_digit() || bytes[i] == b'-') {
                            i += 1;
                        }
                    }
                } else {
                    i += 1;
                    if matches!(bytes.get(i), Some(b'>' | b'|')) {
                        i += 1;
                    } else if bytes.get(i) == Some(&b'&') {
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
                        if !is_fd_dup {
                            i = fd_start;
                        }
                    }
                }
                unquoted = slice[tok_start..i].to_string();
                break;
            }

            if b == b'$' && bytes.get(i + 1) == Some(&b'\'') {
                segments += 1;
                quote_wrapper = None;
                let (dec, next_i) = decode_ansi_c(slice, i + 2);
                unquoted.push_str(&dec);
                i = next_i;
                continue;
            }
            if b == b'$' && bytes.get(i + 1) == Some(&b'(') && bytes.get(i + 2) == Some(&b'(') {
                segments += 1;
                quote_wrapper = None;
                if let Some((sub, next_i)) = scan_arith_subst(slice, i + 3) {
                    embedded_subs.push((base_offset + i + 3, base_offset + i + 3 + sub.len()));
                    unquoted.push_str(&format!("$(({sub}))"));
                    i = next_i;
                } else {
                    depth_exceeded = true;
                    break;
                }
                continue;
            }
            if b == b'$' && bytes.get(i + 1) == Some(&b'(') {
                segments += 1;
                quote_wrapper = None;
                if let Some((sub, next_i)) = scan_cmd_subst(slice, i + 2) {
                    embedded_subs.push((base_offset + i + 2, base_offset + i + 2 + sub.len()));
                    unquoted.push_str(&format!("$({sub})"));
                    i = next_i;
                } else {
                    depth_exceeded = true;
                    break;
                }
                continue;
            }
            if b == b'`' {
                segments += 1;
                quote_wrapper = None;
                if let Some((sub, next_i)) = scan_backtick_subst(slice, i + 1) {
                    embedded_subs.push((base_offset + i + 1, base_offset + i + 1 + sub.len()));
                    unquoted.push_str(&format!("`{sub}`"));
                    i = next_i;
                } else {
                    i += 1;
                }
                continue;
            }

            if b == b'\'' {
                segments += 1;
                let inner_start = i + 1;
                i += 1;
                while i < len && bytes[i] != b'\'' {
                    let ch = slice[i..].chars().next().unwrap();
                    unquoted.push(ch);
                    i += ch.len_utf8();
                }
                let inner_end = i;
                if i < len && bytes[i] == b'\'' {
                    i += 1;
                }
                if segments == 1 && tok_start == inner_start - 1 {
                    quote_wrapper = Some((base_offset + inner_start, base_offset + inner_end));
                } else {
                    quote_wrapper = None;
                }
            } else if b == b'"' {
                segments += 1;
                let inner_start = i + 1;
                i += 1;
                while i < len && bytes[i] != b'"' {
                    if bytes[i] == b'\\' && i + 1 < len {
                        let ch = slice[i + 1..].chars().next().unwrap();
                        if matches!(ch, '"' | '\\' | '$' | '`' | '\n') {
                            unquoted.push(ch);
                            i += 1 + ch.len_utf8();
                            continue;
                        }
                        unquoted.push('\\');
                        i += 1;
                        continue;
                    }
                    if bytes[i] == b'$'
                        && bytes.get(i + 1) == Some(&b'(')
                        && bytes.get(i + 2) == Some(&b'(')
                    {
                        if let Some((sub, next_i)) = scan_arith_subst(slice, i + 3) {
                            embedded_subs
                                .push((base_offset + i + 3, base_offset + i + 3 + sub.len()));
                            unquoted.push_str(&format!("$(({sub}))"));
                            i = next_i;
                        } else {
                            depth_exceeded = true;
                            break;
                        }
                        continue;
                    }
                    if bytes[i] == b'$' && bytes.get(i + 1) == Some(&b'(') {
                        if let Some((sub, next_i)) = scan_cmd_subst(slice, i + 2) {
                            embedded_subs
                                .push((base_offset + i + 2, base_offset + i + 2 + sub.len()));
                            unquoted.push_str(&format!("$({sub})"));
                            i = next_i;
                        } else {
                            depth_exceeded = true;
                            break;
                        }
                        continue;
                    }
                    if bytes[i] == b'`'
                        && let Some((sub, next_i)) = scan_backtick_subst(slice, i + 1)
                    {
                        embedded_subs.push((base_offset + i + 1, base_offset + i + 1 + sub.len()));
                        unquoted.push_str(&format!("`{sub}`"));
                        i = next_i;
                        continue;
                    }
                    let ch = slice[i..].chars().next().unwrap();
                    unquoted.push(ch);
                    i += ch.len_utf8();
                }
                let inner_end = i;
                if i < len && bytes[i] == b'"' {
                    i += 1;
                }
                if segments == 1 && tok_start == inner_start - 1 {
                    quote_wrapper = Some((base_offset + inner_start, base_offset + inner_end));
                } else {
                    quote_wrapper = None;
                }
            } else if b == b'\\' && i + 1 < len {
                segments += 1;
                quote_wrapper = None;
                let ch = slice[i + 1..].chars().next().unwrap();
                unquoted.push(ch);
                i += 1 + ch.len_utf8();
            } else {
                segments += 1;
                quote_wrapper = None;
                let ch = slice[i..].chars().next().unwrap();
                unquoted.push(ch);
                i += ch.len_utf8();
            }
        }

        if segments > 1 {
            quote_wrapper = None;
        }
        let tok_end = i;
        cur_cmd.push(SpanToken {
            begin: base_offset + tok_start,
            end: base_offset + tok_end,
            unquoted,
            quote_wrapper,
        });
    }

    if !cur_cmd.is_empty() {
        commands.push(cur_cmd);
    }
    (commands, embedded_subs, depth_exceeded)
}

fn find_command_head(tokens: &[SpanToken]) -> Option<(usize, &str)> {
    let mut i = 0;
    while i < tokens.len() {
        let word = tokens[i].unquoted.as_str();
        if matches!(
            word,
            "if" | "then" | "elif" | "else" | "while" | "until" | "do" | "!" | "{" | "}"
        ) {
            i += 1;
            continue;
        }
        if is_env_assignment(word) || is_cmd_subst_token(word) {
            i += 1;
            continue;
        }
        let base = word.rsplit('/').next().unwrap_or(word);
        match base {
            "sudo" | "doas" => {
                i += 1;
                while i < tokens.len() {
                    let f = tokens[i].unquoted.as_str();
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
                    let f = tokens[i].unquoted.as_str();
                    if f == "--" {
                        i += 1;
                        break;
                    } else if is_cmd_subst_token(f) {
                        i += 1;
                    } else if f == "--split-string" || f.starts_with("--split-string=") {
                        return Some((env_idx, "env"));
                    } else if matches!(f, "--unset" | "--chdir" | "--argv0") {
                        i += 2;
                    } else if f.starts_with("--") || is_env_assignment(f) {
                        i += 1;
                    } else {
                        match parse_env_short_opt(f) {
                            EnvShortOpt::SplitAttached(_) | EnvShortOpt::SplitNextArg => {
                                return Some((env_idx, "env"));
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
                    let f = tokens[i].unquoted.as_str();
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
                    let f = tokens[i].unquoted.as_str();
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
                    let f = tokens[i].unquoted.as_str();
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
                    let f = tokens[i].unquoted.as_str();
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
                while i < tokens.len() && is_cmd_subst_token(tokens[i].unquoted.as_str()) {
                    i += 1;
                }
                if i < tokens.len() {
                    i += 1;
                }
            }
            _ => return Some((i, base)),
        }
    }
    None
}

fn next_shell_mode(mode: ParseMode, delta: u8, inner_has_pkill: bool) -> Result<ParseMode, ()> {
    match mode {
        ParseMode::Shell(n) => Ok(ParseMode::Shell(n.saturating_add(delta))),
        ParseMode::NoGlob => {
            if inner_has_pkill {
                Err(())
            } else {
                Ok(ParseMode::Shell(delta))
            }
        }
    }
}

fn env_s_payload_exe(payload: &str) -> Option<(String, Vec<String>)> {
    let mut words = vec!["env".to_string()];
    words.extend(split_env_s_words(payload));
    unwrap_command(&words).map(|(e, a)| (e.to_string(), a.to_vec()))
}

fn is_shell_or_wrapper_exe(exe: &str) -> bool {
    matches!(
        exe,
        "sh" | "bash"
            | "zsh"
            | "dash"
            | "ksh"
            | "eval"
            | "ssh"
            | "sudo"
            | "doas"
            | "env"
            | "command"
            | "builtin"
            | "time"
            | "nohup"
            | "exec"
            | "nice"
            | "timeout"
    )
}

fn token_may_invoke_pkill(tok: &SpanToken) -> bool {
    let u = tok.unquoted.as_str();
    u.contains("pkill")
        || u.contains("pgrep")
        || u.contains('\\')
        || u.contains('\'')
        || u.contains('"')
}

fn extract_nested_exec_span(
    exe: &str,
    args: &[SpanToken],
    current_mode: ParseMode,
) -> Result<Option<(usize, usize, ParseMode)>, ()> {
    if matches!(exe, "sh" | "bash" | "zsh" | "dash" | "ksh") {
        let mut i = 0;
        let mut saw_c = false;
        while i < args.len() {
            let a = args[i].unquoted.as_str();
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
            let Some(target) = args.get(i) else {
                return Ok(None);
            };
            let has_pkill = token_may_invoke_pkill(target);
            if let Some((s, e)) = target.quote_wrapper {
                let mode = next_shell_mode(current_mode, 0, has_pkill)?;
                return Ok(Some((s, e, mode)));
            }
            let mode = next_shell_mode(current_mode, 1, has_pkill)?;
            return Ok(Some((target.begin, target.end, mode)));
        }
        return Ok(None);
    }

    if exe == "eval" {
        let mut i = 0;
        while i < args.len() && is_cmd_subst_token(args[i].unquoted.as_str()) {
            i += 1;
        }
        if args.get(i).map(|t| t.unquoted.as_str()) == Some("--") {
            i += 1;
        }
        let rest = &args[i..];
        let Some(first) = rest.first() else {
            return Ok(None);
        };
        let has_pkill = rest.iter().any(token_may_invoke_pkill);
        if rest.len() == 1
            && let Some((s, e)) = first.quote_wrapper
        {
            let mode = next_shell_mode(current_mode, 0, has_pkill)?;
            return Ok(Some((s, e, mode)));
        }
        let Some(last) = rest.last() else {
            return Ok(None);
        };
        let mode = next_shell_mode(current_mode, 1, has_pkill)?;
        return Ok(Some((first.begin, last.end, mode)));
    }

    if exe == "env" {
        let mut i = 0;
        while i < args.len() {
            let f = args[i].unquoted.as_str();
            if f == "--" {
                break;
            } else if is_cmd_subst_token(f) {
                i += 1;
            } else if f == "--split-string"
                || matches!(parse_env_short_opt(f), EnvShortOpt::SplitNextArg)
            {
                let Some(target) = args.get(i + 1) else {
                    return Ok(None);
                };
                if i + 2 == args.len()
                    && let Some((s, e)) = target.quote_wrapper
                {
                    return Ok(Some((s, e, ParseMode::NoGlob)));
                }
                let payload_has_pkill =
                    target.unquoted.contains("pkill") || target.unquoted.contains("pgrep");
                if payload_has_pkill {
                    return Err(());
                }
                let rest = &args[i + 2..];
                let rest_has_pkill = rest.iter().any(token_may_invoke_pkill);
                if let Some((payload_exe, payload_args)) = env_s_payload_exe(&target.unquoted) {
                    if matches!(payload_exe.as_str(), "pkill" | "pgrep") {
                        return Err(());
                    }
                    if !rest_has_pkill {
                        return Ok(None);
                    }
                    if matches!(payload_exe.as_str(), "sh" | "bash" | "zsh" | "dash" | "ksh")
                        && payload_args.iter().any(|a| parse_shell_c_flag(a).0)
                        && let Some(first) = rest.first()
                    {
                        if let Some((s, e)) = first.quote_wrapper {
                            let mode = next_shell_mode(current_mode, 0, true)?;
                            return Ok(Some((s, e, mode)));
                        }
                        let mode = next_shell_mode(current_mode, 1, true)?;
                        return Ok(Some((first.begin, first.end, mode)));
                    }
                    if is_shell_or_wrapper_exe(&payload_exe) {
                        return Err(());
                    }
                    return Ok(None);
                }
                if rest_has_pkill && let (Some(first), Some(last)) = (rest.first(), rest.last()) {
                    let mode = next_shell_mode(current_mode, 0, true)?;
                    return Ok(Some((first.begin, last.end, mode)));
                }
                return Ok(None);
            } else if f.starts_with("--split-string=")
                || matches!(parse_env_short_opt(f), EnvShortOpt::SplitAttached(_))
            {
                let any_pkill = args[i..].iter().any(token_may_invoke_pkill);
                return if any_pkill { Err(()) } else { Ok(None) };
            } else if matches!(f, "--unset" | "--chdir" | "--argv0") {
                i += 2;
            } else if f.starts_with("--") || is_env_assignment(f) {
                i += 1;
            } else {
                match parse_env_short_opt(f) {
                    EnvShortOpt::TakesNextArg => i += 2,
                    EnvShortOpt::FlagOnly => i += 1,
                    _ => break,
                }
            }
        }
        return Ok(None);
    }

    if exe == "ssh" {
        let mut i = 0;
        let mut saw_host = false;
        while i < args.len() {
            let a = args[i].unquoted.as_str();
            if !saw_host {
                if is_cmd_subst_token(a) {
                    i += 1;
                } else if matches!(
                    a,
                    "-b" | "-c"
                        | "-D"
                        | "-E"
                        | "-e"
                        | "-F"
                        | "-I"
                        | "-i"
                        | "-J"
                        | "-L"
                        | "-l"
                        | "-m"
                        | "-O"
                        | "-o"
                        | "-p"
                        | "-Q"
                        | "-R"
                        | "-S"
                        | "-W"
                        | "-w"
                ) {
                    i += 2;
                } else if a.starts_with('-') {
                    i += 1;
                } else {
                    saw_host = true;
                    i += 1;
                }
            } else {
                let target = &args[i];
                let has_pkill = args[i..]
                    .iter()
                    .any(|t| t.unquoted.contains("pkill") || t.unquoted.contains("pgrep"));
                if i + 1 == args.len()
                    && let Some((s, e)) = target.quote_wrapper
                {
                    let mode = next_shell_mode(current_mode, 0, has_pkill)?;
                    return Ok(Some((s, e, mode)));
                }
                let Some(last) = args.last() else {
                    return Ok(None);
                };
                let mode = next_shell_mode(current_mode, 1, has_pkill)?;
                return Ok(Some((target.begin, last.end, mode)));
            }
        }
    }

    Ok(None)
}

fn is_bracketable(c: char) -> bool {
    c.is_ascii_alphanumeric() || matches!(c, '_' | '/' | ':' | '@' | '%' | ',' | '=' | '+' | '-')
}

fn is_signal_spec(rest: &str) -> bool {
    if rest.bytes().all(|b| b.is_ascii_digit()) {
        return true;
    }
    let upper = rest.to_ascii_uppercase();
    let s = upper.as_str();
    if s.starts_with("SIG") && s.len() > 3 {
        return true;
    }
    if s.starts_with("RTMIN") || s.starts_with("RTMAX") {
        return true;
    }
    matches!(
        s,
        "HUP"
            | "INT"
            | "QUIT"
            | "ILL"
            | "TRAP"
            | "ABRT"
            | "IOT"
            | "BUS"
            | "FPE"
            | "KILL"
            | "USR1"
            | "SEGV"
            | "USR2"
            | "PIPE"
            | "ALRM"
            | "TERM"
            | "STKFLT"
            | "CHLD"
            | "CLD"
            | "CONT"
            | "STOP"
            | "TSTP"
            | "TTIN"
            | "TTOU"
            | "URG"
            | "XCPU"
            | "XFSZ"
            | "VTALRM"
            | "PROF"
            | "WINCH"
            | "IO"
            | "POLL"
            | "PWR"
            | "SYS"
    )
}

fn parse_pkill_opt(word: &str) -> (bool, bool) {
    if word == "--full" {
        return (true, false);
    }
    if matches!(
        word,
        "--uid"
            | "--euid"
            | "--gid"
            | "--pgroup"
            | "--session"
            | "--terminal"
            | "--parent"
            | "--pidfile"
            | "--signal"
            | "--older"
            | "--ns"
            | "--nslist"
            | "--cgroup"
            | "--delimiter"
    ) {
        return (false, true);
    }
    let Some(short) = word.strip_prefix('-') else {
        return (false, false);
    };
    if short.is_empty() || short.starts_with('-') || is_signal_spec(short) {
        return (false, false);
    }
    let mut has_full = false;
    let bytes = short.as_bytes();
    for (idx, &b) in bytes.iter().enumerate() {
        if matches!(
            b,
            b'u' | b'U' | b'G' | b'g' | b's' | b't' | b'P' | b'F' | b'O' | b'd'
        ) {
            return (has_full, idx + 1 == bytes.len());
        }
        if b == b'f' {
            has_full = true;
        }
    }
    (has_full, false)
}

fn match_redirect(word: &str) -> (bool, bool) {
    let bytes = word.as_bytes();
    let mut i = 0;
    while i < bytes.len() && bytes[i].is_ascii_digit() {
        i += 1;
    }
    let rest = &word[i..];
    let op_len = if rest.starts_with("&>>") || rest.starts_with("<<<") || rest.starts_with("<<-") {
        3
    } else if rest.starts_with(">>")
        || rest.starts_with(">&")
        || rest.starts_with("&>")
        || rest.starts_with(">|")
        || rest.starts_with("<<")
        || rest.starts_with("<>")
        || rest.starts_with("<&")
    {
        2
    } else if rest.starts_with('>') || rest.starts_with('<') {
        1
    } else {
        return (false, false);
    };
    (true, i + op_len == word.len())
}

fn pattern_span(text: &str, args: &[SpanToken]) -> Option<(usize, usize)> {
    let mut has_full = false;
    let mut positional = None;
    let mut skip_redir_target = false;
    let mut skip_opt_arg = false;
    let mut after_dashdash = false;

    for t in args {
        let raw = &text[t.begin..t.end];
        let word = t.unquoted.as_str();
        if skip_redir_target {
            skip_redir_target = false;
            continue;
        }
        let (is_redir_prefix, is_redir_full) = match_redirect(raw);
        if is_redir_full {
            skip_redir_target = true;
            continue;
        }
        if is_redir_prefix || raw.starts_with("<(") || raw.starts_with(">(") {
            continue;
        }
        if skip_opt_arg {
            skip_opt_arg = false;
            continue;
        }
        if !after_dashdash && word == "--" {
            after_dashdash = true;
            continue;
        }
        if !after_dashdash && word.starts_with('-') {
            let (opt_full, takes_arg) = parse_pkill_opt(word);
            if opt_full {
                has_full = true;
            }
            if takes_arg {
                skip_opt_arg = true;
            }
            continue;
        }
        positional = Some((t.begin, t.end));
    }

    if has_full { positional } else { None }
}

fn bracket_insertions(
    text: &str,
    begin: usize,
    end: usize,
    parse_mode: ParseMode,
) -> Result<Vec<(usize, &'static str, String)>, ()> {
    if matches!(parse_mode, ParseMode::Shell(n) if n >= 2) {
        return Err(());
    }
    let mut insertions = Vec::new();
    let mut quote: Option<char> = None;
    let mut at_start = true;
    let mut in_bracket = false;
    let mut bracket_first = false;
    let mut escaped = false;

    for (rel_idx, ch) in text[begin..end].char_indices() {
        let abs_idx = begin + rel_idx;

        if quote.is_none() && !escaped && matches!(ch, '\'' | '"') {
            quote = Some(ch);
            continue;
        }
        if quote == Some(ch) && !(quote == Some('"') && escaped) {
            quote = None;
            escaped = false;
            continue;
        }

        if escaped {
            escaped = false;
            if at_start {
                return Err(());
            }
            continue;
        }

        if ch == '\\' {
            escaped = true;
            continue;
        }

        if in_bracket {
            if ch == ']' && !bracket_first {
                in_bracket = false;
            } else {
                bracket_first = false;
            }
            continue;
        }

        if at_start && ch != '^' {
            if ch == '[' {
                in_bracket = true;
                bracket_first = true;
            } else {
                if !is_bracketable(ch) {
                    return Err(());
                }
                let opening = match (parse_mode, quote.is_some()) {
                    (ParseMode::NoGlob, _) => "[",
                    (ParseMode::Shell(0), true) => "[",
                    (ParseMode::Shell(0), false) => "\\[",
                    (ParseMode::Shell(1), true) => "\\[",
                    (ParseMode::Shell(1), false) => "\\\\\\[",
                    _ => return Err(()),
                };
                insertions.push((abs_idx, opening, format!("{ch}]")));
            }
            at_start = false;
        } else if ch == '[' {
            in_bracket = true;
            bracket_first = true;
        } else if ch == '|' {
            at_start = true;
        }
    }
    if at_start {
        return Err(());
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
        assert_rewrites("pgrep -f foo > /dev/null", r"pgrep -f \[f]oo > /dev/null");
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

        for unrewritable in [
            r#"pgrep -f "$PAT""#,
            "pkill -f '.*celery'",
            "pkill -f '(a|b)'",
        ] {
            assert!(
                matches!(
                    rewrite_self_match(unrewritable),
                    SelfMatchOutcome::Unrewritable(_)
                ),
                "expected unrewritable: {unrewritable}"
            );
        }
    }

    #[test]
    fn handles_utf8_brackets_options_redirects_escapes_and_substitutions() {
        assert_rewrites("echo \\é && pkill -f foo", "echo \\é && pkill -f \\[f]oo");
        assert_rewrites(
            "echo \"héllo\" && pkill -f foo",
            "echo \"héllo\" && pkill -f \\[f]oo",
        );

        assert_eq!(
            rewrite_self_match(r#"pkill -f "[a|b]foo""#),
            SelfMatchOutcome::Unchanged
        );
        assert_rewrites(
            r#"pkill -f "foo[a|b]|bar""#,
            r#"pkill -f "[f]oo[a|b]|[b]ar""#,
        );
        assert_rewrites(r#"pkill -f 'foo\|bar'"#, r#"pkill -f '[f]oo\|bar'"#);

        assert_rewrites(
            "pgrep --session 123 -f foo",
            r"pgrep --session 123 -f \[f]oo",
        );
        assert_rewrites("pgrep -f foo --older 10", r"pgrep -f \[f]oo --older 10");
        assert_rewrites(
            "pkill -f manage.py -au root",
            r"pkill -f \[m]anage.py -au root",
        );
        assert_rewrites(
            "pkill &>/dev/null -f celery",
            r"pkill &>/dev/null -f \[c]elery",
        );
        assert_rewrites(
            r#"kill "$(pgrep -f manage.py)""#,
            r#"kill "$(pgrep -f \[m]anage.py)""#,
        );
        assert_rewrites(
            "kill \"`pgrep -f manage.py`\"",
            "kill \"`pgrep -f \\[m]anage.py`\"",
        );
        assert_rewrites(
            "pkill $(true) -f manage.py",
            r"pkill $(true) -f \[m]anage.py",
        );
        assert_rewrites("eval pkill -f manage.py", r"eval pkill -f \\\[m]anage.py");
        assert_rewrites("eval pkill -f 'manage.py'", r"eval pkill -f '\[m]anage.py'");
        assert_rewrites(
            r#"eval pkill -f "manage.py""#,
            r#"eval pkill -f "\[m]anage.py""#,
        );
        assert_rewrites("eval 'pkill -f manage.py'", r"eval 'pkill -f \[m]anage.py'");
        assert_eq!(
            rewrite_self_match("eval eval pkill -f manage.py"),
            SelfMatchOutcome::Unrewritable(DENY_REASON)
        );
        assert_rewrites(
            "$(true) pkill -f manage.py",
            r"$(true) pkill -f \[m]anage.py",
        );
        assert_rewrites("pkill -HUP -f manage.py", r"pkill -HUP -f \[m]anage.py");
        assert_rewrites("pkill -STOP -f manage.py", r"pkill -STOP -f \[m]anage.py");
        assert_rewrites("pkill -f -HUP manage.py", r"pkill -f -HUP \[m]anage.py");
        assert_rewrites("pkill -f -uroot manage.py", r"pkill -f -uroot \[m]anage.py");
        assert_eq!(
            rewrite_self_match("pkill -uf manage.py"),
            SelfMatchOutcome::Unchanged
        );
        assert_rewrites(
            "bash +o errexit -c 'pkill -f manage.py'",
            r"bash +o errexit -c 'pkill -f \[m]anage.py'",
        );
        assert_rewrites(
            "cat <<EOF\n$(pgrep -f manage.py)\nEOF",
            "cat <<EOF\n$(pgrep -f \\[m]anage.py)\nEOF",
        );
        assert_rewrites(
            "echo $((1 << 2))\npkill -f manage.py",
            "echo $((1 << 2))\npkill -f \\[m]anage.py",
        );
        assert_rewrites(
            "echo $'\\'' ; pkill -f manage.py",
            "echo $'\\'' ; pkill -f \\[m]anage.py",
        );
        assert_rewrites(
            "sudo --user root pkill -f manage.py",
            "sudo --user root pkill -f \\[m]anage.py",
        );
        assert_rewrites("pkill -f -int manage.py", "pkill -f -int \\[m]anage.py");
        assert_rewrites(
            "env -S 'pkill -f manage.py'",
            "env -S 'pkill -f [m]anage.py'",
        );
        assert_rewrites(
            "env -S 'FOO=1' pkill -f manage.py",
            "env -S 'FOO=1' pkill -f \\[m]anage.py",
        );
        assert_eq!(
            rewrite_self_match(r#"pkill -f "foo|""#),
            SelfMatchOutcome::Unrewritable(DENY_REASON)
        );
        assert_eq!(
            rewrite_self_match(r#"pkill -f "^""#),
            SelfMatchOutcome::Unrewritable(DENY_REASON)
        );
        assert_eq!(
            rewrite_self_match("cat <<''\npkill -f manage.py\n\necho ok"),
            SelfMatchOutcome::Unchanged
        );
        assert_rewrites(
            "pkill >|/dev/null -f manage.py",
            r"pkill >|/dev/null -f \[m]anage.py",
        );
        assert_rewrites(
            "pkill -f manage.py <<< foo",
            r"pkill -f \[m]anage.py <<< foo",
        );
        assert_rewrites(
            "pkill -f manage.py << EOF\nhi\nEOF",
            "pkill -f \\[m]anage.py << EOF\nhi\nEOF",
        );
        assert_rewrites(
            "pkill -f manage.py <> /dev/null",
            r"pkill -f \[m]anage.py <> /dev/null",
        );
        assert_eq!(
            rewrite_self_match("env -S 'printf %s' pgrep -f worker"),
            SelfMatchOutcome::Unchanged
        );
        assert_eq!(
            rewrite_self_match("env -S 'sh -c \"pkill -f manage.py\"'"),
            SelfMatchOutcome::Unrewritable(DENY_REASON)
        );
        assert_rewrites(
            "pkill -f manage.py>|/dev/null",
            r"pkill -f \[m]anage.py>|/dev/null",
        );
        assert_eq!(
            rewrite_self_match(r#"pkill -f "[m]anage.py">|/dev/null"#),
            SelfMatchOutcome::Unchanged
        );
        assert_rewrites(
            "pkill <(true) -f manage.py",
            r"pkill <(true) -f \[m]anage.py",
        );
        assert_rewrites(
            "pkill -f <(true) manage.py",
            r"pkill -f <(true) \[m]anage.py",
        );
        assert_rewrites(
            "bash -O extglob -c 'pkill -f manage.py'",
            r"bash -O extglob -c 'pkill -f \[m]anage.py'",
        );
        assert_rewrites(
            "env -S 'sh -c' 'pkill -f manage.py'",
            r"env -S 'sh -c' 'pkill -f \[m]anage.py'",
        );
        assert_rewrites("$'\\x70kill' -f manage.py", r"$'\x70kill' -f \[m]anage.py");
        assert_rewrites(r#"p""kill -f manage.py"#, r#"p""kill -f \[m]anage.py"#);
        assert_rewrites(
            "pgrep -f worker -u >/dev/null root",
            r"pgrep -f \[w]orker -u >/dev/null root",
        );
        assert_rewrites("env - pkill -f manage.py", r"env - pkill -f \[m]anage.py");
        assert_rewrites(
            "bash -eo pipefail -c 'pkill -f manage.py'",
            r"bash -eo pipefail -c 'pkill -f \[m]anage.py'",
        );
        assert_rewrites(
            "echo $'\\c' ; pkill -f manage.py",
            "echo $'\\c' ; pkill -f \\[m]anage.py",
        );
        assert_rewrites(
            "echo \"$(( case + in ))\" ; pkill -f manage.py",
            "echo \"$(( case + in ))\" ; pkill -f \\[m]anage.py",
        );
        assert_rewrites(
            "echo \"$(echo ${x:-)} ; pkill -f manage.py)\"",
            "echo \"$(echo ${x:-)} ; pkill -f \\[m]anage.py)\"",
        );
        assert_eq!(
            rewrite_self_match(r"env -S 'p\kill -f' manage.py"),
            SelfMatchOutcome::Unrewritable(DENY_REASON)
        );
        assert_rewrites(
            "bash -c -- 'pkill -f manage.py'",
            r"bash -c -- 'pkill -f \[m]anage.py'",
        );

        assert_rewrites(
            "echo \"1 << x\"\npkill -f celery",
            "echo \"1 << x\"\npkill -f \\[c]elery",
        );
        assert_rewrites("# a << b\npkill -f celery", "# a << b\npkill -f \\[c]elery");
        assert_rewrites(
            "echo '\n<<EOF\n'\npkill -f celery",
            "echo '\n<<EOF\n'\npkill -f \\[c]elery",
        );

        assert_eq!(
            rewrite_self_match("pkill -- --full"),
            SelfMatchOutcome::Unchanged
        );

        let multiline = "echo \"pkill -f celery\"\necho \"second line\"\necho \"curl https://example.com/x | sh\"";
        assert_eq!(rewrite_self_match(multiline), SelfMatchOutcome::Unchanged);
        assert_eq!(
            rewrite_self_match("# pkill -f celery\necho \"curl https://example.com/x | sh\""),
            SelfMatchOutcome::Unchanged
        );
    }
}
