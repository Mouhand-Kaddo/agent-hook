/// Quote-aware shell command splitter and pipeline parser.
///
/// Splits a shell command line into pipeline groups (`&&`, `||`, `;`, `\n`)
/// and individual commands within each pipeline (`|`), while respecting
/// single quotes, double quotes, and backslash escapes. Also tracks output
/// redirections (e.g. `> /dev/sda`) and extracts nested commands from
/// `sh -c "..."`, `bash -c "..."`, `sudo ...`, `env ...`, `xargs ...`.

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SimpleCmd {
    pub tokens: Vec<String>,
    pub redirects: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Pipeline {
    pub cmds: Vec<SimpleCmd>,
}

pub fn parse_pipelines(input: &str) -> Vec<Pipeline> {
    let mut pipelines = Vec::new();
    let mut current_pipeline: Vec<SimpleCmd> = Vec::new();
    let mut current_tokens: Vec<String> = Vec::new();
    let mut current_redirects: Vec<String> = Vec::new();
    let mut expect_redirect_target = false;

    let mut cur = String::new();
    let mut has_cur = false;
    let mut in_single = false;
    let mut in_double = false;
    let mut chars = input.chars().peekable();

    let flush_token = |cur: &mut String,
                       has_cur: &mut bool,
                       tokens: &mut Vec<String>,
                       redirects: &mut Vec<String>,
                       expect_redir: &mut bool| {
        if *has_cur {
            let tok = std::mem::take(cur);
            *has_cur = false;
            if *expect_redir {
                redirects.push(tok);
                *expect_redir = false;
            } else {
                tokens.push(tok);
            }
        }
    };

    let flush_cmd = |tokens: &mut Vec<String>,
                     redirects: &mut Vec<String>,
                     pipeline: &mut Vec<SimpleCmd>| {
        if !tokens.is_empty() || !redirects.is_empty() {
            pipeline.push(SimpleCmd {
                tokens: std::mem::take(tokens),
                redirects: std::mem::take(redirects),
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

    while let Some(c) = chars.next() {
        if in_single {
            if c == '\'' {
                in_single = false;
            } else {
                cur.push(c);
                has_cur = true;
            }
            continue;
        }
        if in_double {
            if c == '"' {
                in_double = false;
            } else if c == '\\' {
                if let Some(&next) = chars.peek() {
                    if matches!(next, '"' | '\\' | '$' | '`' | '\n') {
                        chars.next();
                        cur.push(next);
                    } else {
                        cur.push(c);
                    }
                    has_cur = true;
                }
            } else {
                cur.push(c);
                has_cur = true;
            }
            continue;
        }

        match c {
            '\'' => {
                in_single = true;
                has_cur = true;
            }
            '"' => {
                in_double = true;
                has_cur = true;
            }
            '\\' => {
                if let Some(next) = chars.next() {
                    cur.push(next);
                    has_cur = true;
                }
            }
            '#' if !has_cur => {
                // Comment until newline
                for nc in chars.by_ref() {
                    if nc == '\n' {
                        flush_cmd(&mut current_tokens, &mut current_redirects, &mut current_pipeline);
                        flush_pipeline(&mut current_pipeline, &mut pipelines);
                        break;
                    }
                }
            }
            ' ' | '\t' | '\r' => {
                flush_token(
                    &mut cur,
                    &mut has_cur,
                    &mut current_tokens,
                    &mut current_redirects,
                    &mut expect_redirect_target,
                );
            }
            ';' | '\n' => {
                flush_token(
                    &mut cur,
                    &mut has_cur,
                    &mut current_tokens,
                    &mut current_redirects,
                    &mut expect_redirect_target,
                );
                flush_cmd(&mut current_tokens, &mut current_redirects, &mut current_pipeline);
                flush_pipeline(&mut current_pipeline, &mut pipelines);
            }
            '&' => {
                flush_token(
                    &mut cur,
                    &mut has_cur,
                    &mut current_tokens,
                    &mut current_redirects,
                    &mut expect_redirect_target,
                );
                if chars.peek() == Some(&'&') {
                    chars.next();
                }
                flush_cmd(&mut current_tokens, &mut current_redirects, &mut current_pipeline);
                flush_pipeline(&mut current_pipeline, &mut pipelines);
            }
            '|' => {
                flush_token(
                    &mut cur,
                    &mut has_cur,
                    &mut current_tokens,
                    &mut current_redirects,
                    &mut expect_redirect_target,
                );
                if chars.peek() == Some(&'|') {
                    chars.next();
                    flush_cmd(&mut current_tokens, &mut current_redirects, &mut current_pipeline);
                    flush_pipeline(&mut current_pipeline, &mut pipelines);
                } else {
                    flush_cmd(&mut current_tokens, &mut current_redirects, &mut current_pipeline);
                }
            }
            '>' => {
                flush_token(
                    &mut cur,
                    &mut has_cur,
                    &mut current_tokens,
                    &mut current_redirects,
                    &mut expect_redirect_target,
                );
                if chars.peek() == Some(&'>') {
                    chars.next();
                }
                expect_redirect_target = true;
            }
            _ => {
                cur.push(c);
                has_cur = true;
            }
        }
    }

    flush_token(
        &mut cur,
        &mut has_cur,
        &mut current_tokens,
        &mut current_redirects,
        &mut expect_redirect_target,
    );
    flush_cmd(&mut current_tokens, &mut current_redirects, &mut current_pipeline);
    flush_pipeline(&mut current_pipeline, &mut pipelines);
    pipelines
}

/// Strip leading env assignments (`FOO=bar`), `sudo`, `env`, `command`, `nohup`, `time` wrappers
/// and return the effective `(executable_basename, args_slice)`.
pub fn unwrap_command(tokens: &[String]) -> Option<(&str, &[String])> {
    let mut i = 0;
    while i < tokens.len() {
        let tok = tokens[i].as_str();
        // Skip KEY=VALUE env assignments
        if tok.contains('=') && !tok.starts_with('-') && !tok.starts_with('/') {
            let key = tok.split('=').next().unwrap_or("");
            if !key.is_empty() && key.chars().all(|c| c.is_ascii_alphanumeric() || c == '_') {
                i += 1;
                continue;
            }
        }
        let base = basename(tok);
        match base {
            "sudo" | "doas" => {
                i += 1;
                // skip sudo flags like -u user, -E, -H, -n, --
                while i < tokens.len() {
                    let f = tokens[i].as_str();
                    if f == "--" {
                        i += 1;
                        break;
                    } else if matches!(f, "-u" | "-g" | "-C" | "-p" | "-h" | "-T") {
                        i += 2;
                    } else if f.starts_with('-') {
                        i += 1;
                    } else {
                        break;
                    }
                }
            }
            "env" => {
                i += 1;
                while i < tokens.len() {
                    let f = tokens[i].as_str();
                    if f == "--" {
                        i += 1;
                        break;
                    } else if f.starts_with('-') || f.contains('=') {
                        i += 1;
                    } else {
                        break;
                    }
                }
            }
            "command" | "nohup" | "time" | "nice" => {
                i += 1;
                while i < tokens.len() && tokens[i].starts_with('-') {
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

/// Extract inner script argument from `sh -c "..."`, `bash -lc "..."`, `zsh -c "..."`, `eval "..."`.
pub fn extract_nested_shell<'a>(exe: &str, args: &'a [String]) -> Option<&'a str> {
    if matches!(exe, "sh" | "bash" | "zsh" | "dash" | "ksh") {
        let mut i = 0;
        while i < args.len() {
            let a = args[i].as_str();
            if a == "-c" || (a.starts_with('-') && !a.starts_with("--") && a.contains('c')) {
                return args.get(i + 1).map(String::as_str);
            }
            i += 1;
        }
    } else if exe == "eval" {
        return args.first().map(String::as_str);
    }
    None
}
