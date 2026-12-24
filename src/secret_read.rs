//! Finds the files a shell command would show, copy or upload.

use crate::shell::basename;

const READERS: [&str; 50] = [
    "ag", "awk", "base32", "base64", "bat", "batcat", "cat", "cmp", "column", "comm", "cp", "cut",
    "diff", "egrep", "emacs", "fgrep", "fold", "gawk", "grep", "gzip", "head", "hexdump",
    "install", "jq", "less", "ln", "mawk", "more", "mv", "nano", "nl", "od", "paste", "rev", "rg",
    "rsync", "scp", "sed", "sort", "split", "strings", "tac", "tail", "tar", "tee", "uniq", "vi",
    "vim", "xxd", "zip",
];
const SEARCHERS: [&str; 5] = ["ag", "egrep", "fgrep", "grep", "rg"];
const INTERPRETERS: [&str; 8] = [
    "bun", "deno", "node", "perl", "php", "python", "python3", "ruby",
];

/// Loading a file into the environment (`source .env`, `--env-file .env`) is not listed, because
/// the values stay out of the output.
pub(crate) fn files_read(exe: &str, args: &[String]) -> Vec<String> {
    if READERS.contains(&exe) {
        return operands(exe, args);
    }
    if INTERPRETERS.contains(&exe) {
        return quoted_strings_in_inline_code(args);
    }
    match exe {
        "curl" => uploads(args),
        "dd" => args
            .iter()
            .filter_map(|a| a.strip_prefix("if=").or_else(|| a.strip_prefix("of=")))
            .map(String::from)
            .collect(),
        "git" => git_operands(args),
        _ => Vec::new(),
    }
}

fn operands(exe: &str, args: &[String]) -> Vec<String> {
    let is_searcher = SEARCHERS.contains(&exe);
    let mut pattern_pending = is_searcher && !args.iter().any(|a| a == "--files");
    let mut found = Vec::new();
    let mut options_ended = false;
    let mut rest = args.iter();
    while let Some(arg) = rest.next() {
        if !options_ended && arg.len() > 1 && arg.starts_with('-') {
            match arg.as_str() {
                "--" => options_ended = true,
                "--exclude" | "--exclude-dir" => {
                    rest.next();
                }
                "-i" if exe == "scp" => {
                    rest.next();
                }
                "-e" | "--regexp" if is_searcher => {
                    pattern_pending = false;
                    rest.next();
                }
                a if is_searcher && (a.starts_with("-e") || a.starts_with("--regexp=")) => {
                    pattern_pending = false;
                }
                "-A" | "-B" | "-C" | "-m" | "-g" | "-t" | "-T" | "--glob" | "--type"
                    if is_searcher =>
                {
                    rest.next();
                }
                _ => {}
            }
        } else if pattern_pending {
            pattern_pending = false;
        } else {
            found.push(arg.clone());
        }
    }
    found
}

fn quoted_strings_in_inline_code(args: &[String]) -> Vec<String> {
    let runs_inline = |flag: &str| {
        flag == "--eval"
            || flag == "--print"
            || (flag.starts_with('-')
                && !flag.starts_with("--")
                && flag.ends_with(['c', 'e', 'E', 'p', 'r']))
    };
    args.windows(2)
        .filter(|pair| runs_inline(&pair[0]))
        .flat_map(|pair| pair[1].split(['"', '\'', '`']).skip(1).step_by(2))
        .map(String::from)
        .collect()
}

fn uploads(args: &[String]) -> Vec<String> {
    let mut found = Vec::new();
    for (idx, arg) in args.iter().enumerate() {
        let is_upload_value = idx > 0 && matches!(args[idx - 1].as_str(), "-T" | "--upload-file");
        if is_upload_value {
            found.push(arg.clone());
        } else if let Some((before, file)) = arg.split_once('@')
            && (before.is_empty() || before.ends_with('=') || before.starts_with("-d"))
        {
            found.push(file.split(';').next().unwrap_or(file).to_string());
        }
    }
    found
}

fn git_operands(args: &[String]) -> Vec<String> {
    let Some((sub, rest)) = split_git_subcommand(args) else {
        return Vec::new();
    };
    if !matches!(
        sub,
        "add" | "stage" | "show" | "diff" | "blame" | "cat-file"
    ) {
        return Vec::new();
    }
    rest.iter()
        .filter(|a| !a.starts_with('-') && !a.starts_with(":!") && !a.starts_with(":^"))
        .map(|a| a.rsplit(':').next().unwrap_or(a).to_string())
        .filter(|a| !basename(a).is_empty())
        .collect()
}

/// Skip git's global options to reach the subcommand and its arguments.
pub(crate) fn split_git_subcommand(args: &[String]) -> Option<(&str, &[String])> {
    let mut i = 0;
    while let Some(arg) = args.get(i) {
        if matches!(arg.as_str(), "-C" | "-c" | "--git-dir" | "--work-tree") {
            i += 2;
        } else if arg.starts_with('-') || crate::shell::is_cmd_subst_token(arg) {
            i += 1;
        } else {
            return Some((arg, &args[i + 1..]));
        }
    }
    None
}
