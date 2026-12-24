use crate::adapter::{Decision, HookEvent, ToolKind};
use crate::self_match::{SelfMatchOutcome, rewrite_self_match};
use crate::shell::{
    expand_env_split_args, extract_nested_shell, is_cmd_subst_token, parse_pipelines,
    parse_pipelines_checked, parse_shell_c_flag, unwrap_command,
};
use crate::workspace::append_private_file;
use serde::Deserialize;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub struct UserRules {
    pub blocked_command_substrings: Vec<String>,
    pub protected_paths: Vec<String>,
    pub allow_command_substrings: Vec<String>,
    pub audit_log: Option<String>,
    pub audit_log_commands: bool,
    pub ask_fallback: Option<String>,
    pub trusted_roots: Vec<String>,
}

impl UserRules {
    pub fn load(explicit_path: Option<&Path>) -> Result<Self, String> {
        if let Some(p) = explicit_path {
            let raw = fs::read_to_string(p)
                .map_err(|e| format!("failed to read config '{}': {e}", p.display()))?;
            return serde_json::from_str(&raw)
                .map_err(|e| format!("invalid JSON in config '{}': {e}", p.display()));
        }
        let Some(p) = default_config_path() else {
            return Ok(Self::default());
        };
        if !p.exists() {
            return Ok(Self::default());
        }
        match fs::read_to_string(&p) {
            Ok(raw) => match serde_json::from_str(&raw) {
                Ok(parsed) => Ok(parsed),
                Err(e) => {
                    eprintln!(
                        "agent-hook: warning: invalid JSON in '{}': {e}; using defaults",
                        p.display()
                    );
                    Ok(Self::default())
                }
            },
            Err(e) => {
                eprintln!(
                    "agent-hook: warning: failed to read '{}': {e}; using defaults",
                    p.display()
                );
                Ok(Self::default())
            }
        }
    }

    pub fn ask_allows_non_interactive(&self) -> bool {
        self.ask_fallback
            .as_deref()
            .map(|s| s.eq_ignore_ascii_case("allow"))
            .unwrap_or(false)
    }

    pub fn is_trusted_repo(&self, repo_root: &Path) -> bool {
        let Ok(repo_canon) = fs::canonicalize(repo_root) else {
            return false;
        };
        for root in &self.trusted_roots {
            if root.is_empty() {
                continue;
            }
            let expanded = expand_tilde(root);
            if let Ok(root_canon) = fs::canonicalize(&expanded)
                && repo_canon.starts_with(&root_canon)
            {
                return true;
            }
        }
        false
    }
}

pub fn default_config_path() -> Option<PathBuf> {
    if let Ok(xdg) = std::env::var("XDG_CONFIG_HOME")
        && !xdg.is_empty()
    {
        return Some(PathBuf::from(xdg).join("agent-hook").join("rules.json"));
    }
    let home = std::env::var_os("HOME")?;
    Some(
        PathBuf::from(home)
            .join(".config")
            .join("agent-hook")
            .join("rules.json"),
    )
}

pub fn evaluate_pre_tool(event: &HookEvent, rules: &UserRules) -> Decision {
    let cwd = event.cwd.as_deref().map(Path::new);
    match event.tool_kind {
        ToolKind::Shell => {
            let Some(cmd) = event.command.as_deref() else {
                return Decision::Allow;
            };
            let decision = evaluate_shell(cmd, cwd, rules, 0);
            if decision != Decision::Allow {
                return decision;
            }
            match rewrite_self_match(cmd) {
                SelfMatchOutcome::Unchanged => Decision::Allow,
                SelfMatchOutcome::Rewritten(rewritten) => Decision::Rewrite(rewritten),
                SelfMatchOutcome::Unrewritable(reason) => Decision::Deny(reason.to_string()),
            }
        }
        ToolKind::FileWrite => {
            for path in &event.file_paths {
                if let Some(reason) = check_protected_path(path, cwd, rules) {
                    return Decision::Deny(reason);
                }
            }
            if let Some(content) = event.content.as_deref()
                && let Some(reason) = detect_secret_in_text(content)
            {
                return Decision::Deny(reason);
            }
            Decision::Allow
        }
        ToolKind::FileRead => {
            for path in &event.file_paths {
                if let Some(reason) = check_protected_path(path, cwd, rules) {
                    return Decision::Deny(reason);
                }
            }
            Decision::Allow
        }
        ToolKind::Other => Decision::Allow,
    }
}

fn resolve_effective_tokens(
    tokens: &[String],
    depth: u8,
) -> Result<Option<(String, Vec<String>)>, ()> {
    if depth > 4 {
        return Err(());
    }
    let Some((exe, args)) = unwrap_command(tokens) else {
        return Ok(None);
    };
    if exe == "env"
        && let Some(expanded) = expand_env_split_args(args)
    {
        return resolve_effective_tokens(&expanded, depth + 1);
    }
    Ok(Some((exe.to_string(), args.to_vec())))
}

fn evaluate_shell(cmd: &str, cwd: Option<&Path>, rules: &UserRules, depth: u8) -> Decision {
    if depth > 4 {
        return Decision::Deny("Shell command nesting exceeded maximum inspection depth".into());
    }

    for allow in &rules.allow_command_substrings {
        if !allow.is_empty() && cmd.contains(allow.as_str()) {
            return Decision::Allow;
        }
    }

    let compact: String = cmd.chars().filter(|c| !c.is_ascii_whitespace()).collect();
    if compact.contains(":(){:|:&};:") || compact.contains(":(){:|:&};") {
        return Decision::Deny("Fork bomb pattern detected".into());
    }

    for blocked in &rules.blocked_command_substrings {
        if !blocked.is_empty() && cmd.contains(blocked.as_str()) {
            return Decision::Deny(format!("Matched custom blocked pattern: {blocked}"));
        }
    }

    let mut pending_ask: Option<Decision> = None;
    let parsed = parse_pipelines_checked(cmd, depth);
    if parsed.depth_exceeded {
        return Decision::Deny("Shell command nesting exceeded maximum inspection depth".into());
    }
    for pipeline in &parsed.pipelines {
        if pipeline.cmds.len() >= 2 {
            for pair in pipeline.cmds.windows(2) {
                let Ok(left_res) = resolve_effective_tokens(&pair[0].tokens, depth) else {
                    return Decision::Deny(
                        "Shell command nesting exceeded maximum inspection depth".into(),
                    );
                };
                let Ok(right_res) = resolve_effective_tokens(&pair[1].tokens, depth) else {
                    return Decision::Deny(
                        "Shell command nesting exceeded maximum inspection depth".into(),
                    );
                };
                let left_exe = left_res.map(|(e, _)| e);
                if matches!(left_exe.as_deref(), Some("curl" | "wget"))
                    && right_res.is_some_and(|(exe, args)| executes_stdin(&exe, &args))
                {
                    return Decision::Deny(
                        "Piping remote download (curl/wget) directly into a shell/interpreter is blocked"
                            .into(),
                    );
                }
            }
        }

        for simple in &pipeline.cmds {
            for redir in &simple.redirects {
                if is_block_device(redir) {
                    return Decision::Deny(format!("Raw write to block device blocked: > {redir}"));
                }
                if let Some(reason) = check_protected_path(redir, cwd, rules) {
                    return Decision::Deny(reason);
                }
            }
            for read_redir in &simple.read_redirects {
                if let Some(reason) = check_protected_path(read_redir, cwd, rules) {
                    return Decision::Deny(reason);
                }
            }

            let Some((exe, args)) = unwrap_command(&simple.tokens) else {
                continue;
            };

            if exe == "env"
                && let Some(expanded) = expand_env_split_args(args)
            {
                let (eff_exe, eff_args) = match resolve_effective_tokens(&expanded, depth + 1) {
                    Ok(Some(pair)) => pair,
                    Ok(None) => continue,
                    Err(()) => {
                        return Decision::Deny(
                            "Shell command nesting exceeded maximum inspection depth".into(),
                        );
                    }
                };
                if let Some(inner) = extract_nested_shell(&eff_exe, &eff_args) {
                    match evaluate_shell(&inner, cwd, rules, depth + 1) {
                        d @ Decision::Deny(_) => return d,
                        d @ Decision::Ask(_) if pending_ask.is_none() => pending_ask = Some(d),
                        _ => {}
                    }
                }
                if let Some(decision) = check_single_command(&eff_exe, &eff_args, cwd, rules) {
                    match decision {
                        d @ Decision::Deny(_) => return d,
                        d @ Decision::Ask(_) if pending_ask.is_none() => pending_ask = Some(d),
                        _ => {}
                    }
                }
                continue;
            }

            if let Some(inner) = extract_nested_shell(exe, args) {
                match evaluate_shell(&inner, cwd, rules, depth + 1) {
                    d @ Decision::Deny(_) => return d,
                    d @ Decision::Ask(_) if pending_ask.is_none() => pending_ask = Some(d),
                    _ => {}
                }
            }

            if let Some(decision) = check_single_command(exe, args, cwd, rules) {
                match decision {
                    d @ Decision::Deny(_) => return d,
                    d @ Decision::Ask(_) if pending_ask.is_none() => pending_ask = Some(d),
                    _ => {}
                }
            }
        }
    }

    pending_ask.unwrap_or(Decision::Allow)
}

fn executes_stdin(exe: &str, args: &[String]) -> bool {
    let has_operand = args
        .iter()
        .any(|a| !a.starts_with('-') && !a.starts_with('+'));
    match exe {
        "sh" | "bash" | "zsh" | "dash" => {
            let runs_c_string = args.iter().any(|a| parse_shell_c_flag(a).0);
            let reads_stdin = args.iter().any(|a| a == "-s" || a == "-");
            !runs_c_string && (reads_stdin || !has_operand)
        }
        "python" | "python3" | "perl" => {
            let inline_program = args
                .iter()
                .any(|a| matches!(a.as_str(), "-c" | "-m" | "-e" | "-E"));
            !inline_program && !has_operand
        }
        _ => false,
    }
}

fn check_single_command(
    exe: &str,
    args: &[String],
    cwd: Option<&Path>,
    rules: &UserRules,
) -> Option<Decision> {
    if matches!(
        exe,
        "cat" | "head" | "tail" | "less" | "more" | "bat" | "nl" | "tee" | "cp"
    ) {
        for a in args {
            if !a.starts_with('-')
                && let Some(reason) = check_protected_path(a, cwd, rules)
            {
                return Some(Decision::Deny(reason));
            }
        }
    }
    if exe == "rm" {
        return check_rm(args);
    }
    if exe.starts_with("mkfs") || matches!(exe, "wipefs" | "fdisk" | "parted") {
        return Some(Decision::Deny(format!(
            "Disk formatting / partitioning command blocked: {exe}"
        )));
    }
    if exe == "dd" {
        for a in args {
            if let Some(of) = a.strip_prefix("of=")
                && is_block_device(of)
            {
                return Some(Decision::Deny(format!(
                    "dd writing directly to block device blocked: {a}"
                )));
            }
        }
    }
    if matches!(exe, "chmod" | "chown") {
        let recursive = args.iter().any(|a| {
            a == "-R"
                || a == "--recursive"
                || (a.starts_with('-') && !a.starts_with("--") && a.contains('R'))
        });
        let targets_root = args.iter().any(|a| a == "/" || a == "/*");
        if recursive && targets_root {
            return Some(Decision::Deny(format!(
                "Recursive {exe} on root filesystem '/' is blocked"
            )));
        }
    }
    if exe == "git" {
        return check_git(args);
    }
    if exe == "docker" {
        let mut non_flag = args
            .iter()
            .filter(|a| !a.starts_with('-') && !is_cmd_subst_token(a));
        if non_flag.next().map(String::as_str) == Some("system")
            && non_flag.next().map(String::as_str) == Some("prune")
        {
            let all = args.iter().any(|a| {
                a == "--all" || (a.starts_with('-') && !a.starts_with("--") && a.contains('a'))
            });
            if all {
                return Some(Decision::Deny("docker system prune -a is blocked".into()));
            }
        }
    }
    if exe == "terraform" {
        let sub = args
            .iter()
            .find(|a| !a.starts_with('-') && !is_cmd_subst_token(a))
            .map(String::as_str);
        if sub == Some("destroy") {
            return Some(Decision::Deny("terraform destroy is blocked".into()));
        }
    }
    if matches!(exe, "npm" | "pnpm" | "yarn" | "cargo") {
        let sub = args
            .iter()
            .find(|a| !a.starts_with('-') && !is_cmd_subst_token(a))
            .map(String::as_str);
        if sub == Some("publish") && !args.iter().any(|a| a == "--dry-run") {
            return Some(Decision::Ask(format!(
                "Package publish requires explicit confirmation: {exe} publish"
            )));
        }
    }
    if matches!(exe, "psql" | "mysql" | "sqlite3" | "mariadb") {
        let joined = args.join(" ").to_ascii_uppercase();
        if joined.contains("DROP DATABASE") || joined.contains("DROP SCHEMA") {
            return Some(Decision::Deny(format!(
                "Destructive SQL statement blocked in {exe}"
            )));
        }
    }
    None
}

fn check_rm(args: &[String]) -> Option<Decision> {
    let mut recursive = false;
    let mut force = false;
    let mut targets = Vec::new();
    let mut after_dashdash = false;

    for a in args {
        if !after_dashdash && a == "--" {
            after_dashdash = true;
            continue;
        }
        if !after_dashdash && a.starts_with('-') && a.len() > 1 {
            if a == "--recursive" {
                recursive = true;
            } else if a == "--force" {
                force = true;
            } else if !a.starts_with("--") {
                if a.contains('r') || a.contains('R') {
                    recursive = true;
                }
                if a.contains('f') {
                    force = true;
                }
            }
        } else {
            targets.push(a.as_str());
        }
    }

    if !recursive {
        return None;
    }

    for target in targets {
        let trimmed = target.trim_end_matches('/');
        let is_catastrophic = target == "/"
            || target == "/*"
            || trimmed.is_empty()
            || matches!(
                trimmed,
                "~" | "~/*"
                    | "$HOME"
                    | "${HOME}"
                    | "/etc"
                    | "/usr"
                    | "/var"
                    | "/bin"
                    | "/sbin"
                    | "/lib"
                    | "/lib64"
                    | "/boot"
                    | "/home"
                    | "/root"
                    | "/System"
                    | "/Users"
                    | ".."
                    | "."
            )
            || target.starts_with("$HOME/*")
            || target.starts_with("${HOME}/*");

        if is_catastrophic && (force || target == "/" || target == "/*" || target == "~") {
            return Some(Decision::Deny(format!(
                "Catastrophic recursive rm blocked on target: {target}"
            )));
        }
    }
    None
}

fn check_git(args: &[String]) -> Option<Decision> {
    let mut i = 0;
    while i < args.len() {
        let a = args[i].as_str();
        if matches!(a, "-C" | "-c" | "--git-dir" | "--work-tree") {
            i += 2;
        } else if a.starts_with('-') || is_cmd_subst_token(a) {
            i += 1;
        } else {
            break;
        }
    }
    let sub = args.get(i)?.as_str();
    let rest = &args[i + 1..];

    match sub {
        "push" => {
            let has_force = rest.iter().any(|a| {
                a == "--force"
                    || (a.starts_with('-') && !a.starts_with("--") && a.contains('f'))
                    || a.starts_with('+')
            });
            if has_force {
                let targets_protected = rest.iter().any(|a| {
                    let s = a.trim_start_matches('+');
                    matches!(
                        s,
                        "main"
                            | "master"
                            | "refs/heads/main"
                            | "refs/heads/master"
                            | "HEAD:main"
                            | "HEAD:master"
                            | "HEAD:refs/heads/main"
                            | "HEAD:refs/heads/master"
                    ) || s.ends_with(":main")
                        || s.ends_with(":master")
                        || s.ends_with(":refs/heads/main")
                        || s.ends_with(":refs/heads/master")
                });
                if targets_protected {
                    return Some(Decision::Deny(
                        "Force-pushing to main/master without --force-with-lease is blocked".into(),
                    ));
                }
                return Some(Decision::Ask(
                    "git push --force requires confirmation (prefer --force-with-lease)".into(),
                ));
            }
        }
        "reset" => {
            if rest.iter().any(|a| a == "--hard") {
                return Some(Decision::Deny(
                    "git reset --hard discards uncommitted work and is blocked".into(),
                ));
            }
        }
        "clean" => {
            let has_f = rest.iter().any(|a| {
                a == "--force" || (a.starts_with('-') && !a.starts_with("--") && a.contains('f'))
            });
            let has_dx = rest.iter().any(|a| {
                a.starts_with('-') && !a.starts_with("--") && (a.contains('d') || a.contains('x'))
            });
            if has_f && has_dx {
                return Some(Decision::Deny(
                    "git clean -fd/-fx deletes untracked files permanently and is blocked".into(),
                ));
            }
        }
        _ => {}
    }
    None
}

fn is_block_device(path: &str) -> bool {
    path.starts_with("/dev/sd")
        || path.starts_with("/dev/nvme")
        || path.starts_with("/dev/vd")
        || path.starts_with("/dev/hd")
        || path.starts_with("/dev/disk")
        || path.starts_with("/dev/mmcblk")
}

pub(crate) fn check_protected_path(
    path: &str,
    cwd: Option<&Path>,
    rules: &UserRules,
) -> Option<String> {
    if let Some(reason) = check_single_path_spelling(path, rules) {
        return Some(reason);
    }

    let resolved = resolve_filesystem_target(path, cwd);
    if let Some(ref target) = resolved {
        let target_str = target.to_string_lossy();
        if target_str != path
            && let Some(reason) = check_single_path_spelling(&target_str, rules)
        {
            return Some(format!("{reason} (via {path})"));
        }
    }
    None
}

fn resolve_filesystem_target(path: &str, cwd: Option<&Path>) -> Option<PathBuf> {
    let expanded = expand_tilde(path);
    let mut candidate = if expanded.is_absolute() {
        expanded
    } else if let Some(base) = cwd {
        base.join(expanded)
    } else {
        expanded
    };

    for _ in 0..16 {
        if let Ok(canon) = fs::canonicalize(&candidate) {
            return Some(canon);
        }
        if let Ok(meta) = fs::symlink_metadata(&candidate)
            && meta.file_type().is_symlink()
            && let Ok(link_target) = fs::read_link(&candidate)
        {
            candidate = if link_target.is_absolute() {
                link_target
            } else {
                candidate
                    .parent()
                    .unwrap_or_else(|| Path::new("."))
                    .join(link_target)
            };
            continue;
        }
        if let (Some(parent), Some(fname)) = (candidate.parent(), candidate.file_name())
            && let Ok(canon_parent) = fs::canonicalize(parent)
        {
            return Some(canon_parent.join(fname));
        }
        return Some(candidate);
    }
    Some(candidate)
}

fn check_single_path_spelling(path: &str, rules: &UserRules) -> Option<String> {
    let fname = Path::new(path)
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or(path);

    if fname.starts_with(".env.")
        && [".example", ".sample", ".template", ".dist"]
            .iter()
            .any(|suffix| fname.ends_with(suffix))
    {
        return None;
    }

    if fname == ".env" || fname.starts_with(".env.") {
        return Some(format!("Accessing .env file is blocked: {path}"));
    }

    if is_hard_secret_file(path) {
        return Some(format!(
            "Accessing sensitive credential/key file is blocked: {path}"
        ));
    }

    let norm_path = path.replace('\\', "/");
    for custom in &rules.protected_paths {
        if custom.is_empty() {
            continue;
        }
        let expanded_custom = expand_tilde(custom).to_string_lossy().replace('\\', "/");
        let suffix_match = norm_path == expanded_custom
            || norm_path.ends_with(&format!("/{expanded_custom}"))
            || fname == custom.as_str();
        if suffix_match {
            return Some(format!(
                "Protected path matched custom rule ({custom}): {path}"
            ));
        }
    }
    None
}

fn is_hard_secret_file(path: &str) -> bool {
    let norm = path.replace('\\', "/");
    let fname = Path::new(&norm)
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or(&norm);
    matches!(
        fname,
        "id_rsa" | "id_ed25519" | "id_ecdsa" | "id_dsa" | ".netrc"
    ) || norm == ".aws/credentials"
        || norm.ends_with("/.aws/credentials")
        || (fname.ends_with(".pem") && !is_public_certificate_name(fname))
        || fname.ends_with(".p12")
}

fn is_public_certificate_name(fname: &str) -> bool {
    let lower = fname.to_ascii_lowercase();
    !lower.contains("key")
        && ["cert", "chain", "bundle", "pub", "ca."]
            .iter()
            .any(|marker| lower.contains(marker))
}

pub(crate) fn detect_secret_in_text(text: &str) -> Option<String> {
    const PEM_HEADERS: &[&str] = &[
        concat!("-----BEGIN ", "RSA PRIVATE KEY-----"),
        concat!("-----BEGIN ", "OPENSSH PRIVATE KEY-----"),
        concat!("-----BEGIN ", "EC PRIVATE KEY-----"),
        concat!("-----BEGIN ", "PRIVATE KEY-----"),
    ];
    if PEM_HEADERS.iter().any(|h| text.contains(h)) {
        return Some("Refusing to write private key material into file".into());
    }

    for (idx, _) in text.match_indices("AKIA") {
        let tail = &text[idx + 4..];
        if tail.len() >= 16
            && tail
                .as_bytes()
                .iter()
                .take(16)
                .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit())
        {
            return Some("Refusing to write AWS Access Key ID (AKIA...) into file".into());
        }
    }

    for (prefix, label, min_len) in [
        ("sk-ant-", "Anthropic API key", 24),
        ("sk-proj-", "OpenAI project API key", 24),
        ("ghp_", "GitHub personal access token", 30),
        ("github_pat_", "GitHub fine-grained PAT", 30),
        ("xoxb-", "Slack bot token", 24),
    ] {
        for (idx, _) in text.match_indices(prefix) {
            let tail = &text[idx + prefix.len()..];
            let tok_len = tail
                .bytes()
                .take_while(|b| b.is_ascii_alphanumeric() || *b == b'_' || *b == b'-')
                .count();
            if tok_len >= min_len {
                return Some(format!("Refusing to write {label} ({prefix}...) into file"));
            }
        }
    }
    None
}

fn redacted_command_name(cmd: Option<&str>) -> Option<String> {
    let raw = cmd?;
    let pipelines = parse_pipelines(raw);
    for p in &pipelines {
        for c in &p.cmds {
            if let Some((exe, _)) = unwrap_command(&c.tokens) {
                return Some(exe.to_string());
            }
        }
    }
    None
}

pub(crate) fn append_audit_line(log_path: &str, line: serde_json::Value) {
    let expanded = expand_tilde(log_path);
    let encoded = line.to_string();
    let _ = append_private_file(&expanded, &[encoded.as_str()]);
}

fn redacted_decision_detail(reason: &str) -> &'static str {
    if reason.contains(".env")
        || reason.contains("credential/key")
        || reason.contains("Protected path")
        || reason.contains("protected file")
    {
        "protected_path"
    } else if reason.contains("private key")
        || reason.contains("API key")
        || reason.contains("Access Key")
        || reason.contains("token")
    {
        "secret_in_content"
    } else if reason.contains("Custom") || reason.contains("custom") {
        "custom_rule"
    } else if reason.contains("pkill -f") {
        "self_match_unrewritable"
    } else if reason.contains("credits an AI agent") {
        "commit_credit"
    } else if reason.contains("git ") || reason.contains("Force-push") {
        "git_safety"
    } else if reason.contains("recursive rm") {
        "destructive_rm"
    } else if reason.contains("block device") || reason.to_ascii_lowercase().contains("formatting")
    {
        "destructive_disk"
    } else if reason.contains("Piping remote download") {
        "remote_shell_pipe"
    } else if reason.contains("foreground `sleep") {
        "foreground_wait"
    } else if reason.contains("nesting exceeded") {
        "nesting_depth_exceeded"
    } else if reason.contains("publish") {
        "package_publish"
    } else {
        "policy_triggered"
    }
}

pub fn record_pre_tool_audit(event: &HookEvent, decision: &Decision, rules: &UserRules) {
    let Some(log_path) = rules.audit_log.as_deref().filter(|s| !s.is_empty()) else {
        return;
    };
    let ts = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);

    let (decision_label, detail) = match decision {
        Decision::Allow => ("allow", None),
        Decision::Deny(r) => (
            "deny",
            Some(if rules.audit_log_commands {
                r.as_str()
            } else {
                redacted_decision_detail(r)
            }),
        ),
        Decision::Ask(r) => (
            "ask",
            Some(if rules.audit_log_commands {
                r.as_str()
            } else {
                redacted_decision_detail(r)
            }),
        ),
        Decision::Rewrite(_) => ("rewrite", Some("self-match pattern bracketed")),
    };

    let cmd_field = if rules.audit_log_commands {
        event.command.clone()
    } else {
        redacted_command_name(event.command.as_deref())
    };

    append_audit_line(
        log_path,
        serde_json::json!({
            "ts": ts,
            "agent": event.agent.as_str(),
            "session": event.session_id,
            "event": event.event_name,
            "tool": event.tool_name,
            "decision": decision_label,
            "detail": detail,
            "cmd": cmd_field,
            "path": event.file_path,
        }),
    );
}

pub fn expand_tilde(path: &str) -> PathBuf {
    if let Some(rest) = path.strip_prefix("~/")
        && let Some(home) = std::env::var_os("HOME")
    {
        return PathBuf::from(home).join(rest);
    }
    PathBuf::from(path)
}
