use crate::adapter::{Decision, HookEvent, ToolKind};
use crate::self_match::{SelfMatchOutcome, rewrite_self_match};
use crate::shell::{extract_nested_shell, parse_pipelines, unwrap_command};
use serde::Deserialize;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub struct UserRules {
    /// Additional literal substrings that always block shell commands (case-sensitive).
    pub blocked_command_substrings: Vec<String>,
    /// Additional path suffixes or filenames to protect from writes (e.g. "secrets.yaml").
    pub protected_paths: Vec<String>,
    /// Substrings that bypass built-in command checks (use sparingly).
    pub allow_command_substrings: Vec<String>,
    /// Optional JSONL audit log file path for PostToolUse events.
    pub audit_log: Option<String>,
    /// Optional extra command to run on SessionStart cache miss.
    pub session_start_command: Option<String>,
    /// SessionStart cache TTL in seconds (default 120).
    pub session_cache_ttl_secs: Option<u64>,
}

impl UserRules {
    pub fn load(explicit_path: Option<&Path>) -> Self {
        let path = explicit_path.map(PathBuf::from).or_else(default_config_path);
        let Some(p) = path else {
            return Self::default();
        };
        let Ok(raw) = fs::read_to_string(p) else {
            return Self::default();
        };
        serde_json::from_str(&raw).unwrap_or_default()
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
    match event.tool_kind {
        ToolKind::Shell => {
            let Some(cmd) = event.command.as_deref() else {
                return Decision::Allow;
            };
            let decision = evaluate_shell(cmd, rules, 0);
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
            if let Some(path) = event.file_path.as_deref()
                && let Some(reason) = check_protected_path(path, rules)
            {
                return Decision::Deny(reason);
            }
            if let Some(content) = event.content.as_deref()
                && let Some(reason) = detect_secret_in_text(content)
            {
                return Decision::Deny(reason);
            }
            Decision::Allow
        }
        ToolKind::FileRead => {
            if let Some(path) = event.file_path.as_deref()
                && is_hard_secret_file(path)
            {
                return Decision::Deny(format!(
                    "Reading private key or credential file is blocked: {path}"
                ));
            }
            Decision::Allow
        }
        ToolKind::Other => Decision::Allow,
    }
}

fn evaluate_shell(cmd: &str, rules: &UserRules, depth: u8) -> Decision {
    if depth > 4 {
        return Decision::Allow;
    }

    for allow in &rules.allow_command_substrings {
        if !allow.is_empty() && cmd.contains(allow.as_str()) {
            return Decision::Allow;
        }
    }

    // Check raw fork bomb before tokenizing
    let compact: String = cmd.chars().filter(|c| !c.is_ascii_whitespace()).collect();
    if compact.contains(":(){:|:&};:") || compact.contains(":(){:|:&};") {
        return Decision::Deny("Fork bomb pattern detected".into());
    }

    for blocked in &rules.blocked_command_substrings {
        if !blocked.is_empty() && cmd.contains(blocked.as_str()) {
            return Decision::Deny(format!("Matched custom blocked pattern: {blocked}"));
        }
    }

    let pipelines = parse_pipelines(cmd);
    for pipeline in &pipelines {
        // Check curl/wget piped directly to a shell or interpreter
        if pipeline.cmds.len() >= 2 {
            for pair in pipeline.cmds.windows(2) {
                let left_exe = unwrap_command(&pair[0].tokens).map(|(e, _)| e);
                let right_exe = unwrap_command(&pair[1].tokens).map(|(e, _)| e);
                if matches!(left_exe, Some("curl" | "wget"))
                    && matches!(
                        right_exe,
                        Some("sh" | "bash" | "zsh" | "dash" | "python" | "python3" | "perl")
                    )
                {
                    return Decision::Deny(
                        "Piping remote download (curl/wget) directly into a shell/interpreter is blocked"
                            .into(),
                    );
                }
            }
        }

        for simple in &pipeline.cmds {
            // Check dangerous output redirections
            for redir in &simple.redirects {
                if is_block_device(redir) {
                    return Decision::Deny(format!("Raw write to block device blocked: > {redir}"));
                }
                if let Some(reason) = check_protected_path(redir, rules) {
                    return Decision::Deny(reason);
                }
            }

            let Some((exe, args)) = unwrap_command(&simple.tokens) else {
                continue;
            };

            // Recursively inspect `sh -c "..."`, `bash -lc "..."`, `eval "..."`
            if let Some(inner) = extract_nested_shell(exe, args) {
                let inner_decision = evaluate_shell(inner, rules, depth + 1);
                if inner_decision != Decision::Allow {
                    return inner_decision;
                }
            }

            if let Some(decision) = check_single_command(exe, args) {
                return decision;
            }
        }
    }

    Decision::Allow
}

fn check_single_command(exe: &str, args: &[String]) -> Option<Decision> {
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
        let recursive = args
            .iter()
            .any(|a| a == "-R" || a == "--recursive" || (a.starts_with('-') && !a.starts_with("--") && a.contains('R')));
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
    if exe == "docker" && args.len() >= 3 && args[0] == "system" && args[1] == "prune" {
        let all = args[2..].iter().any(|a| a == "-a" || a == "--all");
        if all {
            return Some(Decision::Deny("docker system prune -a is blocked".into()));
        }
    }
    if exe == "terraform" && args.first().map(String::as_str) == Some("destroy") {
        return Some(Decision::Deny("terraform destroy is blocked".into()));
    }
    if matches!(exe, "npm" | "pnpm" | "yarn" | "cargo")
        && args.first().map(String::as_str) == Some("publish")
        && !args.iter().any(|a| a == "--dry-run")
    {
        return Some(Decision::Ask(format!(
            "Package publish requires explicit confirmation: {exe} publish"
        )));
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
    // Skip global git flags like -C <dir>, -c k=v, --git-dir=...
    let mut i = 0;
    while i < args.len() {
        let a = args[i].as_str();
        if matches!(a, "-C" | "-c" | "--git-dir" | "--work-tree") {
            i += 2;
        } else if a.starts_with('-') {
            i += 1;
        } else {
            break;
        }
    }
    let sub = args.get(i)?.as_str();
    let rest = &args[i + 1..];

    match sub {
        "push" => {
            let has_force = rest
                .iter()
                .any(|a| a == "-f" || a == "--force" || a.starts_with("+"));
            let has_lease = rest.iter().any(|a| a.starts_with("--force-with-lease"));
            if has_force && !has_lease {
                let targets_protected = rest.iter().any(|a| {
                    matches!(
                        a.trim_start_matches('+'),
                        "main" | "master" | "HEAD:main" | "HEAD:master"
                    ) || a.ends_with(":main")
                        || a.ends_with(":master")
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

fn check_protected_path(path: &str, rules: &UserRules) -> Option<String> {
    let fname = Path::new(path)
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or(path);

    // Allow safe env templates
    if matches!(
        fname,
        ".env.example" | ".env.sample" | ".env.template" | ".env.dist"
    ) {
        return None;
    }

    if fname == ".env" || fname.starts_with(".env.") {
        return Some(format!("Modifying .env file is blocked: {path}"));
    }

    if is_hard_secret_file(path) {
        return Some(format!("Modifying sensitive credential/key file is blocked: {path}"));
    }

    for custom in &rules.protected_paths {
        if !custom.is_empty() && (path.ends_with(custom.as_str()) || fname == custom.as_str()) {
            return Some(format!("Protected path matched custom rule ({custom}): {path}"));
        }
    }
    None
}

fn is_hard_secret_file(path: &str) -> bool {
    let fname = Path::new(path)
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or(path);
    matches!(fname, "id_rsa" | "id_ed25519" | "id_ecdsa" | "id_dsa")
        || path.ends_with("/.aws/credentials")
        || path.ends_with("/.netrc")
        || fname.ends_with(".pem")
        || fname.ends_with(".p12")
}

fn detect_secret_in_text(text: &str) -> Option<String> {
    if text.contains("-----BEGIN RSA PRIVATE KEY-----")
        || text.contains("-----BEGIN OPENSSH PRIVATE KEY-----")
        || text.contains("-----BEGIN EC PRIVATE KEY-----")
        || text.contains("-----BEGIN PRIVATE KEY-----")
    {
        return Some("Refusing to write private key material into file".into());
    }
    // Check AWS Access Key ID: AKIA + 16 uppercase alphanumerics
    if let Some(idx) = text.find("AKIA") {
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
    // High-signal API token prefixes
    for (prefix, label, min_len) in [
        ("sk-ant-", "Anthropic API key", 24),
        ("sk-proj-", "OpenAI project API key", 24),
        ("ghp_", "GitHub personal access token", 30),
        ("github_pat_", "GitHub fine-grained PAT", 30),
        ("xoxb-", "Slack bot token", 24),
    ] {
        if let Some(idx) = text.find(prefix) {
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

pub fn record_pre_tool_audit(event: &HookEvent, decision: &Decision, rules: &UserRules) {
    let Some(log_path) = rules.audit_log.as_deref().filter(|s| !s.is_empty()) else {
        return;
    };
    let expanded = expand_tilde(log_path);
    if let Some(parent) = expanded.parent() {
        let _ = fs::create_dir_all(parent);
    }
    let ts = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);

    let (decision_label, detail) = match decision {
        Decision::Allow => ("allow", None),
        Decision::Deny(r) => ("deny", Some(r.as_str())),
        Decision::Ask(r) => ("ask", Some(r.as_str())),
        Decision::Rewrite(c) => ("rewrite", Some(c.as_str())),
    };

    let line = serde_json::json!({
        "ts": ts,
        "agent": event.agent.as_str(),
        "session": event.session_id,
        "event": event.event_name,
        "tool": event.tool_name,
        "decision": decision_label,
        "detail": detail,
        "cmd": event.command,
        "path": event.file_path,
    });
    if let Ok(mut f) = OpenOptions::new().create(true).append(true).open(expanded) {
        let _ = writeln!(f, "{line}");
    }
}

/// Fast, non-blocking append-only JSONL audit log for PostToolUse (only writes if configured).
pub fn record_post_tool(event: &HookEvent, rules: &UserRules) {
    let Some(log_path) = rules.audit_log.as_deref().filter(|s| !s.is_empty()) else {
        return;
    };
    let expanded = expand_tilde(log_path);
    if let Some(parent) = expanded.parent() {
        let _ = fs::create_dir_all(parent);
    }
    let ts = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);

    let line = serde_json::json!({
        "ts": ts,
        "agent": event.agent.as_str(),
        "session": event.session_id,
        "event": event.event_name,
        "tool": event.tool_name,
        "cmd": event.command,
        "path": event.file_path,
        "err": event.error,
    });
    if let Ok(mut f) = OpenOptions::new().create(true).append(true).open(expanded) {
        let _ = writeln!(f, "{line}");
    }
}

pub fn expand_tilde(path: &str) -> PathBuf {
    if let Some(rest) = path.strip_prefix("~/")
        && let Some(home) = std::env::var_os("HOME")
    {
        return PathBuf::from(home).join(rest);
    }
    PathBuf::from(path)
}
