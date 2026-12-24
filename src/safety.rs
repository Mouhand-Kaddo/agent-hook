use crate::adapter::{Decision, HookEvent, ToolKind};
use crate::remote_code::{executes_stdin, executes_substituted_download, is_download};
use crate::removal::{Find, check_rm, expand_place};
use crate::secret_read::{files_read, split_git_subcommand};
use crate::self_match::{SelfMatchOutcome, rewrite_self_match};
use crate::shell::{
    expand_env_split_args, extract_nested_shell, is_cmd_subst_token, parse_pipelines,
    parse_pipelines_checked, short_opt_takes_next_arg, unwrap_command,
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
            let place = Place {
                session: cwd,
                dir: cwd,
            };
            let decision = evaluate_shell(cmd, place, rules, 0);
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

/// Where a command runs: the agent's working directory, and the one after any `cd` so far.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Place<'a> {
    pub(crate) session: Option<&'a Path>,
    pub(crate) dir: Option<&'a Path>,
}

fn nesting_exceeded() -> Decision {
    Decision::Deny("Shell command nesting exceeded maximum inspection depth".into())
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

fn evaluate_shell(cmd: &str, place: Place, rules: &UserRules, depth: u8) -> Decision {
    if depth > 4 {
        return nesting_exceeded();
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

    let parsed = parse_pipelines_checked(cmd, depth);
    if parsed.depth_exceeded {
        return nesting_exceeded();
    }
    let mut pending_ask: Option<Decision> = None;
    let mut dir = place.dir.map(Path::to_path_buf);
    for pipeline in &parsed.pipelines {
        let mut downloading = false;
        for simple in &pipeline.cmds {
            let place = Place {
                session: place.session,
                dir: dir.as_deref(),
            };
            for redir in &simple.redirects {
                if is_block_device(redir) {
                    return Decision::Deny(format!("Raw write to block device blocked: > {redir}"));
                }
            }
            for path in simple.redirects.iter().chain(&simple.read_redirects) {
                if let Some(reason) = check_protected_path(path, place.dir, rules) {
                    return Decision::Deny(reason);
                }
            }

            let (exe, args) = match resolve_effective_tokens(&simple.tokens, depth) {
                Ok(Some(command)) => command,
                Ok(None) => continue,
                Err(()) => return nesting_exceeded(),
            };
            if downloading && executes_stdin(&exe, &args) {
                return Decision::Deny(
                    "Piping remote download (curl/wget) directly into a shell/interpreter is blocked"
                        .into(),
                );
            }
            downloading |= is_download(&exe);

            match evaluate_command(&exe, &args, place, rules, depth) {
                Decision::Allow => {}
                d @ Decision::Ask(_) => {
                    pending_ask.get_or_insert(d);
                }
                d => return d,
            }
            if exe == "cd"
                && let Some(target) = args.iter().find(|a| !a.starts_with('-'))
                && !target.contains('`')
                && let Some(next) = expand_place(target, place.dir)
                && !next.to_string_lossy().contains('$')
            {
                dir = Some(next);
            }
        }
    }

    pending_ask.unwrap_or(Decision::Allow)
}

/// Check one command, and any command it carries in its arguments.
fn evaluate_command(
    exe: &str,
    args: &[String],
    place: Place,
    rules: &UserRules,
    depth: u8,
) -> Decision {
    if executes_substituted_download(exe, args) {
        return Decision::Deny(
            "Piping remote download (curl/wget) directly into a shell/interpreter is blocked"
                .into(),
        );
    }
    let mut decisions = Vec::new();
    if let Some(inner) = extract_nested_shell(exe, args) {
        decisions.push(evaluate_shell(&inner, place, rules, depth + 1));
    }
    let mut carried = Vec::new();
    if exe == "find" {
        let find = Find::parse(args);
        decisions.extend(find.check_deletion(place, rules));
        carried = find.commands;
    } else if exe == "xargs" {
        carried.push(xargs_command(args).to_vec());
    }
    for tokens in &carried {
        match resolve_effective_tokens(tokens, depth + 1) {
            Ok(Some((exe, args))) => {
                decisions.push(evaluate_command(&exe, &args, place, rules, depth + 1));
            }
            Ok(None) => {}
            Err(()) => return nesting_exceeded(),
        }
    }
    decisions.extend(check_single_command(exe, args, place, rules));

    let mut pending_ask = None;
    for decision in decisions {
        match decision {
            Decision::Deny(_) => return decision,
            Decision::Ask(_) => {
                pending_ask.get_or_insert(decision);
            }
            _ => {}
        }
    }
    pending_ask.unwrap_or(Decision::Allow)
}

fn xargs_command(args: &[String]) -> &[String] {
    let mut i = 0;
    while let Some(arg) = args.get(i) {
        if !arg.starts_with('-') {
            break;
        }
        let takes_value = short_opt_takes_next_arg(arg, b"InPLdaEs")
            || matches!(
                arg.as_str(),
                "--max-args" | "--max-procs" | "--max-chars" | "--arg-file" | "--delimiter"
            );
        i += if takes_value { 2 } else { 1 };
    }
    args.get(i..).unwrap_or_default()
}

fn check_single_command(
    exe: &str,
    args: &[String],
    place: Place,
    rules: &UserRules,
) -> Option<Decision> {
    for path in files_read(exe, args) {
        if let Some(reason) = check_protected_path(&path, place.dir, rules) {
            return Some(Decision::Deny(reason));
        }
    }
    if exe == "rm" {
        return check_rm(args, place, rules);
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

fn check_git(args: &[String]) -> Option<Decision> {
    let (sub, rest) = split_git_subcommand(args)?;

    match sub {
        "push" => {
            let deletes = rest.iter().any(|a| a == "--delete" || a == "-d");
            let removes_protected = rest.iter().any(|a| {
                let branch = a.strip_prefix(':').or(deletes.then_some(a.as_str()));
                branch.is_some_and(|b| {
                    matches!(
                        b.strip_prefix("refs/heads/").unwrap_or(b),
                        "main" | "master"
                    )
                })
            });
            if removes_protected {
                return Some(Decision::Deny(
                    "git push that deletes main/master is blocked".into(),
                ));
            }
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
        "checkout" | "restore" | "switch" => {
            let has = |long: &str, short: char| {
                rest.iter()
                    .take_while(|a| *a != "--")
                    .any(|a| a == long || (is_short_flags(a) && a.contains(short)))
            };
            let only_unstages = sub == "restore" && has("--staged", 'S') && !has("--worktree", 'W');
            let whole_tree = rest
                .iter()
                .any(|a| matches!(a.as_str(), "." | "./" | ":/" | ":/." | "*"));
            let forced = sub != "restore"
                && (has("--force", 'f') || (sub == "switch" && has("--discard-changes", 'f')));
            if forced || (sub != "switch" && whole_tree && !only_unstages) {
                return Some(Decision::Deny(format!(
                    "git {sub} here discards all uncommitted work and is blocked; name the files to restore"
                )));
            }
        }
        "clean" => {
            let has = |long: &str, short: char| {
                rest.iter()
                    .any(|a| a == long || (is_short_flags(a) && a.contains(short)))
            };
            if has("--force", 'f') && !has("--dry-run", 'n') {
                return Some(Decision::Deny(
                    "git clean -f deletes untracked files permanently and is blocked".into(),
                ));
            }
        }
        _ => {}
    }
    None
}

fn is_short_flags(arg: &str) -> bool {
    arg.starts_with('-') && !arg.starts_with("--")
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
