mod checks;
mod session;
mod suppressions;

use crate::adapter::{Agent, read_stdin_json_strict};
use crate::safety::{UserRules, append_audit_line, check_protected_path};
use crate::shell::fnv1a_hex;
use crate::workspace::{
    default_cache_dir, ensure_private_dir, inspect_git_fast, is_private_owned_file,
    write_private_file_atomic,
};
use serde::Deserialize;
use serde_json::{Value, json};
use session::SessionWork;
use std::cell::LazyCell;
use std::collections::HashSet;
use std::fs;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{Instant, SystemTime, UNIX_EPOCH};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Scope {
    owned_files: HashSet<String>,
    #[serde(default)]
    isolated: bool,
}

#[derive(Default)]
struct Report {
    files: usize,
    fix: bool,
    checks: Vec<Value>,
    issues: Vec<String>,
}

impl Report {
    fn record(&mut self, name: &str, start: Instant, result: Result<(), String>) {
        self.checks.push(json!({
            "name": name,
            "passed": result.is_ok(),
            "duration_us": start.elapsed().as_micros(),
        }));
        if let Err(msg) = result {
            self.issues.push(format!("## {name}\n{msg}"));
        }
    }
}

pub fn run_stop_check(explicit_agent: Option<Agent>, rules: &UserRules) -> i32 {
    let start = Instant::now();
    let input = read_stdin_json_strict();
    let payload = input.as_ref().unwrap_or(&Value::Null);
    let agent = crate::adapter::detect_agent(explicit_agent, payload);
    let session = payload
        .get("session_id")
        .or_else(|| payload.get("conversationId"))
        .and_then(Value::as_str);
    let worker = payload.get("agent_id").and_then(Value::as_str);
    let mut report = Report::default();
    let outcome = match input.as_ref() {
        Ok(_) => check(payload, agent, rules, &mut report).map(|outcome| {
            AnsweredReport::for_session(payload, agent).settle(outcome, &mut report)
        }),
        Err(_) => Err("Malformed Stop payload".into()),
    }
    .unwrap_or_else(|err| {
        report.issues.push(err);
        "error"
    });
    if let Some(log) = rules.audit_log.as_deref().filter(|s| !s.is_empty()) {
        append_audit_line(
            log,
            json!({
                "ts": SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_secs(),
                "event": "Stop",
                "agent": agent.as_str(),
                "session": session,
                "worker": worker,
                "outcome": outcome,
                "duration_us": start.elapsed().as_micros(),
                "files": report.files,
                "fix": report.fix,
                "checks": report.checks,
            }),
        );
    }
    if report.issues.is_empty() {
        return emit_stop(agent, None);
    }
    let body = report.issues.join("\n");
    let mut excerpt = body
        .lines()
        .take(80)
        .collect::<Vec<_>>()
        .join("\n")
        .chars()
        .take(6000)
        .collect::<String>();
    if excerpt.len() < body.len() {
        excerpt.push_str("\n…");
    }
    let reason = format!(
        "Stop-hook check: fix issues caused by your changes. Leave unrelated work alone. Justify any new suppressions.\n\n{excerpt}"
    );
    emit_stop(agent, Some(&reason))
}

struct AnsweredReport {
    dir: PathBuf,
    sent: PathBuf,
    answered: PathBuf,
}

impl AnsweredReport {
    fn for_session(payload: &Value, agent: Agent) -> Self {
        let dir = default_cache_dir().join("stop");
        let key = fnv1a_hex(session_identity(payload, agent).as_bytes());
        Self {
            sent: dir.join(format!("{key}.sent")),
            answered: dir.join(format!("{key}.answered")),
            dir,
        }
    }

    fn settle(&self, outcome: &'static str, report: &mut Report) -> &'static str {
        match outcome {
            "recursion" => {
                let _ = fs::rename(&self.sent, &self.answered);
            }
            "failed" => {
                let digest = fnv1a_hex(report.issues.join("\n").as_bytes());
                if is_private_owned_file(&self.answered)
                    && fs::read_to_string(&self.answered).is_ok_and(|seen| seen == digest)
                {
                    report.issues.clear();
                    return "answered";
                }
                if ensure_private_dir(&default_cache_dir()) {
                    write_private_file_atomic(&self.dir, &self.sent, digest.as_bytes());
                }
            }
            "passed" | "cached" | "unavailable" | "no_files" => {
                let _ = fs::remove_file(&self.sent);
                let _ = fs::remove_file(&self.answered);
            }
            _ => {}
        }
        outcome
    }
}

fn session_identity(payload: &Value, agent: Agent) -> String {
    format!(
        "{agent:?}:{:?}:{:?}",
        payload.get("session_id").or(payload.get("conversationId")),
        payload.get("agent_id")
    )
}

fn check(
    payload: &Value,
    agent: Agent,
    rules: &UserRules,
    report: &mut Report,
) -> Result<&'static str, String> {
    if agent == Agent::Antigravity
        && let Some(reason) = payload.get("terminationReason").and_then(Value::as_str)
        && !reason.is_empty()
        && reason != "NO_TOOL_CALL"
    {
        return Ok("termination");
    }
    if ["stop_hook_active", "stopHookActive", "continuationActive"]
        .iter()
        .any(|k| payload.get(k) == Some(&Value::Bool(true)))
    {
        return Ok("recursion");
    }
    let cwd = payload
        .get("cwd")
        .or_else(|| payload.pointer("/workspacePaths/0"))
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("."));
    let (root, head_ref, _) = inspect_git_fast(
        &cwd.canonicalize()
            .map_err(|e| format!("Stop directory: {e}"))?,
    );
    if head_ref == "none" {
        return Ok("outside_repo");
    }

    // Never run git subprocesses or repo-local tooling inside untrusted repositories.
    if !rules.is_trusted_repo(&root) {
        return Ok("untrusted");
    }

    let scope = payload
        .get("agent_hook")
        .map(|v| serde_json::from_value::<Scope>(v.clone()))
        .transpose()
        .map_err(|_| "Invalid agent_hook scope")?;
    report.fix = scope.as_ref().is_some_and(|s| s.isolated);
    let work = LazyCell::new(|| SessionWork::load(payload));
    let changes = changes(&root, rules, report.fix, |path, full, meta| match &scope {
        Some(scope) => scope.owned_files.contains(path),
        None => work.as_ref().is_none_or(|work| work.changed(full, meta)),
    })?;
    report.files = changes.files.len();
    if changes.files.is_empty() {
        return Ok("no_files");
    }
    let plan = checks::plan(&root, &changes.files, report.fix);
    let cache = default_cache_dir();
    let dir = cache.join("stop");
    let key = fnv1a_hex(format!("{root:?}:{}", session_identity(payload, agent)).as_bytes());
    let state = dir.join(format!("{key}.state"));
    let fix = report.fix;
    let fingerprint = || checks::fingerprint(&root, &changes, &plan, fix);
    let before = fingerprint();
    let private = ensure_private_dir(&cache) && ensure_private_dir(&dir);
    if private
        && let Some(ref value) = before
        && is_private_owned_file(&state)
        && fs::read_to_string(&state).is_ok_and(|s| s == *value)
    {
        return Ok("cached");
    }
    for tool in plan.iter().filter(|tool| tool.bin.is_some()) {
        let start = Instant::now();
        report.record(tool.name, start, tool.run(&root, fix));
    }
    let start = Instant::now();
    report.record(
        "new error suppressions",
        start,
        suppressions::check(&root, &changes),
    );
    if !report.issues.is_empty() {
        return Ok("failed");
    }
    if plan.iter().any(|tool| tool.bin.is_none()) {
        return Ok("unavailable");
    }
    if private
        && let Some(ref value) = before
        && fingerprint() == before
    {
        write_private_file_atomic(&dir, &state, value.as_bytes());
    }
    Ok("passed")
}

struct Changes {
    files: Vec<String>,
    untracked: HashSet<String>,
    deleted: Vec<String>,
    head: Option<String>,
}

fn git(root: &Path) -> Command {
    let mut cmd = Command::new("git");
    cmd.current_dir(root).args([
        "--no-optional-locks",
        "--literal-pathspecs",
        "-c",
        "core.fsmonitor=false",
        "-c",
        "core.quotePath=false",
    ]);
    cmd
}

fn changes(
    root: &Path,
    rules: &UserRules,
    isolated: bool,
    in_scope: impl Fn(&str, &Path, &fs::Metadata) -> bool,
) -> Result<Changes, String> {
    let out = git(root)
        .args([
            "status",
            "--porcelain=v1",
            "--no-renames",
            "-z",
            "--untracked-files=all",
        ])
        .output()
        .map_err(|e| format!("git status: {e}"))?;
    if !out.status.success() {
        return Err(format!("git status failed ({})", out.status));
    }
    let mut changes = Changes {
        files: vec![],
        deleted: vec![],
        untracked: HashSet::new(),
        head: None,
    };
    for raw in out.stdout.split(|&b| b == 0).filter(|s| !s.is_empty()) {
        let path = std::str::from_utf8(raw.get(3..).ok_or("Invalid git status")?)
            .map_err(|_| "Non-UTF8 path in git status")?;
        if path.starts_with(".claude/")
            || checks::language(path).is_none()
            || (raw.starts_with(b"??") && is_dependency_or_build_path(path))
            || check_protected_path(path, Some(root), rules).is_some()
        {
            continue;
        }
        if raw[..2].contains(&b'D') {
            changes.deleted.push(path.to_owned());
            continue;
        }
        let full = root.join(path);
        let meta = fs::symlink_metadata(&full).map_err(|e| format!("{path}: {e}"))?;
        if !meta.is_file() || full.canonicalize().ok().as_ref() != Some(&full) {
            continue;
        }
        if !in_scope(path, &full, &meta) {
            continue;
        }
        if isolated && meta.nlink() != 1 {
            return Err(format!("Refusing to format hard-linked file {path}"));
        }
        if raw.starts_with(b"??") {
            changes.untracked.insert(path.to_owned());
        }
        changes.files.push(path.to_owned());
    }
    if !changes.files.is_empty() {
        let head = git(root)
            .args(["rev-parse", "-q", "--verify", "HEAD"])
            .output()
            .map_err(|e| e.to_string())?;
        match head.status.code() {
            Some(0) => changes.head = Some(String::from_utf8_lossy(&head.stdout).trim().into()),
            Some(1) => {}
            _ => return Err("Cannot determine HEAD".into()),
        }
    }
    Ok(changes)
}

fn emit_stop(agent: Agent, block_reason: Option<&str>) -> i32 {
    match (agent, block_reason) {
        (Agent::Antigravity, Some(reason)) => {
            println!("{}", json!({ "decision": "continue", "reason": reason }));
        }
        (Agent::Antigravity, None) => {
            println!("{{}}");
        }
        (Agent::Claude | Agent::Codex, Some(reason)) => {
            println!("{}", json!({ "decision": "block", "reason": reason }));
        }
        (Agent::Claude | Agent::Codex, None) => {}
        (Agent::OpenCode | Agent::Pi, Some(reason)) => {
            println!("{}", json!({ "decision": "block", "reason": reason }));
        }
        (Agent::OpenCode | Agent::Pi, None) => {
            println!("{}", json!({ "decision": "allow" }));
        }
    }
    0
}

const DEPENDENCY_OR_BUILD_DIRS: &[&str] = &[
    "node_modules",
    ".venv",
    "venv",
    "site-packages",
    "__pycache__",
    "vendor",
    "target",
    "dist",
    "build",
    ".next",
];

fn is_dependency_or_build_path(path: &str) -> bool {
    Path::new(path).components().any(|c| {
        c.as_os_str()
            .to_str()
            .is_some_and(|name| DEPENDENCY_OR_BUILD_DIRS.contains(&name))
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn untracked_dependency_and_build_folders_are_not_checked() {
        for skipped in [
            "bridge/node_modules/@types/node/events.d.ts",
            ".venv/lib/python3.15/site-packages/x.py",
            "target/debug/build/out.rs",
            "ui/dist/app.js",
        ] {
            assert!(
                is_dependency_or_build_path(skipped),
                "expected skip: {skipped}"
            );
        }
        for checked in [
            "src/builder.rs",
            "app/distance.py",
            "ui/src/node_modules_shim.ts",
        ] {
            assert!(
                !is_dependency_or_build_path(checked),
                "expected check: {checked}"
            );
        }
    }
}
