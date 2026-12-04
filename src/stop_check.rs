use crate::adapter::{Agent, read_stdin_json};
use crate::session::{default_cache_dir, inspect_git_fast};
use serde_json::{Value, json};
use std::collections::{BTreeSet, HashSet};
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::UNIX_EPOCH;

pub fn run_stop_check(explicit_agent: Option<Agent>) -> i32 {
    let payload = read_stdin_json();
    let agent = crate::adapter::detect_agent(explicit_agent, &payload);

    if agent == Agent::Antigravity
        && let Some(reason) = payload.get("terminationReason").and_then(Value::as_str)
        && !reason.is_empty()
        && reason != "NO_TOOL_CALL"
    {
        return emit_stop(agent, None);
    }

    let session_id = payload
        .get("session_id")
        .or_else(|| payload.get("conversationId"))
        .or_else(|| payload.get("sessionID"))
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .unwrap_or("none");

    let active = payload
        .get("stop_hook_active")
        .or_else(|| payload.get("continuationActive"))
        .and_then(Value::as_bool)
        .unwrap_or(false);

    let cwd = payload
        .get("cwd")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .map(PathBuf::from)
        .or_else(|| {
            payload
                .get("workspacePaths")
                .and_then(Value::as_array)
                .and_then(|a| a.first())
                .and_then(Value::as_str)
                .map(PathBuf::from)
        })
        .or_else(|| std::env::current_dir().ok())
        .unwrap_or_else(|| PathBuf::from("."));

    let (repo_root, head_ref, _) = inspect_git_fast(&cwd);
    if head_ref == "none" {
        return emit_stop(agent, None);
    }

    let cache_dir = default_cache_dir().join("stop");
    let _ = fs::create_dir_all(&cache_dir);

    let repo_key = fnv1a_hex(repo_root.to_string_lossy().as_bytes());
    let session_key = fnv1a_hex(session_id.as_bytes());
    let blocks_file = cache_dir.join(format!("{session_key}.blocks"));

    if !active {
        let _ = fs::remove_file(&blocks_file);
    }
    let blocks: u32 = fs::read_to_string(&blocks_file)
        .ok()
        .and_then(|s| s.trim().parse().ok())
        .unwrap_or(0);
    if blocks >= 2 {
        return emit_stop(agent, None);
    }

    let (changed_files, untracked_set) = list_changed_files(&repo_root);
    if changed_files.is_empty() {
        return emit_stop(agent, None);
    }

    let state_file = cache_dir.join(format!("{repo_key}.state"));
    let current_state = compute_state_fingerprint(&repo_root, &changed_files);
    if fs::read_to_string(&state_file)
        .map(|s| s.trim() == current_state)
        .unwrap_or(false)
    {
        return emit_stop(agent, None);
    }

    let mut py = Vec::new();
    let mut js = Vec::new();
    let mut go = Vec::new();
    let mut rs = Vec::new();
    for f in &changed_files {
        match Path::new(f).extension().and_then(|e| e.to_str()) {
            Some("py" | "pyi") => py.push(f.clone()),
            Some("ts" | "tsx" | "mts" | "cts" | "js" | "jsx" | "mjs" | "cjs") => js.push(f.clone()),
            Some("go") => go.push(f.clone()),
            Some("rs") => rs.push(f.clone()),
            _ => {}
        }
    }

    let mut sections = Vec::new();

    if !py.is_empty()
        && (repo_root.join("ruff.toml").exists()
            || repo_root.join(".ruff.toml").exists()
            || file_contains(&repo_root.join("pyproject.toml"), "[tool.ruff"))
        && let Some(ruff) = resolve_bin(&repo_root, "ruff")
    {
        let _ = Command::new(&ruff)
            .args(["format", "-q", "--"])
            .args(&py)
            .current_dir(&repo_root)
            .output();
        if let Ok(out) = Command::new(&ruff)
            .args(["check", "--fix", "-q", "--output-format", "concise", "--"])
            .args(&py)
            .current_dir(&repo_root)
            .output()
        {
            push_section(&mut sections, "ruff", &combined_output(&out));
        }
    }

    if !js.is_empty() {
        if (repo_root.join("biome.json").exists() || repo_root.join("biome.jsonc").exists())
            && let Some(biome) = resolve_bin(&repo_root, "biome")
        {
            if let Ok(out) = Command::new(&biome)
                .args([
                    "check",
                    "--write",
                    "--diagnostic-level=error",
                    "--reporter=github",
                ])
                .args(&js)
                .current_dir(&repo_root)
                .output()
            {
                let raw = combined_output(&out);
                let filtered: Vec<&str> = raw.lines().filter(|l| l.starts_with("::")).collect();
                push_section(&mut sections, "biome", &filtered.join("\n"));
            }
        } else {
            if (has_file_prefix(&repo_root, ".prettierrc")
                || has_file_prefix(&repo_root, "prettier.config.")
                || file_contains(&repo_root.join("package.json"), "\"prettier\""))
                && let Some(prettier) = resolve_bin(&repo_root, "prettier")
            {
                let _ = Command::new(&prettier)
                    .args(["--write", "--ignore-unknown", "--log-level", "silent"])
                    .args(&js)
                    .current_dir(&repo_root)
                    .output();
            }
            if (has_file_prefix(&repo_root, "eslint.config.")
                || has_file_prefix(&repo_root, ".eslintrc")
                || file_contains(&repo_root.join("package.json"), "\"eslintConfig\""))
                && let Some(eslint) = resolve_bin(&repo_root, "eslint")
                && let Ok(out) = Command::new(&eslint)
                    .args(["--fix", "--quiet"])
                    .args(&js)
                    .current_dir(&repo_root)
                    .output()
            {
                push_section(&mut sections, "eslint", &combined_output(&out));
            }
        }
    }

    if !go.is_empty()
        && repo_root.join("go.mod").exists()
        && let Some(go_bin) = resolve_bin(&repo_root, "go")
    {
        if let Some(gofmt) = resolve_bin(&repo_root, "gofmt") {
            let _ = Command::new(&gofmt)
                .arg("-w")
                .args(&go)
                .current_dir(&repo_root)
                .output();
        }
        let pkgs: BTreeSet<String> = go
            .iter()
            .map(|f| {
                let dir = Path::new(f)
                    .parent()
                    .and_then(|p| p.to_str())
                    .filter(|s| !s.is_empty())
                    .unwrap_or(".");
                format!("./{dir}")
            })
            .collect();
        if let Ok(out) = Command::new(&go_bin)
            .arg("vet")
            .args(&pkgs)
            .current_dir(&repo_root)
            .output()
        {
            let raw = combined_output(&out);
            let filtered: Vec<&str> = raw.lines().filter(|l| !l.starts_with('#')).collect();
            push_section(&mut sections, "go vet", &filtered.join("\n"));
        }
    }

    if !rs.is_empty()
        && repo_root.join("Cargo.toml").exists()
        && let Some(cargo) = resolve_bin(&repo_root, "cargo")
    {
        let _ = Command::new(&cargo)
            .arg("fmt")
            .current_dir(&repo_root)
            .output();
    }

    let mut code_files = Vec::new();
    code_files.extend(py);
    code_files.extend(js);
    code_files.extend(go);
    code_files.extend(rs);

    if !code_files.is_empty() {
        let seen_file = cache_dir.join(format!("{repo_key}.supp"));
        let new_supps = find_new_suppressions(&repo_root, &code_files, &untracked_set, &seen_file);
        if !new_supps.is_empty() {
            push_section(&mut sections, "new error suppressions", &new_supps.join("\n"));
        }
    }

    let post_state = compute_state_fingerprint(&repo_root, &changed_files);
    let _ = fs::write(&state_file, post_state);

    if sections.is_empty() {
        return emit_stop(agent, None);
    }

    let mut report = sections.join("\n");
    let lines: Vec<&str> = report.lines().collect();
    if lines.len() > 80 {
        report = format!(
            "{}\n... ({} more lines cut)",
            lines[..80].join("\n"),
            lines.len() - 80
        );
    }

    let _ = fs::write(&blocks_file, (blocks + 1).to_string());
    let reason = format!(
        "Stop-hook check: formatters and lint auto-fixes were already applied. These issues remain in files changed in this repo:\n\n{report}\n\nFix the ones your changes caused. Don't silence them with suppression comments (type: ignore, noqa, eslint-disable, @ts-ignore, nolint, ...); if one is truly needed, keep it and tell the user why. If an issue was already there and is unrelated to your task, say so briefly instead of fixing it."
    );
    emit_stop(agent, Some(&reason))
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

fn list_changed_files(repo_root: &Path) -> (Vec<String>, HashSet<String>) {
    let Ok(out) = Command::new("git")
        .args(["status", "--porcelain=v1", "-z", "--untracked-files=normal"])
        .current_dir(repo_root)
        .output()
    else {
        return (Vec::new(), HashSet::new());
    };
    if !out.status.success() {
        return (Vec::new(), HashSet::new());
    }

    let mut files = Vec::new();
    let mut untracked = HashSet::new();
    let mut entries = out.stdout.split(|&b| b == 0).peekable();

    while let Some(raw) = entries.next() {
        if raw.len() < 4 {
            continue;
        }
        let x = raw[0] as char;
        let y = raw[1] as char;
        let path_bytes = &raw[3..];
        if matches!(x, 'R' | 'C') {
            let _ = entries.next();
        }
        if x == 'D' || y == 'D' {
            continue;
        }
        let path = String::from_utf8_lossy(path_bytes).into_owned();
        if path.starts_with(".claude/") || path == ".claude" {
            continue;
        }
        if x == '?' && y == '?' {
            untracked.insert(path.clone());
        }
        files.push(path);
    }

    files.sort();
    files.dedup();
    (files, untracked)
}

fn compute_state_fingerprint(repo_root: &Path, files: &[String]) -> String {
    let mut h: u64 = 0xcbf29ce484222325;
    for f in files {
        fnv1a_update(&mut h, f.as_bytes());
        fnv1a_update(&mut h, b"\0");
        if let Ok(meta) = fs::metadata(repo_root.join(f)) {
            fnv1a_update(&mut h, &meta.len().to_le_bytes());
            if let Ok(mtime) = meta.modified()
                && let Ok(dur) = mtime.duration_since(UNIX_EPOCH)
            {
                fnv1a_update(&mut h, &dur.as_nanos().to_le_bytes());
            }
        }
    }
    format!("{h:016x}")
}

fn find_new_suppressions(
    repo_root: &Path,
    code_files: &[String],
    untracked: &HashSet<String>,
    seen_file: &Path,
) -> Vec<String> {
    let seen: HashSet<String> = fs::read_to_string(seen_file)
        .unwrap_or_default()
        .lines()
        .map(ToOwned::to_owned)
        .collect();

    let mut candidates = Vec::new();

    let tracked: Vec<&String> = code_files.iter().filter(|f| !untracked.contains(*f)).collect();
    if !tracked.is_empty() {
        let has_head = Command::new("git")
            .args(["rev-parse", "-q", "--verify", "HEAD"])
            .current_dir(repo_root)
            .output()
            .map(|o| o.status.success())
            .unwrap_or(false);

        let mut cmd = Command::new("git");
        cmd.args(["diff", "-U0"]);
        if has_head {
            cmd.arg("HEAD");
        }
        cmd.arg("--").args(&tracked).current_dir(repo_root);

        if let Ok(out) = cmd.output() {
            let text = String::from_utf8_lossy(&out.stdout);
            let mut cur_file = String::new();
            for line in text.lines() {
                if let Some(rest) = line.strip_prefix("+++ b/") {
                    cur_file = rest.to_string();
                } else if let Some(added) = line.strip_prefix('+')
                    && !added.starts_with("++")
                    && has_suppression(added)
                {
                    candidates.push(format!("{cur_file}: {added}"));
                }
            }
        }
    }

    for f in code_files {
        if !untracked.contains(f) {
            continue;
        }
        if let Ok(content) = fs::read_to_string(repo_root.join(f)) {
            for line in content.lines() {
                if has_suppression(line) {
                    candidates.push(format!("{f}: {line}"));
                }
            }
        }
    }

    let mut fresh = Vec::new();
    let mut newly_seen = HashSet::new();
    for item in candidates {
        if !seen.contains(&item) && newly_seen.insert(item.clone()) {
            fresh.push(item);
        }
    }

    if !fresh.is_empty()
        && let Ok(mut f) = OpenOptions::new().create(true).append(true).open(seen_file)
    {
        for item in &fresh {
            let _ = writeln!(f, "{item}");
        }
    }
    fresh
}

pub fn has_suppression(line: &str) -> bool {
    const LITERALS: &[&str] = &[
        "noqa",
        "eslint-disable",
        "@ts-ignore",
        "@ts-nocheck",
        "@ts-expect-error",
        "biome-ignore",
        "#[allow(",
        "#![allow(",
        "nolint",
        "nosec",
    ];
    if LITERALS.iter().any(|p| line.contains(p)) {
        return true;
    }
    for prefix in ["type:", "ty:", "pyright:"] {
        if let Some(idx) = line.find(prefix)
            && line[idx + prefix.len()..]
                .trim_start_matches(' ')
                .starts_with("ignore")
        {
            return true;
        }
    }
    false
}

fn resolve_bin(repo_root: &Path, name: &str) -> Option<PathBuf> {
    for rel in [".venv/bin", "node_modules/.bin"] {
        let candidate = repo_root.join(rel).join(name);
        if candidate.is_file() {
            return Some(candidate);
        }
    }
    let path_var = std::env::var_os("PATH")?;
    for dir in std::env::split_paths(&path_var) {
        let candidate = dir.join(name);
        if candidate.is_file() {
            return Some(candidate);
        }
    }
    None
}

fn has_file_prefix(dir: &Path, prefix: &str) -> bool {
    fs::read_dir(dir)
        .ok()
        .map(|entries| {
            entries.flatten().any(|e| {
                e.file_name()
                    .to_str()
                    .map(|n| n.starts_with(prefix))
                    .unwrap_or(false)
            })
        })
        .unwrap_or(false)
}

fn file_contains(path: &Path, needle: &str) -> bool {
    fs::read_to_string(path)
        .map(|s| s.contains(needle))
        .unwrap_or(false)
}

fn combined_output(out: &std::process::Output) -> String {
    let mut s = String::from_utf8_lossy(&out.stdout).into_owned();
    let err = String::from_utf8_lossy(&out.stderr);
    if !err.is_empty() {
        if !s.is_empty() && !s.ends_with('\n') {
            s.push('\n');
        }
        s.push_str(&err);
    }
    s.trim().to_string()
}

fn push_section(sections: &mut Vec<String>, title: &str, body: &str) {
    let trimmed = body.trim();
    if !trimmed.is_empty() {
        sections.push(format!("## {title}\n{trimmed}"));
    }
}

fn fnv1a_update(h: &mut u64, bytes: &[u8]) {
    for &b in bytes {
        *h ^= b as u64;
        *h = h.wrapping_mul(0x100000001b3);
    }
}

fn fnv1a_hex(bytes: &[u8]) -> String {
    let mut h: u64 = 0xcbf29ce484222325;
    fnv1a_update(&mut h, bytes);
    format!("{h:016x}")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detects_error_suppression_comments() {
        for hit in [
            "x = foo()  # type: ignore[arg-type]",
            "x = foo()  # type:ignore",
            "x = foo()  # pyright: ignore",
            "x = foo()  # noqa: E501",
            "// eslint-disable-next-line",
            "// @ts-expect-error legacy",
            "#[allow(dead_code)]",
            "#![allow(unused)]",
            "//nolint:errcheck",
        ] {
            assert!(has_suppression(hit), "expected suppression hit: {hit}");
        }
        for clean in [
            "let allow_list = vec![1, 2];",
            "const typeName = 'ignore_case';",
            "fn handle_error() -> Result<()> { Ok(()) }",
        ] {
            assert!(!has_suppression(clean), "unexpected false positive: {clean}");
        }
    }
}
