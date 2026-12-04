use crate::adapter::{Agent, read_stdin_json};
use crate::safety::UserRules;
use crate::session::{
    append_private_file, default_cache_dir, ensure_private_dir, inspect_git_fast,
    is_private_owned_file, write_private_file_atomic,
};
use crate::shell::{fnv1a_hex, fnv1a_update};
use serde_json::{Value, json};
use std::collections::{BTreeSet, HashSet};
use std::fs::{self, OpenOptions, Permissions};
use std::io::{Read, Write};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{SystemTime, UNIX_EPOCH};

pub fn run_stop_check(explicit_agent: Option<Agent>, rules: &UserRules) -> i32 {
    let payload = read_stdin_json();
    let agent = crate::adapter::detect_agent(explicit_agent, &payload);

    if agent == Agent::Antigravity
        && let Some(reason) = payload.get("terminationReason").and_then(Value::as_str)
        && !reason.is_empty()
        && reason != "NO_TOOL_CALL"
    {
        return emit_stop(agent, None);
    }

    let active = payload
        .get("stop_hook_active")
        .or_else(|| payload.get("stopHookActive"))
        .or_else(|| payload.get("continuationActive"))
        .and_then(Value::as_bool)
        .unwrap_or(false);

    if active {
        return emit_stop(agent, None);
    }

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

    // Never run git subprocesses or repo-local tooling inside untrusted repositories.
    if !rules.is_trusted_repo(&repo_root) {
        return emit_stop(agent, None);
    }

    let base_cache_dir = default_cache_dir();
    let cache_dir = base_cache_dir.join("stop");
    let cache_trusted = ensure_private_dir(&base_cache_dir) && ensure_private_dir(&cache_dir);
    let repo_key = fnv1a_hex(repo_root.to_string_lossy().as_bytes());

    let (changed_files, untracked_set) = list_changed_files(&repo_root);
    if changed_files.is_empty() {
        return emit_stop(agent, None);
    }

    let state_file = cache_dir.join(format!("{repo_key}.state"));
    let current_state = compute_state_fingerprint(&repo_root, &changed_files);
    if cache_trusted
        && is_private_owned_file(&state_file)
        && fs::read_to_string(&state_file)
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
        && let Some(ruff) = resolve_bin(&repo_root, "ruff", true)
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
            && !out.status.success()
        {
            push_section(&mut sections, "ruff", &combined_output(&out));
        }
    }

    if !js.is_empty() {
        if (repo_root.join("biome.json").exists() || repo_root.join("biome.jsonc").exists())
            && let Some(biome) = resolve_bin(&repo_root, "biome", true)
        {
            if let Ok(out) = Command::new(&biome)
                .args([
                    "check",
                    "--write",
                    "--diagnostic-level=error",
                    "--reporter=github",
                    "--",
                ])
                .args(&js)
                .current_dir(&repo_root)
                .output()
                && !out.status.success()
            {
                let raw = combined_output(&out);
                let filtered: Vec<&str> = raw.lines().filter(|l| l.starts_with("::")).collect();
                let body = if filtered.is_empty() {
                    raw
                } else {
                    filtered.join("\n")
                };
                push_section(&mut sections, "biome", &body);
            }
        } else {
            if (has_file_prefix(&repo_root, ".prettierrc")
                || has_file_prefix(&repo_root, "prettier.config.")
                || file_contains(&repo_root.join("package.json"), "\"prettier\""))
                && let Some(prettier) = resolve_bin(&repo_root, "prettier", true)
            {
                let _ = Command::new(&prettier)
                    .args(["--write", "--ignore-unknown", "--log-level", "silent", "--"])
                    .args(&js)
                    .current_dir(&repo_root)
                    .output();
            }
            if (has_file_prefix(&repo_root, "eslint.config.")
                || has_file_prefix(&repo_root, ".eslintrc")
                || file_contains(&repo_root.join("package.json"), "\"eslintConfig\""))
                && let Some(eslint) = resolve_bin(&repo_root, "eslint", true)
                && let Ok(out) = Command::new(&eslint)
                    .args(["--fix", "--quiet", "--"])
                    .args(&js)
                    .current_dir(&repo_root)
                    .output()
                && !out.status.success()
            {
                push_section(&mut sections, "eslint", &combined_output(&out));
            }
        }
    }

    if !go.is_empty()
        && repo_root.join("go.mod").exists()
        && let Some(go_bin) = resolve_bin(&repo_root, "go", false)
    {
        if let Some(gofmt) = resolve_bin(&repo_root, "gofmt", false) {
            let _ = Command::new(&gofmt)
                .args(["-w", "--"])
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
            && !out.status.success()
        {
            let raw = combined_output(&out);
            let filtered: Vec<&str> = raw.lines().filter(|l| !l.starts_with('#')).collect();
            push_section(&mut sections, "go vet", &filtered.join("\n"));
        }
    }

    let mut cacheable = true;

    if !rs.is_empty() {
        let cargo_rs: Vec<&String> = rs
            .iter()
            .filter(|f| has_cargo_manifest_for_file(&repo_root, Path::new(f)))
            .collect();
        if !cargo_rs.is_empty()
            && let Some(rustfmt) = resolve_bin(&repo_root, "rustfmt", false)
        {
            let mut rustfmt_errors = Vec::new();
            for f in cargo_rs {
                let full_path = repo_root.join(f);
                let Ok(meta_before) = fs::symlink_metadata(&full_path) else {
                    continue;
                };
                if meta_before.file_type().is_symlink() || !meta_before.file_type().is_file() {
                    continue;
                }
                let Ok(orig) = fs::read(&full_path) else {
                    cacheable = false;
                    continue;
                };
                let ed = detect_cargo_edition_for_file(&repo_root, Path::new(f));
                let mut cmd = Command::new(&rustfmt);
                if let Some(edition) = ed {
                    cmd.args(["--edition", &edition]);
                }
                let run_dir = full_path.parent().unwrap_or(&repo_root);
                let mut child = match cmd
                    .current_dir(run_dir)
                    .stdin(Stdio::piped())
                    .stdout(Stdio::piped())
                    .stderr(Stdio::piped())
                    .spawn()
                {
                    Ok(c) => c,
                    Err(e) => {
                        rustfmt_errors.push(format!("{f}: failed to launch rustfmt: {e}"));
                        cacheable = false;
                        continue;
                    }
                };
                if let Some(mut stdin) = child.stdin.take() {
                    let _ = stdin.write_all(&orig);
                }
                let out = match child.wait_with_output() {
                    Ok(o) => o,
                    Err(e) => {
                        rustfmt_errors.push(format!("{f}: rustfmt wait failed: {e}"));
                        cacheable = false;
                        continue;
                    }
                };
                if out.status.success() {
                    let unchanged = OpenOptions::new()
                        .read(true)
                        .custom_flags(libc::O_NOFOLLOW)
                        .open(&full_path)
                        .ok()
                        .and_then(|mut file| {
                            let same_inode = file
                                .metadata()
                                .map(|m| m.ino() == meta_before.ino() && m.file_type().is_file())
                                .unwrap_or(false);
                            if !same_inode {
                                return None;
                            }
                            let mut current = Vec::new();
                            file.read_to_end(&mut current).ok()?;
                            Some(current == orig)
                        })
                        .unwrap_or(false);

                    if !unchanged {
                        cacheable = false;
                    } else if out.stdout != orig {
                        let parent = full_path.parent().unwrap_or(&repo_root);
                        let nanos = SystemTime::now()
                            .duration_since(UNIX_EPOCH)
                            .map(|d| d.as_nanos())
                            .unwrap_or(0);
                        let tmp_path = parent.join(format!(
                            ".agent-hook-fmt-{}-{nanos}.tmp",
                            std::process::id()
                        ));
                        let mode = meta_before.mode() & 0o777;
                        let staged = OpenOptions::new()
                            .write(true)
                            .create_new(true)
                            .mode(mode)
                            .custom_flags(libc::O_NOFOLLOW)
                            .open(&tmp_path)
                            .and_then(|mut tmp_file| {
                                tmp_file.write_all(&out.stdout)?;
                                tmp_file.set_permissions(Permissions::from_mode(mode))?;
                                tmp_file.flush()
                            });
                        match staged {
                            Ok(()) => {
                                let still_unchanged = OpenOptions::new()
                                    .read(true)
                                    .custom_flags(libc::O_NOFOLLOW)
                                    .open(&full_path)
                                    .ok()
                                    .and_then(|mut file| {
                                        let same_inode = file
                                            .metadata()
                                            .map(|m| {
                                                m.ino() == meta_before.ino()
                                                    && m.file_type().is_file()
                                            })
                                            .unwrap_or(false);
                                        if !same_inode {
                                            return None;
                                        }
                                        let mut current = Vec::new();
                                        file.read_to_end(&mut current).ok()?;
                                        Some(current == orig)
                                    })
                                    .unwrap_or(false);
                                if still_unchanged {
                                    if let Err(e) = fs::rename(&tmp_path, &full_path) {
                                        let _ = fs::remove_file(&tmp_path);
                                        rustfmt_errors.push(format!(
                                            "{f}: failed to save formatted file: {e}"
                                        ));
                                        cacheable = false;
                                    }
                                } else {
                                    let _ = fs::remove_file(&tmp_path);
                                    cacheable = false;
                                }
                            }
                            Err(e) => {
                                let _ = fs::remove_file(&tmp_path);
                                rustfmt_errors
                                    .push(format!("{f}: failed to write formatted output: {e}"));
                                cacheable = false;
                            }
                        }
                    }
                } else {
                    let msg = combined_output(&out).replace("<stdin>", f);
                    rustfmt_errors.push(if msg.is_empty() {
                        format!("{f}: rustfmt failed")
                    } else {
                        msg
                    });
                }
            }
            if !rustfmt_errors.is_empty() {
                push_section(&mut sections, "rustfmt", &rustfmt_errors.join("\n"));
            }
        }
    }

    let mut code_files = Vec::new();
    code_files.extend(py);
    code_files.extend(js);
    code_files.extend(go);
    code_files.extend(rs);

    if !code_files.is_empty() {
        let seen_file = cache_trusted.then(|| cache_dir.join(format!("{repo_key}.supp")));
        let new_supps = find_new_suppressions(
            &repo_root,
            &code_files,
            &untracked_set,
            seen_file.as_deref(),
        );
        if !new_supps.is_empty() {
            push_section(
                &mut sections,
                "new error suppressions",
                &new_supps.join("\n"),
            );
        }
    }

    if cache_trusted && sections.is_empty() && cacheable {
        let post_state = compute_state_fingerprint(&repo_root, &changed_files);
        let _ = write_private_file_atomic(&cache_dir, &state_file, post_state.as_bytes());
    }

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

fn has_cargo_manifest_for_file(repo_root: &Path, rel_file: &Path) -> bool {
    let mut dir = repo_root.join(rel_file);
    dir.pop();
    loop {
        if dir.join("Cargo.toml").is_file() {
            return true;
        }
        if dir == repo_root || !dir.pop() {
            break;
        }
    }
    repo_root.join("Cargo.toml").is_file()
}

fn detect_cargo_edition_for_file(repo_root: &Path, rel_file: &Path) -> Option<String> {
    let mut dir = repo_root.join(rel_file);
    dir.pop();
    loop {
        let candidate = dir.join("Cargo.toml");
        if candidate.is_file()
            && let Some(ed) = parse_cargo_edition(&candidate)
        {
            return Some(ed);
        }
        if dir == repo_root || !dir.pop() {
            break;
        }
    }
    parse_cargo_edition(&repo_root.join("Cargo.toml"))
}

fn parse_cargo_edition(cargo_toml: &Path) -> Option<String> {
    let raw = fs::read_to_string(cargo_toml).ok()?;
    for line in raw.lines() {
        let no_comment = line.split('#').next().unwrap_or("").trim();
        let Some((key, val)) = no_comment.split_once('=') else {
            continue;
        };
        if key.trim() != "edition" {
            continue;
        }
        let unquoted = val.trim().trim_matches('"').trim_matches('\'');
        if matches!(unquoted, "2015" | "2018" | "2021" | "2024") {
            return Some(unquoted.to_string());
        }
    }
    None
}

fn list_changed_files(repo_root: &Path) -> (Vec<String>, HashSet<String>) {
    let Ok(out) = Command::new("git")
        .args([
            "-c",
            "core.fsmonitor=false",
            "-c",
            "core.quotePath=false",
            "status",
            "--porcelain=v1",
            "-z",
            "--untracked-files=all",
        ])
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
    seen_file: Option<&Path>,
) -> Vec<String> {
    let seen: HashSet<String> = seen_file
        .filter(|p| is_private_owned_file(p))
        .and_then(|p| fs::read_to_string(p).ok())
        .unwrap_or_default()
        .lines()
        .map(ToOwned::to_owned)
        .collect();

    let mut candidates = Vec::new();

    let has_head = Command::new("git")
        .args([
            "-c",
            "core.fsmonitor=false",
            "rev-parse",
            "-q",
            "--verify",
            "HEAD",
        ])
        .current_dir(repo_root)
        .output()
        .map(|o| o.status.success())
        .unwrap_or(false);

    if has_head {
        let tracked: Vec<&String> = code_files
            .iter()
            .filter(|f| !untracked.contains(*f))
            .collect();
        if !tracked.is_empty()
            && let Ok(out) = Command::new("git")
                .args([
                    "-c",
                    "core.fsmonitor=false",
                    "-c",
                    "core.quotePath=false",
                    "-c",
                    "diff.noprefix=false",
                    "-c",
                    "diff.mnemonicPrefix=false",
                    "diff",
                    "--no-ext-diff",
                    "--no-textconv",
                    "-U0",
                    "HEAD",
                    "--",
                ])
                .args(&tracked)
                .current_dir(repo_root)
                .output()
        {
            let text = String::from_utf8_lossy(&out.stdout);
            let mut cur_file = String::new();
            for line in text.lines() {
                if let Some(rest) = line.strip_prefix("+++ b/") {
                    cur_file = rest.trim_end_matches('\t').to_string();
                } else if let Some(added) = line.strip_prefix('+')
                    && !added.starts_with("++")
                    && has_suppression(&cur_file, added)
                {
                    candidates.push(format!("{cur_file}: {added}"));
                }
            }
        }
    }

    for f in code_files {
        if has_head && !untracked.contains(f) {
            continue;
        }
        if let Ok(content) = fs::read_to_string(repo_root.join(f)) {
            for line in content.lines() {
                if has_suppression(f, line) {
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
        && let Some(sf) = seen_file
    {
        let refs: Vec<&str> = fresh.iter().map(String::as_str).collect();
        let _ = append_private_file(sf, &refs);
    }
    fresh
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

fn resolve_bin(repo_root: &Path, name: &str, allow_repo_local: bool) -> Option<PathBuf> {
    if allow_repo_local {
        for rel in [".venv/bin", "node_modules/.bin"] {
            let candidate = repo_root.join(rel).join(name);
            if candidate.is_file() {
                return Some(candidate);
            }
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

    #[test]
    fn parses_cargo_edition_with_comments_and_other_edition_keys() {
        let dir = std::env::temp_dir().join(format!("agent-hook-ed-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let toml = dir.join("Cargo.toml");
        fs::write(
            &toml,
            "[package]\n# edition-notes\nedition-notes = \"foo\"\nedition = \"2024\" # latest\n",
        )
        .unwrap();
        assert_eq!(parse_cargo_edition(&toml), Some("2024".into()));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn detects_nested_cargo_manifest_without_root_manifest() {
        let dir = std::env::temp_dir().join(format!("agent-hook-nested-rs-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(dir.join("services/api/src")).unwrap();
        fs::create_dir_all(dir.join("misc")).unwrap();
        fs::write(
            dir.join("services/api/Cargo.toml"),
            "[package]\nname = \"api\"\nedition = \"2024\"\n",
        )
        .unwrap();
        fs::write(dir.join("services/api/src/main.rs"), "fn main() {}\n").unwrap();
        fs::write(dir.join("misc/stray.rs"), "fn stray() {}\n").unwrap();

        assert!(has_cargo_manifest_for_file(
            &dir,
            Path::new("services/api/src/main.rs")
        ));
        assert_eq!(
            detect_cargo_edition_for_file(&dir, Path::new("services/api/src/main.rs")),
            Some("2024".into())
        );
        assert!(!has_cargo_manifest_for_file(
            &dir,
            Path::new("misc/stray.rs")
        ));
        let _ = fs::remove_dir_all(&dir);
    }
}
