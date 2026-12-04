use crate::adapter::{Agent, HookEvent, emit_session_start};
use crate::safety::UserRules;
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{SystemTime, UNIX_EPOCH};

#[derive(Debug, Serialize, Deserialize)]
struct SessionCacheEntry {
    created_at: u64,
    fingerprint: String,
    summary: String,
}

pub fn run_session_start(
    agent: Agent,
    event: &HookEvent,
    rules: &UserRules,
    worker_mode: bool,
    cache_dir_override: Option<&Path>,
) -> i32 {
    // Skip non-essential session-start hints in headless worker/subagent lanes
    if worker_mode
        || std::env::var("AGENT_HOOK_WORKER")
            .map(|v| v == "1" || v.eq_ignore_ascii_case("true"))
            .unwrap_or(false)
    {
        return emit_session_start(agent, None);
    }

    let cwd = event
        .cwd
        .as_deref()
        .map(PathBuf::from)
        .or_else(|| std::env::current_dir().ok())
        .unwrap_or_else(|| PathBuf::from("."));

    let ttl = rules.session_cache_ttl_secs.unwrap_or(120);
    let now = unix_now();
    let (repo_root, head_ref, index_mtime) = inspect_git_fast(&cwd);
    let fingerprint = format!("{head_ref}|{index_mtime}");

    let cache_dir = cache_dir_override
        .map(PathBuf::from)
        .unwrap_or_else(default_cache_dir);
    let key = fnv1a_hex(repo_root.to_string_lossy().as_bytes());
    let cache_file = cache_dir.join(format!("session-{key}.json"));

    // Fast path: cache hit
    if let Ok(raw) = fs::read_to_string(&cache_file)
        && let Ok(entry) = serde_json::from_str::<SessionCacheEntry>(&raw)
        && entry.fingerprint == fingerprint
        && now.saturating_sub(entry.created_at) <= ttl
    {
        return emit_session_start(agent, Some(&entry.summary));
    }

    // Cache miss: build compact summary
    let mut parts = Vec::new();
    if let Some(branch) = head_ref.strip_prefix("ref: refs/heads/") {
        parts.push(format!("branch={branch}"));
    } else if !head_ref.is_empty() && head_ref != "none" {
        let short = &head_ref[..head_ref.len().min(10)];
        parts.push(format!("head={short}"));
    }

    // Detect project stack purely via fs::metadata (microseconds, no subprocesses)
    let mut markers = Vec::new();
    for (file, label) in [
        ("Cargo.toml", "rust"),
        ("package.json", "node"),
        ("pyproject.toml", "python"),
        ("go.mod", "go"),
        ("Makefile", "make"),
    ] {
        if repo_root.join(file).exists() {
            markers.push(label);
        }
    }
    if !markers.is_empty() {
        parts.push(format!("stack={}", markers.join(",")));
    }

    // Optional user-configured extra check (e.g., short status probe), cached under TTL
    if let Some(cmd) = rules
        .session_start_command
        .as_deref()
        .filter(|s| !s.is_empty())
        && let Ok(out) = Command::new("/bin/sh")
            .arg("-c")
            .arg(cmd)
            .current_dir(&repo_root)
            .output()
        && out.status.success()
    {
        let extra = String::from_utf8_lossy(&out.stdout).trim().to_string();
        if !extra.is_empty() {
            parts.push(extra);
        }
    }

    let summary = if parts.is_empty() {
        String::new()
    } else {
        format!("[workspace] {}", parts.join(" | "))
    };

    // Write cache atomically (.tmp -> rename)
    if fs::create_dir_all(&cache_dir).is_ok() {
        let entry = SessionCacheEntry {
            created_at: now,
            fingerprint,
            summary: summary.clone(),
        };
        if let Ok(encoded) = serde_json::to_string(&entry) {
            let tmp = cache_dir.join(format!("session-{key}.{}.tmp", std::process::id()));
            if fs::write(&tmp, encoded).is_ok() {
                let _ = fs::rename(&tmp, &cache_file);
            }
        }
    }

    let msg = if summary.is_empty() {
        None
    } else {
        Some(summary.as_str())
    };
    emit_session_start(agent, msg)
}

/// Pure filesystem git inspection (zero subprocess forks).
/// Handles both normal `.git/` directories and linked git worktree `.git` pointer files.
pub(crate) fn inspect_git_fast(start: &Path) -> (PathBuf, String, u64) {
    let mut dir = start.to_path_buf();
    loop {
        let dot_git = dir.join(".git");
        if dot_git.exists() {
            let git_dir = resolve_git_dir(&dot_git).unwrap_or(dot_git);
            let head = fs::read_to_string(git_dir.join("HEAD"))
                .unwrap_or_default()
                .trim()
                .to_string();
            let index_mtime = fs::metadata(git_dir.join("index"))
                .and_then(|m| m.modified())
                .ok()
                .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
                .map(|d| d.as_secs())
                .unwrap_or(0);
            return (dir, head, index_mtime);
        }
        if !dir.pop() {
            return (start.to_path_buf(), "none".into(), 0);
        }
    }
}

fn resolve_git_dir(dot_git: &Path) -> Option<PathBuf> {
    if dot_git.is_dir() {
        return Some(dot_git.to_path_buf());
    }
    let content = fs::read_to_string(dot_git).ok()?;
    let rel = content.trim().strip_prefix("gitdir:")?.trim();
    let p = PathBuf::from(rel);
    if p.is_absolute() {
        Some(p)
    } else {
        Some(dot_git.parent()?.join(p))
    }
}

pub fn default_cache_dir() -> PathBuf {
    if let Ok(xdg) = std::env::var("XDG_CACHE_HOME")
        && !xdg.is_empty()
    {
        return PathBuf::from(xdg).join("agent-hook");
    }
    if let Some(home) = std::env::var_os("HOME") {
        return PathBuf::from(home).join(".cache").join("agent-hook");
    }
    std::env::temp_dir().join("agent-hook-cache")
}

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn fnv1a_hex(bytes: &[u8]) -> String {
    let mut h: u64 = 0xcbf29ce484222325;
    for &b in bytes {
        h ^= b as u64;
        h = h.wrapping_mul(0x100000001b3);
    }
    format!("{h:016x}")
}
