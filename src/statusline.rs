use crate::adapter::read_stdin_json;
use crate::workspace::{abbreviate_oid, inspect_git_fast};
use serde_json::Value;
use std::path::Path;

pub fn run_statusline() -> i32 {
    let payload = read_stdin_json();
    let home = std::env::var("HOME").ok();
    let fallback_cwd = std::env::current_dir()
        .ok()
        .map(|p| p.to_string_lossy().into_owned())
        .unwrap_or_else(|| ".".to_string());

    let line = format_statusline(&payload, home.as_deref(), &fallback_cwd);
    println!("{line}");
    0
}

fn format_statusline(payload: &Value, home: Option<&str>, fallback_cwd: &str) -> String {
    let cwd = payload
        .pointer("/workspace/current_dir")
        .or_else(|| payload.get("cwd"))
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .unwrap_or(fallback_cwd);

    let model = payload
        .pointer("/model/display_name")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty());

    let used = payload
        .pointer("/context_window/used_percentage")
        .and_then(|v| {
            v.as_f64()
                .or_else(|| v.as_str().and_then(|s| s.parse::<f64>().ok()))
        });

    let dir = shorten_dir(cwd, home);
    let (_, head_ref, _) = inspect_git_fast(Path::new(cwd));
    let branch = format_branch(&head_ref);

    let mut out = format!("\x1b[1;37m{dir}\x1b[0m");
    if let Some(b) = branch {
        out.push_str(&format!(" \x1b[0;37m on {b}\x1b[0m"));
    }
    if let Some(m) = model {
        out.push_str(&format!(" \x1b[0;90m| {m}\x1b[0m"));
    }
    if let Some(u) = used {
        out.push_str(&format!(" \x1b[0;90m| ctx {u:.0}%\x1b[0m"));
    }
    out
}

fn trim_trailing_slash(p: &str) -> &str {
    if p == "/" {
        "/"
    } else {
        p.trim_end_matches('/')
    }
}

fn shorten_dir(cwd: &str, home: Option<&str>) -> String {
    let cwd = trim_trailing_slash(cwd);
    let home = home.map(trim_trailing_slash).filter(|h| !h.is_empty());

    let normalized = match home {
        Some(h) if cwd == h => "~".to_string(),
        Some(h) => match cwd.strip_prefix(h) {
            Some(rest) if rest.starts_with('/') => format!("~{rest}"),
            _ => cwd.to_string(),
        },
        None => cwd.to_string(),
    };

    let parts: Vec<&str> = normalized.split('/').filter(|s| !s.is_empty()).collect();
    if parts.len() > 2 {
        format!(".../{}/{}", parts[parts.len() - 2], parts[parts.len() - 1])
    } else {
        normalized
    }
}

fn format_branch(head_ref: &str) -> Option<String> {
    if let Some(branch) = head_ref.strip_prefix("ref: refs/heads/")
        && !branch.is_empty()
    {
        return Some(branch.to_string());
    }
    abbreviate_oid(head_ref, 7).map(ToOwned::to_owned)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn shortens_paths_like_starship_truncation_2() {
        assert_eq!(shorten_dir("/home/alice", Some("/home/alice")), "~");
        assert_eq!(shorten_dir("/home/alice/", Some("/home/alice/")), "~");
        assert_eq!(
            shorten_dir("/home/alice/proj", Some("/home/alice")),
            "~/proj"
        );
        assert_eq!(
            shorten_dir("/home/alice/proj/", Some("/home/alice")),
            "~/proj"
        );
        assert_eq!(
            shorten_dir("/home/alice/work/app", Some("/home/alice")),
            ".../work/app"
        );
        assert_eq!(shorten_dir("/tmp/foo", Some("/home/alice")), "/tmp/foo");
        assert_eq!(shorten_dir("/tmp/a/b/c", Some("/home/alice")), ".../b/c");
    }

    #[test]
    fn formats_branch_and_detached_head_safely() {
        assert_eq!(format_branch("ref: refs/heads/main"), Some("main".into()));
        assert_eq!(
            format_branch("ref: refs/heads/feat/fast-hook"),
            Some("feat/fast-hook".into())
        );
        assert_eq!(format_branch("04afeda1234567890"), Some("04afeda".into()));
        assert_eq!(format_branch("none"), None);
        assert_eq!(format_branch("éééééééé"), None);
    }

    #[test]
    fn renders_expected_ansi_fields() {
        let payload = json!({
            "workspace": { "current_dir": "/tmp/a/nonexistent-dir-statusline-test" },
            "model": { "display_name": "Sonnet 5.5" },
            "context_window": { "used_percentage": 42.4 }
        });
        let rendered = format_statusline(&payload, Some("/home/alice"), "/");
        assert_eq!(
            rendered,
            "\x1b[1;37m.../a/nonexistent-dir-statusline-test\x1b[0m \x1b[0;90m| Sonnet 5.5\x1b[0m \x1b[0;90m| ctx 42%\x1b[0m"
        );
    }
}
