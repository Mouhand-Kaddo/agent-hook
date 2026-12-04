//! `agent-hook check`: validates `rules.json` strictly (rejecting unknown keys, duplicate keys,
//! invalid field types/values) and verifies installed agent hook configs across Claude Code,
//! Antigravity, Codex, OpenCode, and Pi.

use crate::safety::{UserRules, default_config_path};
use crate::strict_json::{JVal, parse_strict};
use serde::Serialize;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

const CHECK_USAGE: &str = "usage: agent-hook check [--config PATH] [--rules-only] [--json]\n";

const KNOWN_RULE_KEYS: &[&str] = &[
    "blocked_command_substrings",
    "protected_paths",
    "allow_command_substrings",
    "audit_log",
    "audit_log_commands",
    "ask_fallback",
    "trusted_roots",
    "session_start_command",
    "session_cache_ttl_secs",
];

#[derive(Debug, Serialize)]
struct CheckItem {
    target: String,
    path: String,
    status: &'static str, // "ok" | "warn" | "error" | "missing"
    messages: Vec<String>,
}

#[derive(Debug, Serialize)]
struct CheckReport {
    ok: bool,
    errors: usize,
    warnings: usize,
    items: Vec<CheckItem>,
}

fn expand_tilde(path: &str) -> PathBuf {
    if let Some(rest) = path.strip_prefix("~/")
        && let Some(home) = std::env::var_os("HOME")
    {
        return PathBuf::from(home).join(rest);
    }
    PathBuf::from(path)
}

fn check_rules_file(path: &Path, explicit: bool) -> CheckItem {
    let path_str = path.display().to_string();
    if !path.exists() {
        return if explicit {
            CheckItem {
                target: "rules".into(),
                path: path_str,
                status: "error",
                messages: vec!["config file does not exist".into()],
            }
        } else {
            CheckItem {
                target: "rules".into(),
                path: path_str,
                status: "warn",
                messages: vec!["file not found; built-in defaults will be used".into()],
            }
        };
    }

    let bytes = match fs::read(path) {
        Ok(b) => b,
        Err(e) => {
            return CheckItem {
                target: "rules".into(),
                path: path_str,
                status: "error",
                messages: vec![format!("failed to read: {e}")],
            };
        }
    };

    let mut errors = Vec::new();
    let mut warnings = Vec::new();

    if let Ok(meta) = fs::metadata(path) {
        let mode = meta.permissions().mode() & 0o777;
        if (mode & 0o022) != 0 {
            warnings.push(format!(
                "permissions {:04o} are group/world writable (recommend 0600)",
                mode
            ));
        }
    }

    match parse_strict(&bytes) {
        Err(()) => {
            errors.push("invalid strict JSON (check syntax, UTF-8, or trailing commas)".into());
        }
        Ok(root) => {
            if !root.is_obj() {
                errors.push("top-level JSON value must be an object".into());
            } else {
                if let Some(dup) = root.first_dup_key_path() {
                    errors.push(format!("duplicate JSON key '{dup}'"));
                }
                if let JVal::Obj(members) = &root {
                    for (k, _) in members {
                        if !KNOWN_RULE_KEYS.contains(&k.as_str()) {
                            errors.push(format!("unknown key '{k}' (possible typo)"));
                        }
                    }
                }
            }
        }
    }

    if errors.is_empty() {
        match serde_json::from_slice::<UserRules>(&bytes) {
            Err(e) => errors.push(format!("schema error: {e}")),
            Ok(rules) => {
                if let Some(fb) = rules.ask_fallback.as_deref()
                    && !fb.eq_ignore_ascii_case("deny")
                    && !fb.eq_ignore_ascii_case("allow")
                {
                    errors.push(format!(
                        "invalid ask_fallback '{fb}' (expected \"deny\" or \"allow\")"
                    ));
                }
                for root in &rules.trusted_roots {
                    if root.is_empty() {
                        warnings.push("empty entry in trusted_roots".into());
                        continue;
                    }
                    let expanded = expand_tilde(root);
                    if !expanded.exists() {
                        warnings.push(format!(
                            "trusted_roots entry '{}' does not exist on this machine",
                            root
                        ));
                    }
                }
                if rules.audit_log_commands {
                    warnings.push(
                        "audit_log_commands is true (raw shell commands may be written to audit log)"
                            .into(),
                    );
                }
                if let Some(cmd) = rules.session_start_command.as_deref()
                    && !cmd.is_empty()
                    && (cmd.contains("date") || cmd.contains("git status"))
                {
                    warnings.push(
                        "session_start_command may emit volatile output (timestamps/git status) that reduces prompt-cache reuse"
                            .into(),
                    );
                }
            }
        }
    }

    if !errors.is_empty() {
        errors.extend(warnings);
        CheckItem {
            target: "rules".into(),
            path: path_str,
            status: "error",
            messages: errors,
        }
    } else if !warnings.is_empty() {
        CheckItem {
            target: "rules".into(),
            path: path_str,
            status: "warn",
            messages: warnings,
        }
    } else {
        CheckItem {
            target: "rules".into(),
            path: path_str,
            status: "ok",
            messages: vec!["valid rules.json".into()],
        }
    }
}

fn check_json_agent_config(target: &str, path: &Path) -> CheckItem {
    let path_str = path.display().to_string();
    if !path.exists() {
        return CheckItem {
            target: target.into(),
            path: path_str,
            status: "missing",
            messages: vec!["not installed".into()],
        };
    }
    let bytes = match fs::read(path) {
        Ok(b) => b,
        Err(e) => {
            return CheckItem {
                target: target.into(),
                path: path_str,
                status: "error",
                messages: vec![format!("failed to read: {e}")],
            };
        }
    };
    let parsed = match parse_strict(&bytes) {
        Ok(v) if v.is_obj() => v,
        Ok(_) => {
            return CheckItem {
                target: target.into(),
                path: path_str,
                status: "error",
                messages: vec!["top-level JSON value must be an object".into()],
            };
        }
        Err(()) => {
            return CheckItem {
                target: target.into(),
                path: path_str,
                status: "error",
                messages: vec!["invalid strict JSON".into()],
            };
        }
    };
    if let Some(dup) = parsed.first_dup_key_path() {
        return CheckItem {
            target: target.into(),
            path: path_str,
            status: "error",
            messages: vec![format!("duplicate JSON key '{dup}'")],
        };
    }
    let mut warnings = Vec::new();
    let text = String::from_utf8_lossy(&bytes);
    if !text.contains("agent-hook") {
        warnings.push("file does not reference agent-hook".into());
    }
    if warnings.is_empty() {
        CheckItem {
            target: target.into(),
            path: path_str,
            status: "ok",
            messages: vec!["valid JSON, references agent-hook".into()],
        }
    } else {
        CheckItem {
            target: target.into(),
            path: path_str,
            status: "warn",
            messages: warnings,
        }
    }
}

fn check_script_agent_config(target: &str, path: &Path) -> CheckItem {
    let path_str = path.display().to_string();
    if !path.exists() {
        return CheckItem {
            target: target.into(),
            path: path_str,
            status: "missing",
            messages: vec!["not installed".into()],
        };
    }
    match fs::read_to_string(path) {
        Err(e) => CheckItem {
            target: target.into(),
            path: path_str,
            status: "error",
            messages: vec![format!("failed to read: {e}")],
        },
        Ok(text) if !text.contains("agent-hook") => CheckItem {
            target: target.into(),
            path: path_str,
            status: "warn",
            messages: vec!["plugin file does not reference agent-hook".into()],
        },
        Ok(_) => CheckItem {
            target: target.into(),
            path: path_str,
            status: "ok",
            messages: vec!["installed, references agent-hook".into()],
        },
    }
}

pub fn handle_check(global_config: Option<&Path>, args: &[String]) -> i32 {
    let mut config_override: Option<PathBuf> = global_config.map(PathBuf::from);
    let mut rules_only = false;
    let mut json = false;
    let mut i = 0usize;
    while i < args.len() {
        match args[i].as_str() {
            "--config" if i + 1 < args.len() => {
                config_override = Some(PathBuf::from(&args[i + 1]));
                i += 2;
            }
            "--rules-only" => {
                rules_only = true;
                i += 1;
            }
            "--json" => {
                json = true;
                i += 1;
            }
            "-h" | "--help" => {
                eprint!("{CHECK_USAGE}");
                return 0;
            }
            other => {
                eprintln!("agent-hook check: unknown option '{other}'");
                eprint!("{CHECK_USAGE}");
                return 2;
            }
        }
    }

    let mut items = Vec::new();
    let explicit = config_override.is_some();
    if let Some(rules_path) = config_override.or_else(default_config_path) {
        items.push(check_rules_file(&rules_path, explicit));
    } else {
        items.push(CheckItem {
            target: "rules".into(),
            path: "(unresolved)".into(),
            status: "warn",
            messages: vec!["HOME and XDG_CONFIG_HOME are unset".into()],
        });
    }

    if !rules_only && let Some(home) = std::env::var_os("HOME").map(PathBuf::from) {
        let claude_path = std::env::var_os("CLAUDE_CONFIG_DIR")
            .filter(|v| !v.is_empty())
            .map(PathBuf::from)
            .unwrap_or_else(|| home.join(".claude"))
            .join("settings.json");
        items.push(check_json_agent_config("claude", &claude_path));
        items.push(check_json_agent_config(
            "antigravity",
            &home.join(".gemini/config/hooks.json"),
        ));
        items.push(check_json_agent_config(
            "codex",
            &home.join(".codex/hooks.json"),
        ));
        items.push(check_script_agent_config(
            "opencode",
            &home.join(".config/opencode/plugins/agent-hook.js"),
        ));
        items.push(check_script_agent_config(
            "pi",
            &home.join(".pi/agent/extensions/agent-hook.ts"),
        ));
    }

    let errors = items.iter().filter(|it| it.status == "error").count();
    let warnings = items.iter().filter(|it| it.status == "warn").count();
    let report = CheckReport {
        ok: errors == 0,
        errors,
        warnings,
        items,
    };

    if json {
        println!(
            "{}",
            serde_json::to_string_pretty(&report).unwrap_or_else(|_| "{}".into())
        );
    } else {
        for item in &report.items {
            let tag = match item.status {
                "ok" => "OK  ",
                "warn" => "WARN",
                "error" => "ERR ",
                _ => "SKIP",
            };
            println!(
                "[{tag}] {:<12} {} — {}",
                item.target,
                item.path,
                item.messages.join("; ")
            );
        }
        println!(
            "summary: {} ({} error{}, {} warning{})",
            if report.ok { "ok" } else { "failed" },
            report.errors,
            if report.errors == 1 { "" } else { "s" },
            report.warnings,
            if report.warnings == 1 { "" } else { "s" }
        );
    }

    if report.ok { 0 } else { 1 }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_unknown_keys_and_bad_ask_fallback() {
        let dir = std::env::temp_dir().join(format!("agent-hook-chk-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();

        let bad_key = dir.join("typo.json");
        fs::write(&bad_key, r#"{"protect_paths": [".env"]}"#).unwrap();
        let item = check_rules_file(&bad_key, true);
        assert_eq!(item.status, "error");
        assert!(item.messages.iter().any(|m| m.contains("unknown key")));

        let bad_fb = dir.join("bad_fb.json");
        fs::write(&bad_fb, r#"{"ask_fallback": "maybe"}"#).unwrap();
        let item = check_rules_file(&bad_fb, true);
        assert_eq!(item.status, "error");
        assert!(item.messages.iter().any(|m| m.contains("ask_fallback")));

        let good = dir.join("good.json");
        fs::write(
            &good,
            r#"{"protected_paths": ["secrets.json"], "ask_fallback": "deny"}"#,
        )
        .unwrap();
        fs::set_permissions(&good, fs::Permissions::from_mode(0o600)).unwrap();
        let item = check_rules_file(&good, true);
        assert_eq!(item.status, "ok");

        let nested_dup = dir.join("settings.json");
        fs::write(
            &nested_dup,
            r#"{"hooks":{"PostToolUse":[{"command":"agent-hook"}],"PostToolUse":[]}}"#,
        )
        .unwrap();
        let item = check_json_agent_config("claude", &nested_dup);
        assert_eq!(item.status, "error");
        assert!(
            item.messages
                .iter()
                .any(|m| m.contains("hooks.PostToolUse"))
        );

        let _ = fs::remove_dir_all(&dir);
    }
}
