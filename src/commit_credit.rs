//! Turns away a `git commit` whose message credits an AI agent.

use crate::adapter::{Decision, HookEvent, ToolKind};
use crate::safety::expand_tilde;
use crate::shell::{extract_nested_shell, parse_pipelines, unwrap_command};
use std::fs::File;
use std::io::Read;
use std::path::{Path, PathBuf};

const CO_AUTHOR_KEY: &str = "co-authored-by:";
const OTHER_CREDITS: [&str; 3] = [
    "claude-session:",
    "generated with [claude code]",
    "generated with claude code",
];
const AGENT_NAMES: [&str; 8] = [
    "claude",
    "codex",
    "chatgpt",
    "gemini",
    "antigravity",
    "opencode",
    "copilot",
    "cursor",
];
const AGENT_NAME_WORDS: [&str; 9] = [
    "code", "opus", "sonnet", "haiku", "fable", "cli", "agent", "pro", "flash",
];
const AGENT_EMAIL_DOMAINS: [&str; 4] = ["anthropic.com", "openai.com", "cursor.com", "opencode.ai"];
const LONGEST_NAME_BYTES: usize = 100;
const MAX_MESSAGE_FILE_BYTES: u64 = 256 * 1024;
const MAX_NESTING: u8 = 4;

pub fn check_commit_credit(event: &HookEvent) -> Option<Decision> {
    if event.tool_kind != ToolKind::Shell {
        return None;
    }
    let command = event.command.as_deref()?;
    let start = event.cwd.as_deref().map(PathBuf::from).unwrap_or_default();
    let message_files = commit_message_files(command, &start, 0)?;
    let credited =
        credits_an_agent(command) || message_files.iter().any(|path| file_credits_an_agent(path));
    credited.then(|| {
        Decision::Deny(
            "This git commit message credits an AI agent, and the user does not want that in commits. \
             Remove the Co-Authored-By, Claude-Session or \"Generated with\" line and commit again. \
             If the line belongs to a pull request body, run that command separately from the commit."
                .into(),
        )
    })
}

/// The files the command's commits read their messages from, or `None` when it commits nothing.
fn commit_message_files(command: &str, start: &Path, nesting: u8) -> Option<Vec<PathBuf>> {
    if nesting > MAX_NESTING {
        return None;
    }
    let mut dir = start.to_path_buf();
    let mut found: Option<Vec<PathBuf>> = None;
    for simple in parse_pipelines(command).iter().flat_map(|p| &p.cmds) {
        let Some((exe, args)) = unwrap_command(&simple.tokens) else {
            continue;
        };
        let files = if let Some(inner) = extract_nested_shell(exe, args) {
            commit_message_files(&inner, &dir, nesting + 1)
        } else if exe == "git" {
            git_message_files(args, &dir)
        } else {
            if exe == "cd"
                && let Some(target) = args.iter().find(|a| !a.starts_with('-'))
            {
                dir = dir.join(expand_tilde(target));
            }
            None
        };
        if let Some(files) = files {
            found.get_or_insert_default().extend(files);
        }
    }
    found
}

fn git_message_files(args: &[String], start: &Path) -> Option<Vec<PathBuf>> {
    let mut dir = start.to_path_buf();
    let mut rest = args.iter();
    let subcommand = loop {
        match rest.next()?.as_str() {
            "-C" => dir = dir.join(expand_tilde(rest.next()?)),
            "-c" | "--git-dir" | "--work-tree" => {
                rest.next()?;
            }
            flag if flag.starts_with('-') => {}
            word => break word,
        }
    };
    if !matches!(subcommand, "commit" | "commit-tree" | "merge") {
        return None;
    }
    let mut files = Vec::new();
    while let Some(arg) = rest.next() {
        let path = match arg.as_str() {
            "-F" | "--file" => rest.next().map(String::as_str),
            other => other
                .strip_prefix("--file=")
                .or_else(|| other.strip_prefix("-F")),
        };
        files.extend(path.map(|p| dir.join(expand_tilde(p))));
    }
    Some(files)
}

fn file_credits_an_agent(path: &Path) -> bool {
    if !path.is_file() {
        return false;
    }
    let mut message = Vec::new();
    File::open(path)
        .and_then(|file| file.take(MAX_MESSAGE_FILE_BYTES).read_to_end(&mut message))
        .is_ok()
        && credits_an_agent(&String::from_utf8_lossy(&message))
}

fn credits_an_agent(text: &str) -> bool {
    let text = text.to_ascii_lowercase();
    OTHER_CREDITS.iter().any(|credit| text.contains(credit))
        || text
            .match_indices(CO_AUTHOR_KEY)
            .any(|(at, key)| co_author_is_agent(&text[at + key.len()..]))
}

fn co_author_is_agent(after_key: &str) -> bool {
    let line = after_key.lines().next().unwrap_or_default();
    let Some((name, rest)) = line.split_once('<') else {
        return false;
    };
    let Some((email, _)) = rest.split_once('>') else {
        return false;
    };
    if name.len() > LONGEST_NAME_BYTES || name.contains(['/', '\'', '"']) {
        return false;
    }
    let domain = email.rsplit('@').next().unwrap_or_default();
    AGENT_EMAIL_DOMAINS.contains(&domain) || is_agent_name(name)
}

fn is_agent_name(name: &str) -> bool {
    let mut words = name
        .split('(')
        .next()
        .unwrap_or_default()
        .split_whitespace();
    words.next().is_some_and(|w| AGENT_NAMES.contains(&w))
        && words
            .all(|w| AGENT_NAME_WORDS.contains(&w) || w.starts_with(|c: char| c.is_ascii_digit()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::adapter::{Agent, normalize_event};
    use serde_json::json;

    fn denied_in(cwd: &Path, command: &str) -> bool {
        [Agent::Claude, Agent::Codex].into_iter().all(|agent| {
            let payload = json!({
                "hook_event_name": "PreToolUse",
                "tool_name": "Bash",
                "cwd": cwd,
                "tool_input": {"command": command}
            });
            let event = normalize_event(Some(agent), "PreToolUse", &payload);
            matches!(check_commit_credit(&event), Some(Decision::Deny(_)))
        })
    }

    fn denied(command: &str) -> bool {
        denied_in(Path::new("/"), command)
    }

    #[test]
    fn denies_commits_that_credit_an_agent() {
        for command in [
            "git commit -m \"feat: x\n\nRefs #1\n\nCo-Authored-By: Claude Opus 5.6 <noreply@anthropic.com>\"",
            "git add -A && git commit -q -F - <<'EOF'\nfeat: x\n\nCo-Authored-By: Claude <noreply@anthropic.com>\nEOF",
            "git commit -m \"$(cat <<'EOF'\nfeat: x\n\nCo-authored-by: Claude Code <x@y.z>\nEOF\n)\"",
            "git -C /repo commit --amend --trailer 'Co-Authored-By: Codex <noreply@openai.com>'",
            "git commit -m x -m 'Claude-Session: https://claude.ai/code/1'",
            "git commit -m x -m '🤖 Generated with [Claude Code](https://claude.com/claude-code)'",
            "bash -c \"git commit -m 'x' -m 'Co-Authored-By: Claude <noreply@anthropic.com>'\"",
            "git merge --no-ff topic -m 'Co-Authored-By: Claude Sonnet 5.6 (1M context) <a@b.c>'",
        ] {
            assert!(denied(command), "expected deny for: {command}");
        }
    }

    #[test]
    fn allows_people_pull_requests_and_commands_that_remove_the_line() {
        for command in [
            "git commit -m 'feat: x'",
            "git commit -m 'x\n\nCo-Authored-By: Claude Dupont <claude@example.fr>'",
            "git commit -m 'docs: explain the Co-Authored-By: Claude line'",
            "git commit --amend -m \"$(git log -1 --format=%B | sed '/^Co-Authored-By: Claude/d')\"",
            "git log --grep 'Co-Authored-By: Claude <noreply@anthropic.com>'",
            "gh pr create --body 'Generated with [Claude Code](https://claude.com/claude-code)'",
            "git commit -m x && gh pr create --body 'Created with Claude Opus 5.6 in Claude Code.'",
        ] {
            assert!(!denied(command), "expected allow for: {command}");
        }
    }

    #[test]
    fn reads_the_message_file_a_commit_names() {
        let dir = std::env::temp_dir().join(format!("agent-hook-credit-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(
            dir.join("credited"),
            "feat: x\n\nCo-Authored-By: Claude <noreply@anthropic.com>\n",
        )
        .unwrap();
        std::fs::write(dir.join("clean"), "feat: x\n").unwrap();
        let shown = dir.display();
        assert!(denied_in(&dir, "git commit -F credited"));
        assert!(denied_in(&dir, "git commit --file=credited"));
        assert!(denied(&format!("cd {shown} && git commit -F credited")));
        assert!(denied(&format!("git -C {shown} commit -F credited")));
        assert!(!denied_in(&dir, "git commit -F clean"));
        assert!(!denied_in(&dir, "git commit -F missing"));
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
