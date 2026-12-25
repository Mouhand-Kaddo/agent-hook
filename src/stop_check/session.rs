//! Reads an agent's transcript to tell which files that session changed.

use crate::context_left::transcript_path;
use serde_json::Value;
use std::collections::{HashMap, HashSet};
use std::fs::{self, File, Metadata};
use std::io::{BufRead, BufReader};
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};

const LONG_COMMAND_MS: i64 = 30_000;
const STILL_RUNNING: i64 = i64::MAX;
const EDIT_TOOLS: [&str; 4] = ["Edit", "Write", "MultiEdit", "NotebookEdit"];

#[derive(Default)]
pub(super) struct SessionWork {
    edited: HashSet<PathBuf>,
    commands: Vec<ShellCommand>,
}

struct ShellCommand {
    text: String,
    started_ms: i64,
    finished_ms: i64,
}

enum PendingCall {
    Edit(PathBuf),
    Shell {
        text: String,
        started_ms: i64,
        background: bool,
    },
}

impl SessionWork {
    /// Returns `None` when the transcript is missing or in a format this does not know.
    pub(super) fn load(payload: &Value) -> Option<Self> {
        let main = transcript_path(payload)?;
        let mut work = Self::default();
        let mut recognised = work.read(&main);
        if payload.get("agent_id").is_none() {
            for subagent in subagent_transcripts(&main.with_extension("").join("subagents")) {
                recognised |= work.read(&subagent);
            }
        }
        recognised.then_some(work)
    }

    pub(super) fn changed(&self, path: &Path, meta: &Metadata) -> bool {
        if self.edited.contains(path) {
            return true;
        }
        let name = path.file_name().unwrap_or_default().to_string_lossy();
        let written_ms = meta.mtime() * 1000 + meta.mtime_nsec() / 1_000_000;
        let moved_ms = meta.ctime() * 1000 + meta.ctime_nsec() / 1_000_000;
        self.commands.iter().any(|command| {
            [written_ms, moved_ms]
                .iter()
                .any(|at| (command.started_ms..=command.finished_ms).contains(at))
                && (command.is_short() || command.text.contains(name.as_ref()))
        })
    }

    fn read(&mut self, transcript: &Path) -> bool {
        let Ok(file) = File::open(transcript) else {
            return false;
        };
        let mut recognised = false;
        let mut pending = HashMap::new();
        for line in BufReader::new(file).split(b'\n').map_while(Result::ok) {
            let Ok(entry) = serde_json::from_slice::<Value>(&line) else {
                continue;
            };
            match entry["type"].as_str() {
                Some("assistant" | "user") => {
                    recognised = true;
                    self.read_claude_entry(&entry, &mut pending);
                }
                Some("session_meta") => recognised = true,
                Some("event_msg") => {
                    recognised = true;
                    self.read_codex_event(&entry["payload"]);
                }
                _ => {}
            }
        }
        for call in pending.into_values() {
            if let PendingCall::Shell {
                text, started_ms, ..
            } = call
            {
                self.commands.push(ShellCommand {
                    text,
                    started_ms,
                    finished_ms: STILL_RUNNING,
                });
            }
        }
        recognised
    }

    fn read_claude_entry(&mut self, entry: &Value, pending: &mut HashMap<String, PendingCall>) {
        let Some(at_ms) = entry["timestamp"].as_str().and_then(utc_millis) else {
            return;
        };
        for block in entry
            .pointer("/message/content")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
        {
            if let (Some(id), Some(call)) = (block["id"].as_str(), claude_call(block, at_ms)) {
                pending.insert(id.to_owned(), call);
                continue;
            }
            let finished = block["tool_use_id"]
                .as_str()
                .and_then(|id| pending.remove(id));
            match finished {
                Some(PendingCall::Edit(path)) if block["is_error"] != true => {
                    self.edited.insert(fs::canonicalize(&path).unwrap_or(path));
                }
                Some(PendingCall::Shell {
                    text,
                    started_ms,
                    background,
                }) => self.commands.push(ShellCommand {
                    text,
                    started_ms,
                    finished_ms: if background { STILL_RUNNING } else { at_ms },
                }),
                _ => {}
            }
        }
    }

    fn read_codex_event(&mut self, event: &Value) {
        let item = &event["item"];
        match item["type"].as_str() {
            Some("FileChange") if item["status"] == "completed" => {
                for (path, change) in item["changes"].as_object().into_iter().flatten() {
                    let moved_to = change["move_path"].as_str();
                    let path = PathBuf::from(moved_to.unwrap_or(path));
                    self.edited.insert(fs::canonicalize(&path).unwrap_or(path));
                }
            }
            Some("CommandExecution") => {
                if let (Some(started_ms), Some(finished_ms)) = (
                    event["started_at_ms"].as_i64(),
                    event["completed_at_ms"].as_i64(),
                ) {
                    self.commands.push(ShellCommand {
                        text: item["command"].to_string(),
                        started_ms,
                        finished_ms,
                    });
                }
            }
            _ => {}
        }
    }
}

impl ShellCommand {
    fn is_short(&self) -> bool {
        self.finished_ms.saturating_sub(self.started_ms) <= LONG_COMMAND_MS
    }
}

fn claude_call(block: &Value, started_ms: i64) -> Option<PendingCall> {
    if block["type"] != "tool_use" {
        return None;
    }
    let input = &block["input"];
    if EDIT_TOOLS.contains(&block["name"].as_str()?) {
        let path = input["file_path"]
            .as_str()
            .or_else(|| input["notebook_path"].as_str())?;
        return Some(PendingCall::Edit(PathBuf::from(path)));
    }
    Some(PendingCall::Shell {
        text: input["command"].as_str()?.to_owned(),
        started_ms,
        background: input["run_in_background"] == true,
    })
}

fn subagent_transcripts(dir: &Path) -> Vec<PathBuf> {
    let mut found = Vec::new();
    for entry in fs::read_dir(dir).into_iter().flatten().flatten() {
        let path = entry.path();
        if entry.file_type().is_ok_and(|kind| kind.is_dir()) {
            found.extend(subagent_transcripts(&path));
        } else if path.extension().is_some_and(|ext| ext == "jsonl") {
            found.push(path);
        }
    }
    found
}

fn utc_millis(timestamp: &str) -> Option<i64> {
    let (date, time) = timestamp.strip_suffix('Z')?.split_once('T')?;
    let mut date = date.splitn(3, '-').map(|part| part.parse::<i64>().ok());
    let (year, month, day) = (date.next()??, date.next()??, date.next()??);
    let (clock, fraction) = time.split_once('.').unwrap_or((time, "0"));
    let mut clock = clock.splitn(3, ':').map(|part| part.parse::<i64>().ok());
    let (hour, minute, second) = (clock.next()??, clock.next()??, clock.next()??);
    let millis = format!("{fraction:0<3}").get(..3)?.parse::<i64>().ok()?;

    let years_from_march = if month > 2 { year } else { year - 1 };
    let months_from_march = (month + 9) % 12;
    let days = 365 * years_from_march + years_from_march / 4 - years_from_march / 100
        + years_from_march / 400
        + (153 * months_from_march + 2) / 5
        + day
        - 1
        - 719_468;
    Some((((days * 24 + hour) * 60 + minute) * 60 + second) * 1000 + millis)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn utc_timestamps_become_unix_milliseconds() {
        for (text, millis) in [
            ("1970-01-01T00:00:00Z", 0),
            ("2000-02-29T12:00:00.5Z", 951_825_600_500),
            ("2026-12-25T05:48:38.797Z", 1_798_177_718_797),
            ("2024-03-01T00:00:00.123456Z", 1_709_251_200_123),
        ] {
            assert_eq!(utc_millis(text), Some(millis), "{text}");
        }
        assert_eq!(utc_millis("yesterday"), None);
    }
}
