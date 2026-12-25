//! Tells Claude how much context it has left after each batch of tool calls.

use crate::adapter::read_stdin_json;
use serde_json::{Value, json};
use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};

const FIRST_TAIL_BYTES: u64 = 64 * 1024;
const LARGEST_TAIL_BYTES: u64 = 4 * 1024 * 1024;
const TAIL_GROWTH: u64 = 4;
const SMALLEST_COMPACTION_WINDOW: u64 = 100_000;

pub fn run_context_left() -> i32 {
    let payload = read_stdin_json();
    if let Some(report) = report_for(&payload, &user_settings(), compaction_window_from_env()) {
        println!(
            "{}",
            json!({"hookSpecificOutput": {
                "hookEventName": "PostToolBatch",
                "additionalContext": report,
            }})
        );
    }
    0
}

fn report_for(payload: &Value, settings: &Value, env_window: Option<u64>) -> Option<String> {
    let model_window = payload
        .pointer("/context_window/context_window_size")?
        .as_u64()?;
    let used = used_tokens_in_file(&transcript_path(payload)?)?;
    let model = payload.get("model").and_then(Value::as_str).unwrap_or("");
    let compaction_window = env_window.or_else(|| compaction_window_from_settings(settings, model));
    Some(describe(used, model_window, compaction_window))
}

fn describe(used: u64, model_window: u64, compaction_window: Option<u64>) -> String {
    let (limit, end) = match compaction_window {
        Some(window) if window < model_window => (window, "before auto-compaction"),
        _ => (model_window, "in the context window"),
    };
    format!(
        "Context: about {} of {} tokens used, {} left {end}.",
        thousands(used),
        thousands(limit),
        thousands(limit.saturating_sub(used))
    )
}

fn thousands(tokens: u64) -> String {
    format!("{}k", (tokens + 500) / 1000)
}

pub(crate) fn transcript_path(payload: &Value) -> Option<PathBuf> {
    let session = PathBuf::from(payload.get("transcript_path")?.as_str()?);
    Some(match payload.get("agent_id").and_then(Value::as_str) {
        Some(id) => session
            .with_extension("")
            .join("subagents")
            .join(format!("agent-{id}.jsonl")),
        None => session,
    })
}

fn used_tokens_in_file(path: &Path) -> Option<u64> {
    let mut file = File::open(path).ok()?;
    let length = file.metadata().ok()?.len();
    let mut tail_bytes = FIRST_TAIL_BYTES;
    loop {
        match latest_usage(&read_tail(&mut file, length, tail_bytes)?) {
            Some(LatestUsage::Tokens(used)) => return Some(used),
            Some(LatestUsage::ClearedByCompaction) => return None,
            None if tail_bytes >= length.min(LARGEST_TAIL_BYTES) => return None,
            None => tail_bytes *= TAIL_GROWTH,
        }
    }
}

fn read_tail(file: &mut File, length: u64, tail_bytes: u64) -> Option<String> {
    let start = length.saturating_sub(tail_bytes);
    file.seek(SeekFrom::Start(start)).ok()?;
    let mut bytes = Vec::with_capacity((length - start) as usize);
    file.take(length - start).read_to_end(&mut bytes).ok()?;
    Some(String::from_utf8_lossy(&bytes).into_owned())
}

#[derive(Debug, PartialEq)]
enum LatestUsage {
    Tokens(u64),
    ClearedByCompaction,
}

fn latest_usage(transcript: &str) -> Option<LatestUsage> {
    transcript
        .lines()
        .rev()
        .filter(|line| line.contains("\"usage\"") || line.contains("\"compact_boundary\""))
        .filter_map(|line| serde_json::from_str::<Value>(line).ok())
        .find_map(|entry| {
            if entry["subtype"] == "compact_boundary" {
                return Some(LatestUsage::ClearedByCompaction);
            }
            if entry["type"] != "assistant" {
                return None;
            }
            let usage = entry.pointer("/message/usage")?;
            let total: u64 = [
                "input_tokens",
                "cache_read_input_tokens",
                "cache_creation_input_tokens",
                "output_tokens",
            ]
            .iter()
            .filter_map(|field| usage.get(field)?.as_u64())
            .sum();
            (total > 0).then_some(LatestUsage::Tokens(total))
        })
}

fn user_settings() -> Value {
    let config_dir = std::env::var_os("CLAUDE_CONFIG_DIR")
        .map(PathBuf::from)
        .or_else(|| Some(PathBuf::from(std::env::var_os("HOME")?).join(".claude")));
    config_dir
        .and_then(|dir| std::fs::read(dir.join("settings.json")).ok())
        .and_then(|bytes| serde_json::from_slice(&bytes).ok())
        .unwrap_or(Value::Null)
}

fn compaction_window_from_settings(settings: &Value, model: &str) -> Option<u64> {
    settings["modelSettings"][model]["autoCompactWindow"]
        .as_u64()
        .or_else(|| settings["autoCompactWindow"].as_u64())
}

fn compaction_window_from_env() -> Option<u64> {
    parse_window(&std::env::var("CLAUDE_CODE_AUTO_COMPACT_WINDOW").ok()?)
}

fn parse_window(value: &str) -> Option<u64> {
    let value = value.trim().to_ascii_lowercase();
    let (number, unit) = match value.strip_suffix('k') {
        Some(number) => (number, 1_000),
        None => match value.strip_suffix('m') {
            Some(number) => (number, 1_000_000),
            None => (value.as_str(), 1),
        },
    };
    Some((number.parse::<u64>().ok()? * unit).max(SMALLEST_COMPACTION_WINDOW))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn reply(input: u64, cached: u64, output: u64) -> String {
        json!({"type": "assistant", "message": {"usage": {
            "input_tokens": input,
            "cache_read_input_tokens": cached,
            "cache_creation_input_tokens": 1000,
            "output_tokens": output
        }}})
        .to_string()
    }

    #[test]
    fn counts_the_latest_reply_and_skips_synthetic_or_cut_lines() {
        let synthetic =
            json!({"type": "assistant", "message": {"usage": {"input_tokens": 0}}}).to_string();
        let transcript = [
            "cut off\"usage\"}".to_string(),
            reply(2, 40_000, 500),
            reply(2, 60_000, 700),
            synthetic,
            json!({"type": "user"}).to_string(),
        ]
        .join("\n");
        assert_eq!(latest_usage(&transcript), Some(LatestUsage::Tokens(61_702)));
        assert_eq!(latest_usage(""), None);
    }

    #[test]
    fn ignores_usage_from_before_a_compaction() {
        let boundary = json!({"type": "system", "subtype": "compact_boundary"}).to_string();
        let compacted = [reply(2, 480_000, 500), boundary].join("\n");
        assert_eq!(
            latest_usage(&compacted),
            Some(LatestUsage::ClearedByCompaction)
        );
        let resumed = [compacted, reply(2, 30_000, 0)].join("\n");
        assert_eq!(latest_usage(&resumed), Some(LatestUsage::Tokens(31_002)));
    }

    #[test]
    fn looks_further_back_only_as_far_as_the_limit() {
        let path = std::env::temp_dir().join(format!("context-left-{}.jsonl", std::process::id()));
        let used_with_trailing = |bytes: u64| {
            let filler = "é".repeat(bytes as usize / 2);
            std::fs::write(&path, format!("{}\n{filler}\n", reply(2, 60_000, 700))).unwrap();
            used_tokens_in_file(&path)
        };
        assert_eq!(used_with_trailing(10), Some(61_702));
        assert_eq!(used_with_trailing(FIRST_TAIL_BYTES + 1), Some(61_702));
        assert_eq!(used_with_trailing(LARGEST_TAIL_BYTES / 2), Some(61_702));
        assert_eq!(used_with_trailing(LARGEST_TAIL_BYTES + 2), None);
        std::fs::remove_file(&path).unwrap();
    }

    #[test]
    fn counts_down_to_whichever_limit_comes_first() {
        assert_eq!(
            describe(61_702, 1_000_000, Some(500_000)),
            "Context: about 62k of 500k tokens used, 438k left before auto-compaction."
        );
        assert_eq!(
            describe(61_702, 200_000, Some(500_000)),
            "Context: about 62k of 200k tokens used, 138k left in the context window."
        );
        assert!(describe(510_000, 1_000_000, Some(500_000)).contains(" 0k left"));
    }

    #[test]
    fn prefers_the_window_saved_for_the_model() {
        let settings = json!({
            "autoCompactWindow": 500_000,
            "modelSettings": {"claude-opus-5-6": {"autoCompactWindow": 300_000}}
        });
        assert_eq!(
            compaction_window_from_settings(&settings, "claude-opus-5-6"),
            Some(300_000)
        );
        assert_eq!(
            compaction_window_from_settings(&settings, "claude-sonnet-5-6"),
            Some(500_000)
        );
        assert_eq!(compaction_window_from_settings(&Value::Null, "x"), None);
    }

    #[test]
    fn reads_window_sizes_the_way_claude_code_does() {
        assert_eq!(parse_window("200k"), Some(200_000));
        assert_eq!(parse_window("1M"), Some(1_000_000));
        assert_eq!(parse_window("200"), Some(100_000));
        assert_eq!(parse_window("auto"), None);
    }

    #[test]
    fn subagents_are_measured_from_their_own_transcript() {
        let payload = json!({"transcript_path": "/p/session.jsonl", "agent_id": "a1"});
        assert_eq!(
            transcript_path(&payload),
            Some(PathBuf::from("/p/session/subagents/agent-a1.jsonl"))
        );
    }
}
