//! Turns away a foreground `sleep` from Claude Code's main agent, which is woken when its background tasks exit.

use crate::adapter::{Agent, Decision, HookEvent, ToolKind};
use crate::shell::{parse_pipelines, unwrap_command};

const LONGEST_FOREGROUND_SLEEP_SECONDS: f64 = 30.0;

pub fn check_foreground_wait(event: &HookEvent) -> Option<Decision> {
    if event.agent != Agent::Claude
        || event.subagent
        || event.tool_kind != ToolKind::Shell
        || runs_in_background(event)
    {
        return None;
    }
    let (spelled, seconds) = leading_sleep(event.command.as_deref()?)?;
    (seconds >= LONGEST_FOREGROUND_SLEEP_SECONDS).then(|| {
        Decision::Deny(format!(
            "A foreground `sleep {spelled}` holds this turn while the work it waits for may already be done. \
             To wait for a command you started with run_in_background, end your turn: you are woken the moment it exits. \
             To wait for a condition, use Monitor with an until-loop."
        ))
    })
}

fn runs_in_background(event: &HookEvent) -> bool {
    event
        .raw_tool_input
        .as_ref()
        .and_then(|input| input.get("run_in_background"))
        .and_then(serde_json::Value::as_bool)
        .unwrap_or(false)
}

fn leading_sleep(command: &str) -> Option<(String, f64)> {
    for pipeline in parse_pipelines(command) {
        let first = pipeline.cmds.first()?;
        match unwrap_command(&first.tokens) {
            None | Some(("cd" | "export", _)) => continue,
            Some(("sleep", args)) => {
                let seconds = args
                    .iter()
                    .map(|arg| duration_seconds(arg))
                    .sum::<Option<f64>>()?;
                return Some((args.join(" "), seconds));
            }
            Some(_) => return None,
        }
    }
    None
}

fn duration_seconds(arg: &str) -> Option<f64> {
    let (number, unit) = match arg.char_indices().last()? {
        (i, 's') => (&arg[..i], 1.0),
        (i, 'm') => (&arg[..i], 60.0),
        (i, 'h') => (&arg[..i], 3600.0),
        (i, 'd') => (&arg[..i], 86400.0),
        _ => (arg, 1.0),
    };
    number
        .parse::<f64>()
        .ok()
        .filter(|n| n.is_finite())
        .map(|n| n * unit)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::adapter::normalize_event;
    use serde_json::json;

    fn claude_bash(input: serde_json::Value, agent_id: Option<&str>) -> HookEvent {
        let mut payload =
            json!({"hook_event_name": "PreToolUse", "tool_name": "Bash", "tool_input": input});
        if let Some(id) = agent_id {
            payload["agent_id"] = json!(id);
        }
        normalize_event(Some(Agent::Claude), "PreToolUse", &payload)
    }

    fn denied(command: &str) -> bool {
        matches!(
            check_foreground_wait(&claude_bash(json!({"command": command}), None)),
            Some(Decision::Deny(_))
        )
    }

    #[test]
    fn denies_a_long_leading_sleep() {
        assert!(denied("sleep 595; cat /tmp/tasks/b1.output"));
        assert!(denied("sleep 240 && tail -5 log"));
        assert!(denied("S=/tmp/x; cd /repo && sleep 2m; cat $S/out"));
        assert!(denied("sleep 20 10"));
        assert!(denied("sleep 300"));
    }

    #[test]
    fn allows_short_sleeps_loops_and_sleeps_after_work() {
        assert!(!denied("sleep 5; curl -s localhost:8080/health"));
        assert!(!denied("until grep -q OK log; do sleep 10; done"));
        assert!(!denied("make build; sleep 120; tail log"));
        assert!(!denied("sleep $DELAY; cat out"));
    }

    #[test]
    fn leaves_background_runs_subagents_and_other_agents_alone() {
        let background = claude_bash(
            json!({"command": "sleep 300", "run_in_background": true}),
            None,
        );
        assert_eq!(check_foreground_wait(&background), None);
        let subagent = claude_bash(json!({"command": "sleep 300"}), Some("a1b2"));
        assert_eq!(check_foreground_wait(&subagent), None);
        let codex = normalize_event(
            Some(Agent::Codex),
            "PreToolUse",
            &json!({"hook_event_name": "PreToolUse", "tool_name": "shell", "tool_input": {"command": "sleep 300"}}),
        );
        assert_eq!(check_foreground_wait(&codex), None);
    }
}
