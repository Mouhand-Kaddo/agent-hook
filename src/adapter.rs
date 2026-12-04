use serde_json::{Map, Value, json};
use std::io::{self, Read};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Agent {
    Claude,
    Antigravity,
    Codex,
    OpenCode,
    Pi,
}

impl Agent {
    pub fn parse_flag(s: &str) -> Option<Self> {
        match s.to_ascii_lowercase().as_str() {
            "claude" | "claude-code" => Some(Self::Claude),
            "agy" | "antigravity" => Some(Self::Antigravity),
            "codex" => Some(Self::Codex),
            "opencode" => Some(Self::OpenCode),
            "pi" => Some(Self::Pi),
            _ => None,
        }
    }

    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Claude => "claude",
            Self::Antigravity => "antigravity",
            Self::Codex => "codex",
            Self::OpenCode => "opencode",
            Self::Pi => "pi",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ToolKind {
    Shell,
    FileWrite,
    FileRead,
    Other,
}

#[derive(Debug, Clone)]
pub struct HookEvent {
    pub agent: Agent,
    pub event_name: String,
    pub tool_name: String,
    pub tool_kind: ToolKind,
    pub command: Option<String>,
    pub file_path: Option<String>,
    pub content: Option<String>,
    pub cwd: Option<String>,
    pub session_id: Option<String>,
    pub error: Option<String>,
    pub raw_tool_input: Option<Map<String, Value>>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Decision {
    Allow,
    Deny(String),
    Ask(String),
    Rewrite(String),
}

pub fn read_stdin_json() -> Value {
    let mut buf = String::with_capacity(4096);
    if io::stdin().read_to_string(&mut buf).is_err() || buf.trim().is_empty() {
        return Value::Object(Map::new());
    }
    serde_json::from_str(&buf).unwrap_or_else(|_| Value::Object(Map::new()))
}

pub fn detect_agent(explicit: Option<Agent>, payload: &Value) -> Agent {
    if let Some(a) = explicit {
        return a;
    }
    // Antigravity uses camelCase protojson: toolCall, hookEventName, conversationId, workspacePaths
    if payload.get("toolCall").is_some()
        || payload.get("hookEventName").is_some()
        || payload.get("conversationId").is_some()
        || payload.get("workspacePaths").is_some()
    {
        return Agent::Antigravity;
    }
    if let Some(name) = payload.get("tool_name").and_then(Value::as_str)
        && name == "apply_patch"
    {
        return Agent::Codex;
    }
    if std::env::var_os("CODEX_HOME").is_some() && payload.get("hook_event_name").is_none() {
        return Agent::Codex;
    }
    Agent::Claude
}

pub fn normalize_event(explicit: Option<Agent>, default_event: &str, payload: &Value) -> HookEvent {
    let agent = detect_agent(explicit, payload);
    match agent {
        Agent::Antigravity => normalize_antigravity(default_event, payload),
        Agent::Claude | Agent::Codex | Agent::OpenCode | Agent::Pi => {
            normalize_snake_case(agent, default_event, payload)
        }
    }
}

fn normalize_antigravity(default_event: &str, payload: &Value) -> HookEvent {
    let event_name = payload
        .get("hookEventName")
        .and_then(Value::as_str)
        .unwrap_or(default_event)
        .to_string();

    let tool_call = payload.get("toolCall");
    let tool_name = tool_call
        .and_then(|tc| tc.get("name"))
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string();
    let args = tool_call.and_then(|tc| tc.get("args"));

    let tool_kind = classify_tool(&tool_name);
    let command = args
        .and_then(|a| a.get("CommandLine").or_else(|| a.get("command")))
        .and_then(Value::as_str)
        .map(ToOwned::to_owned);

    let file_path = args
        .and_then(|a| {
            a.get("Path")
                .or_else(|| a.get("TargetFile"))
                .or_else(|| a.get("AbsolutePath"))
                .or_else(|| a.get("file_path"))
        })
        .and_then(Value::as_str)
        .map(ToOwned::to_owned);

    let content = args
        .and_then(|a| {
            a.get("Content")
                .or_else(|| a.get("Replacement"))
                .or_else(|| a.get("CodeContent"))
        })
        .and_then(Value::as_str)
        .map(ToOwned::to_owned)
        .or_else(|| extract_edits_content(args));

    let cwd = payload
        .get("cwd")
        .and_then(Value::as_str)
        .map(ToOwned::to_owned)
        .or_else(|| {
            payload
                .get("workspacePaths")
                .and_then(Value::as_array)
                .and_then(|arr| arr.first())
                .and_then(Value::as_str)
                .map(ToOwned::to_owned)
        });

    let session_id = payload
        .get("conversationId")
        .and_then(Value::as_str)
        .map(ToOwned::to_owned);

    let error = payload
        .get("error")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned);

    HookEvent {
        agent: Agent::Antigravity,
        event_name,
        tool_name,
        tool_kind,
        command,
        file_path,
        content,
        cwd,
        session_id,
        error,
        raw_tool_input: args.and_then(Value::as_object).cloned(),
    }
}

fn extract_edits_content(args: Option<&Value>) -> Option<String> {
    let edits = args?.get("Edits")?.as_array()?;
    let mut joined = String::new();
    for e in edits {
        if let Some(rep) = e.get("Replacement").and_then(Value::as_str) {
            joined.push_str(rep);
            joined.push('\n');
        }
    }
    if joined.is_empty() {
        None
    } else {
        Some(joined)
    }
}

fn normalize_snake_case(agent: Agent, default_event: &str, payload: &Value) -> HookEvent {
    let event_name = payload
        .get("hook_event_name")
        .and_then(Value::as_str)
        .unwrap_or(default_event)
        .to_string();

    let tool_name = payload
        .get("tool_name")
        .or_else(|| payload.get("tool"))
        .or_else(|| payload.get("toolName"))
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string();

    let input = payload
        .get("tool_input")
        .or_else(|| payload.get("input"))
        .or_else(|| payload.get("args"));

    // If tool_name is omitted (e.g. direct unit-test payload with only tool_input.command), infer Shell
    let mut tool_kind = classify_tool(&tool_name);
    let command = input
        .and_then(|i| i.get("command").or_else(|| i.get("cmd")))
        .and_then(Value::as_str)
        .map(ToOwned::to_owned);
    if tool_kind == ToolKind::Other && command.is_some() && tool_name.is_empty() {
        tool_kind = ToolKind::Shell;
    }

    let file_path = input
        .and_then(|i| {
            i.get("file_path")
                .or_else(|| i.get("filePath"))
                .or_else(|| i.get("path"))
        })
        .and_then(Value::as_str)
        .map(ToOwned::to_owned);

    let content = input
        .and_then(|i| {
            i.get("content")
                .or_else(|| i.get("new_string"))
                .or_else(|| i.get("newString"))
                .or_else(|| i.get("newText"))
                .or_else(|| i.get("patch"))
        })
        .and_then(Value::as_str)
        .map(ToOwned::to_owned);

    let cwd = payload
        .get("cwd")
        .and_then(Value::as_str)
        .map(ToOwned::to_owned);

    let session_id = payload
        .get("session_id")
        .or_else(|| payload.get("sessionID"))
        .and_then(Value::as_str)
        .map(ToOwned::to_owned);

    let error = payload
        .get("tool_response")
        .and_then(|r| r.get("stderr").or_else(|| r.get("error")))
        .or_else(|| payload.get("error"))
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned);

    HookEvent {
        agent,
        event_name,
        tool_name,
        tool_kind,
        command,
        file_path,
        content,
        cwd,
        session_id,
        error,
        raw_tool_input: input.and_then(Value::as_object).cloned(),
    }
}

fn classify_tool(name: &str) -> ToolKind {
    match name.to_ascii_lowercase().as_str() {
        "bash" | "run_command" | "shell" | "exec" | "terminal" => ToolKind::Shell,
        "write" | "edit" | "multiedit" | "write_file" | "edit_file" | "write_to_file"
        | "replace_file_content" | "multi_replace_file_content" | "apply_patch" => {
            ToolKind::FileWrite
        }
        "read" | "read_file" | "view_file" => ToolKind::FileRead,
        _ => ToolKind::Other,
    }
}

/// Emit PreToolUse response according to each agent's exact contract.
/// Returns the process exit code.
pub fn emit_pre_tool(event: &HookEvent, decision: &Decision) -> i32 {
    match event.agent {
        Agent::Antigravity => {
            let out = match decision {
                Decision::Allow => json!({ "decision": "allow" }),
                Decision::Deny(reason) => json!({ "decision": "deny", "reason": reason }),
                Decision::Ask(reason) => json!({ "decision": "ask", "reason": reason }),
                Decision::Rewrite(rewritten) => json!({
                    "decision": "allow",
                    "overwrite": { "CommandLine": rewritten }
                }),
            };
            println!("{out}");
            0
        }
        Agent::Claude => match decision {
            Decision::Allow => 0,
            Decision::Deny(reason) => {
                let out = json!({
                    "hookSpecificOutput": {
                        "hookEventName": "PreToolUse",
                        "permissionDecision": "deny",
                        "permissionDecisionReason": reason
                    }
                });
                println!("{out}");
                0
            }
            Decision::Ask(reason) => {
                let out = json!({
                    "hookSpecificOutput": {
                        "hookEventName": "PreToolUse",
                        "permissionDecision": "ask",
                        "permissionDecisionReason": reason
                    }
                });
                println!("{out}");
                0
            }
            Decision::Rewrite(rewritten) => {
                let mut updated = event.raw_tool_input.clone().unwrap_or_default();
                updated.insert("command".into(), Value::String(rewritten.clone()));
                let out = json!({
                    "hookSpecificOutput": {
                        "hookEventName": "PreToolUse",
                        "updatedInput": Value::Object(updated)
                    }
                });
                println!("{out}");
                0
            }
        },
        Agent::Codex => match decision {
            Decision::Allow => 0,
            Decision::Rewrite(rewritten) => {
                eprintln!(
                    "agent-hook blocked self-matching pkill/pgrep -f pattern. Re-run with bracketed pattern: {rewritten}"
                );
                2
            }
            Decision::Deny(reason) | Decision::Ask(reason) => {
                eprintln!("agent-hook blocked: {reason}");
                2
            }
        },
        Agent::OpenCode | Agent::Pi => {
            let out = match decision {
                Decision::Allow => json!({ "decision": "allow" }),
                Decision::Deny(reason) => json!({ "decision": "deny", "reason": reason }),
                Decision::Ask(reason) => json!({ "decision": "ask", "reason": reason }),
                Decision::Rewrite(rewritten) => {
                    json!({ "decision": "rewrite", "command": rewritten })
                }
            };
            println!("{out}");
            0
        }
    }
}

pub fn emit_post_tool(agent: Agent) -> i32 {
    if matches!(agent, Agent::Antigravity | Agent::OpenCode | Agent::Pi) {
        println!("{{}}");
    }
    0
}

pub fn emit_session_start(agent: Agent, message: Option<&str>) -> i32 {
    match (agent, message) {
        (Agent::Antigravity, Some(msg)) if !msg.is_empty() => {
            let out = json!({
                "injectSteps": [
                    {
                        "systemMessage": {
                            "systemMessage": msg
                        }
                    }
                ]
            });
            println!("{out}");
        }
        (Agent::Antigravity, _) => {
            println!("{{}}");
        }
        (Agent::Claude | Agent::Codex | Agent::OpenCode | Agent::Pi, Some(msg))
            if !msg.is_empty() =>
        {
            println!("{msg}");
        }
        _ => {}
    }
    0
}
