// Global Pi extension delegating tool_call safety & pkill/pgrep self-match
// rewriting to the compiled Rust `agent-hook` binary (~0.6ms direct exec).
// @ts-nocheck

import { execFileSync } from "node:child_process";

const BIN = process.env.AGENT_HOOK_BIN || "agent-hook";
const MONITORED_TOOLS = new Set(["bash", "write", "edit", "read"]);

function callAgentHook(subcmd, payload) {
  try {
    const out = execFileSync(BIN, ["--agent", "pi", subcmd], {
      input: JSON.stringify(payload),
      encoding: "utf8",
      timeout: 4000,
      stdio: ["pipe", "pipe", "pipe"],
    }).trim();
    return out ? JSON.parse(out) : null;
  } catch {
    // Fail open if binary is temporarily unavailable during rebuilds
    return null;
  }
}

export default function (pi) {
  pi.on("tool_call", (event, ctx) => {
    const tool = String(event?.toolName || event?.tool || "").toLowerCase();
    if (!MONITORED_TOOLS.has(tool)) return;

    const res = callAgentHook("pre-tool", {
      hook_event_name: "PreToolUse",
      tool_name: tool,
      tool_input: event?.input || {},
      cwd: ctx?.cwd || process.cwd(),
    });
    if (!res) return;

    if (res.decision === "rewrite" && typeof res.command === "string" && event?.input) {
      event.input.command = res.command;
      return;
    }
    if (res.decision === "deny" || res.decision === "ask") {
      return {
        block: true,
        reason: `agent-hook blocked: ${res.reason || "policy violation"}`,
      };
    }
  });
}
