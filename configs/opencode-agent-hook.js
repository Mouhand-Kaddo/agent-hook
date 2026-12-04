// Global OpenCode plugin delegating PreToolUse/PostToolUse checks to the
// compiled Rust `agent-hook` binary (~0.6ms direct exec, zero shell overhead).

import { execFileSync } from "node:child_process";

const BIN = process.env.AGENT_HOOK_BIN || "agent-hook";
const MONITORED_TOOLS = new Set(["bash", "write", "edit", "read"]);

function callAgentHook(subcmd, payload) {
  try {
    const out = execFileSync(BIN, ["--agent", "opencode", subcmd], {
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

export const AgentHookPlugin = async ({ directory } = {}) => {
  return {
    "tool.execute.before": async (input, output) => {
      const tool = String(input?.tool || "").toLowerCase();
      if (!MONITORED_TOOLS.has(tool)) return;

      const res = callAgentHook("pre-tool", {
        hook_event_name: "PreToolUse",
        tool_name: tool,
        tool_input: output?.args || {},
        session_id: input?.sessionID,
        cwd: directory || process.cwd(),
      });
      if (!res) return;

      if (res.decision === "rewrite" && typeof res.command === "string" && output?.args) {
        output.args.command = res.command;
      } else if (res.decision === "deny" || res.decision === "ask") {
        throw new Error(`agent-hook blocked: ${res.reason || "policy violation"}`);
      }
    },

    "tool.execute.after": async (input, output) => {
      const tool = String(input?.tool || "").toLowerCase();
      if (!MONITORED_TOOLS.has(tool) || tool === "read") return;

      callAgentHook("post-tool", {
        hook_event_name: "PostToolUse",
        tool_name: tool,
        tool_input: input?.args || output?.args || {},
        session_id: input?.sessionID,
        cwd: directory || process.cwd(),
      });
    },
  };
};

export default {
  id: "agent-hook.opencode",
  server: AgentHookPlugin,
  setup() {},
};
