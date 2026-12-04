import { execFileSync } from "node:child_process";

const BIN = process.env.AGENT_HOOK_BIN || "agent-hook";
const MONITORED_TOOLS = new Set(["bash", "write", "edit", "read"]);

function callAgentHook(subcmd, payload, timeout = 4000) {
  try {
    const out = execFileSync(BIN, ["--agent", "opencode", subcmd], {
      input: JSON.stringify(payload),
      encoding: "utf8",
      timeout,
      stdio: ["pipe", "pipe", "pipe"],
    }).trim();
    return out ? JSON.parse(out) : null;
  } catch {
    return null;
  }
}

export const AgentHookPlugin = async ({ client, directory } = {}) => {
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

    event: async ({ event }) => {
      if (event?.type !== "session.idle") return;
      const res = callAgentHook(
        "stop-check",
        {
          session_id: event?.properties?.sessionID || "opencode",
          cwd: directory || process.cwd(),
        },
        30000
      );
      if (res?.decision === "block" && res.reason && client?.tui?.showToast) {
        try {
          await client.tui.showToast({
            body: {
              title: "agent-hook stop-check",
              message: String(res.reason).slice(0, 300),
              variant: "warning",
            },
          });
        } catch {}
      }
    },
  };
};

export default {
  id: "agent-hook.opencode",
  server: AgentHookPlugin,
  setup() {},
};
