// @ts-nocheck
import { execFileSync } from "node:child_process";

const BIN = process.env.AGENT_HOOK_BIN || "agent-hook";
const MONITORED_TOOLS = new Set(["bash", "write", "edit", "read"]);

function callAgentHook(subcmd, payload, timeout = 4000) {
  try {
    const out = execFileSync(BIN, ["--agent", "pi", subcmd], {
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

export default function (pi) {
  let stopHookActive = false;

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

  pi.on("agent_before_settle", (event, ctx) => {
    const res = callAgentHook(
      "stop-check",
      {
        session_id: ctx?.sessionManager?.getSessionId?.() || "pi",
        stop_hook_active: stopHookActive,
        cwd: ctx?.cwd || process.cwd(),
      },
      30000
    );
    if (res?.decision === "block" && res.reason) {
      stopHookActive = true;
      return {
        entries: [
          ...(event?.entries || []),
          {
            type: "custom_message",
            customType: "agent-hook-stop-check",
            content: res.reason,
            display: true,
          },
        ],
        continue: true,
      };
    }
    stopHookActive = false;
  });

  pi.on("agent_settled", () => {
    stopHookActive = false;
  });
}
