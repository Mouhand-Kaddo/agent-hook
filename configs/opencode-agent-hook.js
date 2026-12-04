import { execFile, execFileSync } from "node:child_process";

const BIN = process.env.AGENT_HOOK_BIN || "agent-hook";
const MONITORED_TOOLS = new Set(["bash", "shell", "write", "edit", "patch", "apply_patch", "read"]);
const SKIPPED = Symbol("agent-hook-skipped");

function callAgentHookSync(subcmd, payload, timeout = 4000) {
  try {
    const out = execFileSync(BIN, ["--agent", "opencode", subcmd], {
      input: JSON.stringify(payload),
      encoding: "utf8",
      timeout,
      stdio: ["pipe", "pipe", "pipe"],
    }).trim();
    if (!out) {
      return subcmd === "pre-tool"
        ? { decision: "deny", reason: "agent-hook returned empty pre-tool response" }
        : null;
    }
    return JSON.parse(out);
  } catch (err) {
    if (err?.code === "ENOENT") return SKIPPED;
    if (subcmd === "pre-tool") {
      return { decision: "deny", reason: "agent-hook failed to evaluate pre-tool check" };
    }
    return null;
  }
}

function callAgentHookAsync(subcmd, payload, timeout = 30000) {
  return new Promise((resolve) => {
    const child = execFile(
      BIN,
      ["--agent", "opencode", subcmd],
      { encoding: "utf8", timeout },
      (err, stdout) => {
        if (err) {
          resolve(null);
          return;
        }
        const trimmed = String(stdout || "").trim();
        try {
          resolve(trimmed ? JSON.parse(trimmed) : null);
        } catch {
          resolve(null);
        }
      }
    );
    if (child.stdin) {
      child.stdin.on("error", () => {});
      child.stdin.end(JSON.stringify(payload));
    }
  });
}

function enforcePreTool(tool, inputObj, sessionID, directory) {
  const name = String(tool || "").toLowerCase();
  if (!MONITORED_TOOLS.has(name)) return;

  const res = callAgentHookSync("pre-tool", {
    hook_event_name: "PreToolUse",
    tool_name: name,
    tool_input: inputObj || {},
    session_id: sessionID,
    cwd: directory || process.cwd(),
  });
  if (res === SKIPPED) return;

  if (res && typeof res === "object" && res.decision === "allow") return;
  if (
    res &&
    typeof res === "object" &&
    res.decision === "rewrite" &&
    typeof res.command === "string" &&
    inputObj
  ) {
    inputObj.command = res.command;
    return;
  }
  const reason =
    res && typeof res === "object" && (res.decision === "deny" || res.decision === "ask")
      ? res.reason || "policy violation"
      : "invalid agent-hook pre-tool verdict";
  throw new Error(`agent-hook blocked: ${reason}`);
}

async function handleIdleStopCheck(sessionID, directory, showToast) {
  const res = await callAgentHookAsync(
    "stop-check",
    {
      session_id: sessionID || "opencode",
      cwd: directory || process.cwd(),
    },
    30000
  );
  if (res?.decision === "block" && res.reason && typeof showToast === "function") {
    try {
      await showToast(String(res.reason).slice(0, 300));
    } catch {}
  }
}

export const AgentHookPlugin = async ({ client, directory } = {}) => {
  return {
    "tool.execute.before": async (input, output) => {
      enforcePreTool(input?.tool, output?.args, input?.sessionID, directory);
    },

    event: async ({ event }) => {
      if (event?.type !== "session.idle") return;
      await handleIdleStopCheck(
        event?.properties?.sessionID,
        directory,
        client?.tui?.showToast
          ? (message) =>
              client.tui.showToast({
                body: { title: "agent-hook stop-check", message, variant: "warning" },
              })
          : undefined
      );
    },
  };
};

async function setup(ctx) {
  const resolveDir = (event) =>
    event?.directory || ctx?.location?.directory || ctx?.directory || process.cwd();

  if (ctx?.tool?.hook) {
    await ctx.tool.hook("execute.before", async (event) => {
      const payload = event?.input ?? event?.args;
      enforcePreTool(
        event?.tool,
        payload,
        event?.sessionID,
        resolveDir(event)
      );
    });
  }

  const toastFn = ctx?.ui?.toast
    ? (message) => ctx.ui.toast({ title: "agent-hook stop-check", message, variant: "warning" })
    : undefined;

  if (typeof ctx?.event?.subscribe === "function") {
    (async () => {
      try {
        const sub = await ctx.event.subscribe();
        const stream = sub?.stream ?? sub;
        if (!stream || typeof stream[Symbol.asyncIterator] !== "function") return;
        for await (const item of stream) {
          const ev = item?.event ?? item;
          if (ev?.type === "session.idle") {
            await handleIdleStopCheck(
              ev?.properties?.sessionID || ev?.sessionID,
              resolveDir(ev),
              toastFn
            );
          }
        }
      } catch {}
    })();
  } else if (typeof ctx?.events?.on === "function") {
    ctx.events.on("session.idle", async (event) => {
      await handleIdleStopCheck(
        event?.properties?.sessionID || event?.sessionID,
        resolveDir(event),
        toastFn
      );
    });
  } else if (typeof ctx?.event?.on === "function") {
    ctx.event.on("session.idle", async (event) => {
      await handleIdleStopCheck(
        event?.properties?.sessionID || event?.sessionID,
        resolveDir(event),
        toastFn
      );
    });
  }
}

export default {
  id: "agent-hook.opencode",
  server: AgentHookPlugin,
  setup,
};
