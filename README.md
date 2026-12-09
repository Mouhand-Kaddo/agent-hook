# agent-hook

One Rust binary that hooks **Claude Code**, **Antigravity**, **Codex CLI**, **OpenCode** and **Pi**. About 0.5 ms per call.

## Subcommands

- `pre-tool` checks a tool call before it runs.
  - Rewrites `pkill -f` / `pgrep -f` patterns so they cannot match the calling shell (`manage.py` becomes `[m]anage.py`).
  - Denies `rm -rf` on `/`, `~` and system directories, disk formatting, `dd` to block devices, `git push --force` to main/master, `git reset --hard`, `git clean -fd`, and a download piped into an interpreter that executes stdin (`curl … | bash`). A download piped into a program that only parses it (`curl … | python3 -c …`) is allowed.
  - Denies reading or writing `.env` files and private keys, and writing API keys into files. `.env.*.example` templates and public certificates stay readable.
  - Logs each decision to the `audit_log` path in `rules.json`.
- `stop-check` runs when the agent finishes a turn, only in repos under `trusted_roots`.
  - Formats and lint-fixes the files changed in the repo (ruff, biome or prettier + eslint, gofmt + go vet, rustfmt), using the tools the repo is configured for.
  - Sends remaining errors and newly added suppression comments back to the agent.
  - Skips untracked dependency and build folders (`node_modules`, `.venv`, `target`, `dist`, `build`).
- `statusline` prints the Claude Code status line.

## Build and test

```bash
cargo test
cargo build --release
python3 bench_eval.py
```

## Install

Copy `target/release/agent-hook` onto `PATH`, then:

- **Shared rules:** copy `configs/rules.json` to `~/.config/agent-hook/rules.json` and list your project folders in `trusted_roots`.
- **Claude Code:** merge `configs/claude-settings.json` into `~/.claude/settings.json`.
- **Antigravity:** copy `configs/antigravity-hooks.json` to `~/.gemini/config/hooks.json`.
- **Codex CLI:** merge `configs/codex-hooks.json` into `~/.codex/hooks.json`.
- **OpenCode:** copy `configs/opencode-agent-hook.js` to `~/.config/opencode/plugins/agent-hook.js`.
- **Pi:** copy `configs/pi-agent-hook.ts` to `~/.pi/agent/extensions/agent-hook.ts`.
