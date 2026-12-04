# agent-hook

Fast (~1.4 ms via `/bin/sh -c`, ~0.6 ms direct exec), single-binary Rust hook engine shared across **Claude Code**, **Antigravity**, **Codex CLI**, **OpenCode**, and **Pi**.

## Features

1. **Unified PreToolUse / PostToolUse safety & rewrite engine (`pre-tool`, `post-tool`)**
   - Quote-aware shell pipeline parser (unwraps `sudo`, `env`, `sh -c`, `bash -c`, `eval`) with real JSON decoding (blocks `\u0072m` escape bypasses, avoids false positives like `echo "rm -rf /"`).
   - Blocks catastrophic `rm -rf /`, disk formatting (`mkfs`, `dd of=/dev/...`, `> /dev/...`), `curl|bash`, `git push --force main`, `git reset --hard`, `git clean -fd`, `.env`/private-key modifications, and hardcoded secrets (`AKIA...`, private keys, API keys).
   - Built-in `pkill -f` / `pgrep -f` self-match rewriter (`manage.py` → `[m]anage.py` / `\[m]anage.py`) with 100% parity with `guard_self_match.py`, emitting `updatedInput` (Claude Code), `overwrite` (Antigravity), in-place mutation (OpenCode & Pi), or safe-command guidance (Codex).
   - Optional append-only JSONL `PostToolUse` audit log via `~/.config/agent-hook/rules.json`.
2. **Cached `session-start`**
   - Pure-filesystem `.git` & worktree detection (zero subprocesses), FNV-1a cache key with TTL, atomic cache writes, and `--worker` / `AGENT_HOOK_WORKER=1` skip for worker lanes (~0.7 ms warm hit).
3. **Deterministic output compaction (`compact`)**
   - `cmd 2>&1 | agent-hook compact [--mode auto|pytest|cargo|jest|make|diff]` (or `--hook` as an optional Claude Code `PostToolUse` Bash hook): strips ECMA-48 ANSI escapes, collapses `\r` progress redraws, collapses lockfile/minified diff hunks, and collapses repetitive passing lines while preserving every failure/guard-word and `file:line` line verbatim (consecutive identical copies collapse to first + count + last; ~1.1–1.6 ms per log family; fails open on > 4 MiB, non-UTF-8, or NUL bytes).
4. **Prompt-cache prefix auditing (`prefix-audit`)**
   - `agent-hook prefix-audit [--json] [--pricing anthropic|openai|gemini] [--read R --write W] [--check] FILE`: scans instruction files (`CLAUDE.md`, `AGENTS.md`, hook outputs) for volatile spans (timestamps, UUIDs, Unix epochs, PIDs, random `/tmp` paths, `git status` lines) and analyzes Anthropic/OpenAI/Gemini JSONL API traces for cache invalidations, causes (`system-edit`, `tool-reorder`, `tool-change`, `history-edit`, `model-change`), and cost multipliers (~0.6 ms `--check`, ~4.3 ms per 0.6 MB trace).
5. **Config & installation validator (`check`)**
   - `agent-hook check [--config PATH] [--rules-only] [--json]`: strictly validates `rules.json` (rejecting unknown keys, duplicate keys, and invalid `ask_fallback` values) and checks installed hook configs across Claude Code, Antigravity, Codex, OpenCode, and Pi.
6. **Host resource guardrails (`gate`, `sqlite-backup`)**
   - `agent-hook gate --max-psi 40 --slots 2 -- <cmd...>`: gates heavy parallel builds on Linux `/proc/pressure/cpu` `some avg10` + `flock` slot semaphore (prevents thundering herd across concurrent agent worktrees).
   - `agent-hook sqlite-backup <src.db> <dest.db.zst>`: WAL-checked `VACUUM INTO` (bounded `PRAGMA cache_size`) + `zstd` + atomic `rename()`.

## Build & Test

```bash
cargo test
cargo build --release
python3 bench_eval.py
```

## Agent Configs (`configs/`)

- **Claude Code:** merge `configs/claude-settings.json` into `~/.claude/settings.json`
- **Antigravity:** copy `configs/antigravity-hooks.json` to `~/.gemini/config/hooks.json`
- **Codex CLI:** merge `configs/codex-hooks.json` into `~/.codex/hooks.json`
- **OpenCode:** copy `configs/opencode-agent-hook.js` to `~/.config/opencode/plugins/agent-hook.js`
- **Pi:** copy `configs/pi-agent-hook.ts` to `~/.pi/agent/extensions/agent-hook.ts`
- **Shared rules:** copy `configs/rules.json` to `~/.config/agent-hook/rules.json`
