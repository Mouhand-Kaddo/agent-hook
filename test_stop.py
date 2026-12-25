import json
import os
import time
from datetime import datetime, timezone
from pathlib import Path
import subprocess
import tempfile
import unittest

BIN = Path(__file__).resolve().parent / "target/release/agent-hook"


class StopCheck(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        base = Path(tmp.name)
        self.repo = base / "repo"
        self.repo.mkdir()
        self.audit = base / "audit.jsonl"
        self.config = base / "rules.json"
        self.config.write_text(
            json.dumps(
                {"trusted_roots": [str(self.repo)], "audit_log": str(self.audit)}
            )
        )
        self.env = dict(
            os.environ,
            XDG_CACHE_HOME=str(base / "cache"),
            GIT_CONFIG_NOSYSTEM="1",
            GIT_CONFIG_GLOBAL=os.devnull,
        )
        self.transcript = base / "session.jsonl"
        self.git("init", "-q")
        self.file = self.repo / "old.py"
        self.file.write_text("x = 1  # type: ignore[arg-type]\ny = 2\n")
        self.git("add", "old.py")
        self.git(
            "-c",
            "user.name=Test",
            "-c",
            "user.email=test@example.invalid",
            "commit",
            "-qm",
            "base",
        )

    def git(self, *args):
        subprocess.run(["git", *args], cwd=self.repo, env=self.env, check=True)

    def stop(self, outcome, **payload):
        data = {"cwd": str(self.repo), "session_id": "test", **payload}
        result = subprocess.run(
            [BIN, "--config", self.config, "--agent", "claude", "stop-check"],
            env=self.env,
            input=json.dumps(data),
            capture_output=True,
            text=True,
            check=True,
        )
        event = json.loads(self.audit.read_text().splitlines()[-1])
        self.assertEqual(event["event"], "Stop")
        self.assertGreaterEqual(event["duration_us"], 0)
        self.assertEqual(event["outcome"], outcome, result.stdout)
        self.assertNotIn("old.py", json.dumps(event))
        if outcome in {"failed", "error"}:
            message = json.loads(result.stdout)
            self.assertEqual(message["decision"], "block")
            return message["reason"]
        self.assertEqual(result.stdout, "")

    def test_moves_edits_and_copies(self):
        self.file.rename(self.repo / "new.py")
        self.stop("passed")
        self.git("add", "-A")
        self.stop("passed")
        copy = self.repo / "copy.py"
        copy.write_text((self.repo / "new.py").read_text())
        self.assertIn("copy.py", self.stop("failed"))
        self.stop("failed")
        self.stop("recursion", stop_hook_active=True)

    def test_scope_and_cache_are_per_worker(self):
        self.file.write_text("x = 2\n")
        self.stop("passed", agent_id="one")
        self.stop("cached", agent_id="one")
        self.stop("passed", agent_id="two")
        self.stop("no_files", agent_hook={"owned_files": []})
        self.config.write_text(json.dumps({"audit_log": str(self.audit)}))
        self.stop("untrusted")

    def test_directive_changes(self):
        self.file.write_text("x = 22  # type: ignore[arg-type]\ny = 2\n")
        self.stop("passed")
        self.file.write_text("x = 22  # type: ignore[other]\ny = 2\n")
        self.assertIn("ignore[other]", self.stop("failed"))

    def test_missing_failed_and_restored_tool(self):
        (self.repo / "ruff.toml").touch()
        self.file.write_text("x = 2\n")
        tools = self.repo / ".venv/bin"
        tools.mkdir(parents=True)
        (tools / "git").symlink_to("/usr/bin/git")
        self.env["PATH"] = str(tools)
        self.stop("unavailable")
        ruff = tools / "ruff"
        ruff.symlink_to("/usr/bin/false")
        self.assertIn("failed", self.stop("failed"))
        self.stop("failed")
        ruff.unlink()
        ruff.symlink_to("/usr/bin/true")
        self.stop("passed")
        self.stop("cached")
        ruff.unlink()
        self.stop("unavailable")

    def test_only_isolated_owned_files_can_change(self):
        (self.repo / "Cargo.toml").write_text(
            '[package]\nname="fixture"\nedition="2024"\n'
        )
        mine = self.repo / "mine.rs"
        other = self.repo / "other.rs"
        original = "fn main( ) {}\n"
        mine.write_text(original)
        other.write_text(original)
        self.stop("failed")
        self.assertEqual(mine.read_text(), original)
        scope = {"owned_files": ["mine.rs"]}
        self.assertNotIn("other.rs", self.stop("failed", agent_hook=scope))
        self.assertEqual(mine.read_text(), original)
        scope["isolated"] = True
        self.stop("passed", agent_hook=scope)
        self.assertEqual(mine.read_text(), "fn main() {}\n")
        self.assertEqual(other.read_text(), original)
        self.stop("error", agent_hook={"isolated": True})
        mine.unlink()
        mine.symlink_to(other)
        self.stop("no_files", agent_hook=scope)
        self.assertEqual(other.read_text(), original)

    def tool_call(self, name, tool_input, started, finished, is_error=False, log=None):
        log = log or self.transcript
        log.parent.mkdir(parents=True, exist_ok=True)
        call_id = f"call-{started}-{name}"
        with log.open("a") as lines:
            for kind, at, block in [
                (
                    "assistant",
                    started,
                    {"type": "tool_use", "id": call_id, "name": name, "input": tool_input},
                ),
                (
                    "user",
                    finished,
                    {"type": "tool_result", "tool_use_id": call_id, "is_error": is_error},
                ),
            ]:
                timestamp = datetime.fromtimestamp(at, timezone.utc).isoformat()
                entry = {
                    "type": kind,
                    "timestamp": timestamp.replace("+00:00", "Z"),
                    "message": {"content": [block]},
                }
                lines.write(json.dumps(entry) + "\n")

    def session_stop(self, outcome, **payload):
        return self.stop(outcome, transcript_path=str(self.transcript), **payload)

    def dirty(self, name):
        path = self.repo / name
        path.write_text("x = 1  # noqa: E501\n")
        return path

    def test_file_dirty_before_the_session_is_not_reported(self):
        self.dirty("yours.py")
        later = time.time() + 5
        self.tool_call("Bash", {"command": "cat yours.py"}, later, later + 1)
        self.session_stop("no_files")

    def test_only_the_files_the_session_edited_are_reported(self):
        self.dirty("yours.py")
        mine = self.dirty("mine.py")
        later = time.time() + 5
        self.tool_call("Edit", {"file_path": str(mine)}, later, later + 1)
        reason = self.session_stop("failed")
        self.assertIn("mine.py", reason)
        self.assertNotIn("yours.py", reason)

    def test_refused_edit_does_not_make_a_file_the_sessions(self):
        yours = self.dirty("yours.py")
        later = time.time() + 5
        self.tool_call("Edit", {"file_path": str(yours)}, later, later + 1, True)
        self.session_stop("no_files")

    def test_file_written_while_a_command_ran_is_reported(self):
        started = time.time() - 1
        self.dirty("generated.py")
        self.tool_call("Bash", {"command": "./generate"}, started, time.time() + 1)
        self.assertIn("generated.py", self.session_stop("failed"))

    def test_file_moved_by_a_command_is_reported(self):
        old = self.dirty("before.py")
        os.utime(old, (1, 1))
        started = time.time() - 1
        old.rename(self.repo / "after.py")
        self.tool_call("Bash", {"command": "mv b* a*"}, started, time.time() + 1)
        self.assertIn("after.py", self.session_stop("failed"))

    def test_long_command_must_name_a_file_changed_meanwhile(self):
        started = time.time() - 300
        self.dirty("yours.py")
        self.tool_call("Bash", {"command": "pytest"}, started, time.time() + 1)
        self.session_stop("no_files")
        self.tool_call(
            "Bash", {"command": "slow-fix yours.py"}, started + 1, time.time() + 1
        )
        self.assertIn("yours.py", self.session_stop("failed"))

    def test_background_command_is_followed_after_it_returns(self):
        started = time.time() - 300
        self.dirty("built.py")
        command = {"command": "build > built.py", "run_in_background": True}
        self.tool_call("Bash", command, started, started + 1)
        self.assertIn("built.py", self.session_stop("failed"))

    def test_subagent_edits_belong_to_the_session_and_to_that_subagent_only(self):
        mine = self.dirty("mine.py")
        later = time.time() + 5
        self.tool_call("Bash", {"command": "true"}, later, later + 1)
        subagents = self.transcript.with_suffix("") / "subagents"
        self.tool_call(
            "Write",
            {"file_path": str(mine)},
            later,
            later + 1,
            log=subagents / "agent-writer.jsonl",
        )
        self.tool_call(
            "Bash",
            {"command": "cat mine.py"},
            later,
            later + 1,
            log=subagents / "agent-reader.jsonl",
        )
        self.assertIn("mine.py", self.session_stop("failed"))
        self.assertIn("mine.py", self.session_stop("failed", agent_id="writer"))
        self.session_stop("no_files", agent_id="reader")

    def test_codex_file_changes_and_commands_are_read(self):
        mine = self.dirty("mine.py")
        ran = self.dirty("ran.py")
        os.utime(mine, (1, 1))
        now = int(time.time() * 1000)
        items = [
            (
                {
                    "type": "FileChange",
                    "status": "completed",
                    "changes": {str(mine): {"type": "update"}},
                },
                now + 5000,
            ),
            (
                {"type": "CommandExecution", "command": ["bash", "-lc", "sed -i s/a/b/ ran.py"]},
                now - 1000,
            ),
        ]
        with self.transcript.open("w") as lines:
            for item, started in items:
                payload = {
                    "type": "item_completed",
                    "item": item,
                    "started_at_ms": started,
                    "completed_at_ms": started + 2000,
                }
                lines.write(json.dumps({"type": "event_msg", "payload": payload}) + "\n")
        reason = self.session_stop("failed")
        self.assertIn("mine.py", reason)
        self.assertIn(ran.name, reason)

    def test_unknown_transcript_checks_every_dirty_file(self):
        self.dirty("some.py")
        self.transcript.write_text('{"step_index": 1}\n')
        self.assertIn("some.py", self.session_stop("failed"))
        self.transcript.unlink()
        self.assertIn("some.py", self.session_stop("failed"))

    def test_answered_report_is_not_repeated_until_it_changes(self):
        self.dirty("mine.py")
        self.stop("failed")
        self.stop("failed")
        self.stop("recursion", stop_hook_active=True)
        self.stop("answered")
        self.stop("answered")
        self.dirty("another.py")
        self.assertIn("another.py", self.stop("failed"))
        self.stop("recursion", stop_hook_active=True)
        self.stop("answered")
        (self.repo / "mine.py").unlink()
        (self.repo / "another.py").unlink()
        self.stop("no_files")
        self.dirty("mine.py")
        self.dirty("another.py")
        self.stop("failed")


if __name__ == "__main__":
    unittest.main()
