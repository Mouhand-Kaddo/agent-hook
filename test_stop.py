import json
import os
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
        if outcome in {"failed", "error", "unavailable"}:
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
        self.assertIn("unavailable", self.stop("unavailable"))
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


if __name__ == "__main__":
    unittest.main()
