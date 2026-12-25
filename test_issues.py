import json
import os
import subprocess
import tempfile
import unittest
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

BIN = Path(__file__).resolve().parent / "target/release/agent-hook"
REPORT = """title: {title}
happened: The suite failed, then passed unchanged
reproduce: run `make test` $(five) times
cost: 10 minutes and 3 reruns
"""


class Issues(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.base = Path(tmp.name).resolve()
        self.repo = self.base / "shop"
        self.repo.mkdir()
        self.env = dict(
            os.environ,
            XDG_DATA_HOME=str(self.base / "data"),
            GIT_CONFIG_NOSYSTEM="1",
            GIT_CONFIG_GLOBAL=os.devnull,
        )
        self.git("init", "-q")
        self.git(
            "-c",
            "user.name=Test",
            "-c",
            "user.email=test@example.invalid",
            "commit",
            "-q",
            "--allow-empty",
            "-m",
            "base",
        )

    def git(self, *args):
        subprocess.run(["git", *args], cwd=self.repo, env=self.env, check=True)

    def issue(self, *args, report="", cwd=None, code=0):
        result = subprocess.run(
            [BIN, "issue", *args],
            check=False,
            cwd=cwd or self.repo,
            env=self.env,
            input=report,
            capture_output=True,
            text=True,
        )
        self.assertEqual(result.returncode, code, result.stderr)
        return result.stdout if code == 0 else result.stderr

    def test_add_list_show_close(self):
        self.assertIn("No issues", self.issue("list"))
        added = self.issue("add", report=REPORT.format(title="Flaky login test"))
        self.assertEqual(added, "Filed #1: Flaky login test\n")
        self.assertIn("shop  Flaky login test", self.issue("list"))
        shown = self.issue("show", "1")
        self.assertIn("run `make test` $(five) times", shown)
        self.assertIn("10 minutes and 3 reruns", shown)

        self.issue("close", "1", code=2)
        self.issue("close", "1", "pinned", "the clock", code=2)
        self.issue("close", "1", "wontfix", code=2)
        self.assertIn("Flaky login test", self.issue("list"))

        self.issue("close", "#1", "fixed", "pinned", "the clock")
        self.assertIn("No issues", self.issue("list"))
        self.assertIn("[fixed]", self.issue("list", "--all"))
        self.assertIn("as fixed: pinned the clock", self.issue("show", "1"))
        self.issue("close", "1", "wontfix", "changed my mind", code=2)

    def test_reads_issues_closed_before_reasons_existed(self):
        self.issue("add", report=REPORT.format(title="Old one"))
        self.issue("close", "1", "wontfix", "rare")
        stored = self.base / "data/agent-hook/issues/1.json"
        issue = json.loads(stored.read_text())
        del issue["close_reason"]
        stored.write_text(json.dumps(issue))
        self.assertIn("[closed]", self.issue("list", "--all"))
        self.assertIn("ago: rare", self.issue("show", "1"))

    def test_worktree_issue_names_the_main_checkout(self):
        worktree = self.base / "wt-42"
        self.git("worktree", "add", "-q", str(worktree))
        self.issue("add", report=REPORT.format(title="Stale docs"), cwd=worktree)
        self.assertIn(f"{self.repo} at ", self.issue("show", "1"))

    def test_rejects_incomplete_reports_and_secrets(self):
        self.assertIn(
            "reproduce, cost",
            self.issue("add", report="title: x\nhappened: y\n", code=2),
        )
        key = "sk-ant-" + "1234567890abcdef1234567890"
        self.assertIn(
            "secret", self.issue("add", report=REPORT.format(title=key), code=2)
        )
        self.assertIn("No issues", self.issue("list"))

    def test_parallel_agents_get_distinct_numbers(self):
        with ThreadPoolExecutor(16) as pool:
            list(
                pool.map(
                    lambda n: self.issue("add", report=REPORT.format(title=f"t{n}")),
                    range(40),
                )
            )
        self.assertEqual(len(self.issue("list").splitlines()), 40)


if __name__ == "__main__":
    unittest.main()
