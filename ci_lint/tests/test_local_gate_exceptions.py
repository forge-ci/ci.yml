"""`ci-lint local-gate lint` honours dated `[[exceptions]]`, as `precheck` does."""

from __future__ import annotations

import contextlib
import datetime
import io
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from ci_lint import cli, exceptions
from ci_lint.proc import run_captured

GATE = '[gate]\nrun = ["soldr", "lint", "--check"]\nverify = "ci.yml:verify"\nmode = "enforce"\n'
WORKFLOW = """name: ci
on: [pull_request]
permissions:
  contents: read
jobs:
  verify:
    runs-on: ubuntu-24.04
    timeout-minutes: 5
    steps:
      - run: echo ok
      - run: tool --act "${ACT:-}"
"""
CI_TOML = """schema = 3
profile = "rust-app"

[[exceptions]]
rule = "ACT-003"
path = ".github/workflows/ci.yml"
reason = "a local replay needs it"
issue = "https://github.com/forge-ci/ci.yml/issues/226"
expires = "2027-03-31"
"""


class LocalGateExceptionTests(unittest.TestCase):
    def lint(self, ci_toml: str, today: datetime.date) -> str:
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            (repo / ".github" / "workflows").mkdir(parents=True)
            (repo / ".github" / "workflows" / "ci.yml").write_text(WORKFLOW, encoding="utf-8")
            (repo / "local-gate.toml").write_text(GATE, encoding="utf-8")
            (repo / "ci.toml").write_text(ci_toml, encoding="utf-8")
            run_captured(["git", "init", "-q"], cwd=repo)
            run_captured(["git", "add", "-A"], cwd=repo)
            out = io.StringIO()
            with mock.patch.object(exceptions, "clock", lambda: today), contextlib.redirect_stdout(out):
                cli.main(["local-gate", "lint", "--repo", str(repo)])
            return out.getvalue()

    def test_without_an_exception_the_finding_is_a_violation(self) -> None:
        out = self.lint(CI_TOML.split("[[exceptions]]")[0], datetime.date(2027, 1, 2))
        self.assertIn("[ACT-003] VIOLATION", out)

    def test_a_current_exception_covers_the_finding(self) -> None:
        out = self.lint(CI_TOML, datetime.date(2027, 1, 2))
        self.assertIn("[ACT-003]", out)
        self.assertNotIn("[ACT-003] VIOLATION", out)

    def test_an_expired_exception_does_not(self) -> None:
        out = self.lint(CI_TOML, datetime.date(2027, 4, 1))
        self.assertIn("[ACT-003] VIOLATION", out)
        self.assertIn("[CT-005] VIOLATION", out)


if __name__ == "__main__":
    unittest.main()
