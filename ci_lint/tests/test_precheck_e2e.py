"""Section F self-check: one GREEN fixture repo that passes every group.

`_e2e/green/` is a tiny but complete rust-pypi-app repo: it satisfies every
rule in groups 1-9, including the draft ci.toml's own `[[exceptions]]`
pattern (a tracked `ci.sh` that GEN-005 would otherwise flag, approved via
a non-expired exception).
"""

from __future__ import annotations

import os
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from ci_lint.finding import Status
from ci_lint.precheck import LOCAL_SKIPPED_CHECKS, has_violations, render_text, run_precheck
from ci_lint.proc import run_captured
from ci_lint.tests.helpers import fixture, requires_yaml_tooling

# What keeps precheck fast: it is local, and starts a fixed handful of `git`
# read-only commands however large the repository is. Wall-clock budgets failed on
# loaded hosts (forge-ci/ci.yml#546, #701), so the causes are asserted instead.
_GIT_LISTING = {"rev-parse", "ls-files", "merge-base", "diff", "ls-tree", "cat-file"}
_MAX_PROCESSES = 60  # 55 today; raise only for a command that cannot be shared


def _spawned_by_precheck(extra_files: int) -> list[list[str]]:
    """The argv of every process `run_precheck` starts on a copy of the green
    fixture grown by `extra_files` source files; any network connect fails."""
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp) / "repo"
        shutil.copytree(fixture("_e2e", "green"), root)
        for index in range(extra_files):
            (root / f"extra_{index}.py").write_text("X = 1\n", encoding="utf-8")
        for args in (["init", "-q"], ["add", "-A"]):
            assert run_captured(["git", "-C", str(root), *args]).ok
        spawned: list[list[str]] = []

        class Recorder(subprocess.Popen):  # type: ignore[type-arg]
            def __init__(self, args, *rest, **kwargs) -> None:  # type: ignore[no-untyped-def]
                spawned.append([str(item) for item in args])
                super().__init__(args, *rest, **kwargs)

        offline = AssertionError("precheck must not use the network")
        with mock.patch("subprocess.Popen", Recorder), mock.patch("socket.socket.connect", side_effect=offline):
            run_precheck(root, title="[ci-windows] x")
        return spawned


class EndToEndGreenFixtureTest(unittest.TestCase):
    def test_precheck_starts_only_a_bounded_number_of_git_listings(self) -> None:
        small = _spawned_by_precheck(0)
        self.assertTrue(small, "the recorder saw no process")
        for argv in small:
            self.assertEqual(Path(argv[0]).stem, "git", argv)
            self.assertTrue(_GIT_LISTING & set(argv), argv)
        self.assertLessEqual(len(small), _MAX_PROCESSES)
        # No per-file process: a repository with 40 more files starts no more.
        self.assertEqual(len(_spawned_by_precheck(40)), len(small))

    @requires_yaml_tooling
    def test_e2e_green_fixture_has_no_violations(self) -> None:
        result = run_precheck(fixture("_e2e", "green"), title="[ci-windows] x")
        violations = [f for f in result.findings if f.status == Status.VIOLATION]
        self.assertEqual([], violations, msg=render_text(result))
        self.assertFalse(has_violations(result))

    @requires_yaml_tooling
    def test_e2e_green_fixture_reports_the_ci_sh_exception(self) -> None:
        result = run_precheck(fixture("_e2e", "green"), title="[ci-windows] x")
        exceptions = [f for f in result.findings if f.status == Status.APPROVED_EXCEPTION]
        self.assertTrue(any(f.rule == "GEN-005" and f.path == "ci.sh" for f in exceptions))

    @requires_yaml_tooling
    def test_e2e_green_fixture_prints_cache_arithmetic(self) -> None:
        result = run_precheck(fixture("_e2e", "green"), title="[ci-windows] x")
        self.assertIsNotNone(result.cache_arithmetic)
        assert result.cache_arithmetic is not None
        self.assertIn("worst case", result.cache_arithmetic)


class LocalModeTest(unittest.TestCase):
    """Round-2A brief, part 2e: `--local` (or env ACT=true) must skip
    anything needing the GitHub API and say so explicitly -- never report
    it as passed."""

    @requires_yaml_tooling
    def test_default_run_has_no_local_skip_notices(self) -> None:
        with mock.patch.dict(os.environ, {}, clear=False):
            os.environ.pop("ACT", None)
            result = run_precheck(fixture("_e2e", "green"), title="x")
        self.assertFalse(result.local)
        skip_rules = {c.rule for c in LOCAL_SKIPPED_CHECKS}
        self.assertEqual(set(), {f.rule for f in result.findings} & skip_rules)

    @requires_yaml_tooling
    def test_local_flag_reports_every_skipped_check_as_needs_review(self) -> None:
        with mock.patch.dict(os.environ, {}, clear=False):
            os.environ.pop("ACT", None)
            result = run_precheck(fixture("_e2e", "green"), title="x", local=True)
        self.assertTrue(result.local)
        by_rule = {f.rule: f for f in result.findings}
        for rule in (c.rule for c in LOCAL_SKIPPED_CHECKS):
            self.assertIn(rule, by_rule, msg=render_text(result))
            f = by_rule[rule]
            self.assertEqual(Status.NEEDS_REVIEW, f.status)
            self.assertIn("skipped (local)", f.message)
        # never reported as passed, and never fails the run by itself:
        self.assertFalse(has_violations(result))

    @requires_yaml_tooling
    def test_act_true_env_triggers_local_mode_without_the_flag(self) -> None:
        with mock.patch.dict(os.environ, {"ACT": "true"}):
            result = run_precheck(fixture("_e2e", "green"), title="x", local=False)
        self.assertTrue(result.local)
        self.assertTrue(any(f.rule == "CACHE-005" for f in result.findings))


if __name__ == "__main__":
    unittest.main()
