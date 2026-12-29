"""Section F self-check: one GREEN fixture repo that passes every group.

`_e2e/green/` is a tiny but complete rust-pypi-app repo: it satisfies every
rule in groups 1-9, including the draft ci.toml's own `[[exceptions]]`
pattern (a tracked `ci.sh` that GEN-005 would otherwise flag, approved via
a non-expired exception).
"""

from __future__ import annotations

import io
import os
import shutil
import subprocess
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from unittest import mock

from ci_lint.cli import main as cli_main
from ci_lint.finding import Status
from ci_lint.precheck import LOCAL_SKIPPED_CHECKS, has_violations, render_text, run_precheck
from ci_lint.proc import run_captured
from ci_lint.tests.helpers import fixture, requires_yaml_tooling

# What keeps precheck fast: it is local, and starts a fixed handful of `git`
# read-only commands however large the repository is. Wall-clock budgets failed on
# loaded hosts (forge-ci/ci.yml#546, #701), so the causes are asserted instead.
_GIT_LISTING = {"rev-parse", "ls-files", "merge-base", "diff", "ls-tree", "cat-file"}
_MAX_PROCESSES = 10  # One inventory per precheck, plus rule-specific queries.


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


_NO_CITOML_ATTESTATIONS = """\
version: 1
lanes:
  rust:
    run: [soldr, lint]
    stage: lint
gates:
  rust/all/lint: {lane: rust}
jobs:
  ci.yml:lint:
    - rust/all/lint
"""

_NO_CITOML_WORKFLOW = """\
name: ci
on:
  push:
    branches: [main]
  pull_request:
jobs:
  verify:
    runs-on: ubuntu-24.04
    outputs:
      skip_lint: ${{ steps.verify.outputs.skip_lint }}
    steps:
      - id: verify
        run: python3 -m ci_lint local-gate verify --repo . --trust --github-output
  select-pool:
    runs-on: ubuntu-24.04
    outputs:
      runs-on: ${{ steps.pool.outputs.runs-on }}
    steps:
      - id: pool
        run: echo "runs-on=ubuntu-24.04" >> "$GITHUB_OUTPUT"
  lint:
    needs: [verify, select-pool]
    if: ${{ !cancelled() && needs.verify.outputs.skip_lint != 'true' }}
    runs-on: ubuntu-24.04
    steps:
      - run: cargo clippy --workspace
"""


def _init_repo_with_origin_main(root: Path) -> None:
    (root / "README.md").write_text("# demo\n", encoding="utf-8")
    for args in (
        ["init", "-q", "-b", "main"],
        ["config", "user.name", "Test"],
        ["config", "user.email", "test@example.com"],
        ["add", "README.md"],
        ["commit", "-q", "-m", "base"],
    ):
        assert run_captured(["git", "-C", str(root), *args]).ok
    head = run_captured(["git", "-C", str(root), "rev-parse", "HEAD"]).stdout.strip()
    assert run_captured(["git", "-C", str(root), "update-ref", "refs/remotes/origin/main", head]).ok


class MissingCiTomlRulesTest(unittest.TestCase):
    """forge-ci/soldr#5888: repositories without `ci.toml` must still run
    GATE-008 (`check_gate_008_repo`) and GEN-039 (`check_gen_039`) under
    `ci-lint precheck` alongside the missing-`ci.toml` finding."""

    @requires_yaml_tooling
    def test_workflow_only_is_opt_in_and_never_masks_invalid_contracts(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _init_repo_with_origin_main(root)
            workflows = root / ".github" / "workflows"
            workflows.mkdir(parents=True)
            (workflows / "ci.yml").write_text(
                _NO_CITOML_WORKFLOW.replace("cargo clippy --workspace", "soldr lint"), encoding="utf-8"
            )
            assert run_captured(["git", "-C", str(root), "add", "-A"]).ok
            args = ["precheck", "--local", "--repo", str(root)]
            with redirect_stdout(io.StringIO()) as output:
                self.assertEqual(1, cli_main(args))
            self.assertIn("CT-002", output.getvalue())
            with redirect_stdout(io.StringIO()) as output:
                self.assertEqual(0, cli_main([*args, "--workflow-only"]))
            self.assertNotIn("CT-002", output.getvalue())
            (root / "ci.toml").write_text("schema = [", encoding="utf-8")
            with redirect_stdout(io.StringIO()) as output:
                self.assertEqual(1, cli_main([*args, "--workflow-only"]))
            self.assertIn("CT-002", output.getvalue())

    @requires_yaml_tooling
    def test_contractless_commands_report_both_rules_once(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _init_repo_with_origin_main(root)
            (root / "local-gate.toml").write_text(
                '[gate]\nmode = "shadow"\nrun = ["soldr", "lint"]\n', encoding="utf-8"
            )
            (root / "ci-attestations.yml").write_text(_NO_CITOML_ATTESTATIONS, encoding="utf-8")
            workflows = root / ".github" / "workflows"
            workflows.mkdir(parents=True)
            (workflows / "ci.yml").write_text(_NO_CITOML_WORKFLOW, encoding="utf-8")
            assert run_captured(["git", "-C", str(root), "add", "-A"]).ok
            for command in (["local-gate", "lint"], ["precheck", "--workflow-only", "--local"]):
                with self.subTest(command=command), redirect_stdout(io.StringIO()) as output:
                    self.assertEqual(1, cli_main([*command, "--repo", str(root)]))
                    report = output.getvalue()
                    self.assertNotIn("CT-002", report)
                    for rule in ("GEN-039", "GATE-008"):
                        self.assertEqual(1, report.count(f"[{rule}] VIOLATION"), report)

    @requires_yaml_tooling
    def test_precheck_runs_gate_008_and_gen_039_without_ci_toml(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "repo"
            root.mkdir()
            _init_repo_with_origin_main(root)
            (root / "ci-attestations.yml").write_text(_NO_CITOML_ATTESTATIONS, encoding="utf-8")
            wf_dir = root / ".github" / "workflows"
            wf_dir.mkdir(parents=True)
            (wf_dir / "ci.yml").write_text(_NO_CITOML_WORKFLOW, encoding="utf-8")
            assert run_captured(["git", "-C", str(root), "add", "-A"]).ok

            result = run_precheck(root, local=True)

        self.assertIsNone(result.ci)
        self.assertTrue(
            any(f.rule == "CT-002" and f.path == "ci.toml" for f in result.findings),
            msg=render_text(result),
        )
        gate_008 = [
            f
            for f in result.findings
            if f.rule == "GATE-008" and f.status == Status.VIOLATION and "unskip-gated-lint-pool" in f.message
        ]
        self.assertEqual(1, len(gate_008), msg=render_text(result))
        gen_039 = [
            f
            for f in result.findings
            if f.rule == "GEN-039" and f.status == Status.VIOLATION and "`cargo clippy`" in f.message
        ]
        self.assertEqual(1, len(gen_039), msg=render_text(result))

    @requires_yaml_tooling
    def test_precheck_does_not_duplicate_gate_008_or_gen_039_with_ci_toml(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "repo"
            shutil.copytree(fixture("_e2e", "green"), root)
            _init_repo_with_origin_main(root)
            (root / "ci-attestations.yml").write_text(_NO_CITOML_ATTESTATIONS, encoding="utf-8")
            (root / ".github" / "workflows" / "ci.yml").write_text(_NO_CITOML_WORKFLOW, encoding="utf-8")
            assert run_captured(["git", "-C", str(root), "add", "-A"]).ok

            result = run_precheck(root, local=True)

        self.assertIsNotNone(result.ci)
        gate_008 = [
            f
            for f in result.findings
            if f.rule == "GATE-008" and f.status == Status.VIOLATION and "unskip-gated-lint-pool" in f.message
        ]
        self.assertEqual(1, len(gate_008), msg=render_text(result))
        gen_039 = [
            f
            for f in result.findings
            if f.rule == "GEN-039" and f.status == Status.VIOLATION and "`cargo clippy`" in f.message
        ]
        self.assertEqual(1, len(gen_039), msg=render_text(result))


if __name__ == "__main__":
    unittest.main()
