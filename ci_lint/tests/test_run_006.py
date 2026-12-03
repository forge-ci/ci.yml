"""RUN-006 (forge-ci/ci.yml#629): pool-routing and fast merge-queue
administrative decision-maker jobs must route through the
`vars.FORGE_QUICK_LABELS` kill switch -- ci_lint/rules/forge_quick.py."""

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from ci_lint.finding import Finding, Status
from ci_lint.precheck import YAML_DEPENDENT_RULES, run_precheck
from ci_lint.rules.forge_quick import check_run_004, check_run_006
from ci_lint.tests.helpers import requires_yaml_tooling

KILL = "${{ vars.FORGE_QUICK_LABELS != '' && fromJSON(vars.FORGE_QUICK_LABELS) || 'ubuntu-24.04' }}"
KILL_FORK_GUARD = (
    "${{ vars.FORGE_QUICK_LABELS != '' && "
    "(github.event_name != 'pull_request' || github.event.pull_request.head.repo.full_name == github.repository) "
    "&& fromJSON(vars.FORGE_QUICK_LABELS) || 'ubuntu-24.04' }}"
)
POOL_LABELS = "${{ vars.FORGE_POOL_LABELS != '' && fromJSON(vars.FORGE_POOL_LABELS) || 'ubuntu-24.04' }}"
POOL_SELECT = "forge-ci/ci.yml/actions/pool-select@f8fc3b6771d6fb9ca5444d86e7a88ef04a3057b7"

MINIMAL_CI_TOML = """\
schema = 3
profile = "github-action"
linter = "forge-ci/ci.yml@f8fc3b6771d6fb9ca5444d86e7a88ef04a3057b7"

[flow]
default-branch = "main"
workflows = ["ci.yml"]
"""


def _check(jobs: str) -> list[Finding]:
    with tempfile.TemporaryDirectory() as tmp:
        wf_dir = Path(tmp) / ".github" / "workflows"
        wf_dir.mkdir(parents=True)
        (wf_dir / "ci.yml").write_text(
            f"name: ci\non: [push, pull_request, merge_group]\njobs:\n{jobs}",
            encoding="utf-8",
        )
        return check_run_006(Path(tmp))


@requires_yaml_tooling
class Run006Test(unittest.TestCase):
    def test_pool_select_on_hardcoded_hosted_is_violation(self) -> None:
        jobs = (
            "  pool:\n"
            "    runs-on: ubuntu-24.04\n"
            "    timeout-minutes: 2\n"
            "    steps:\n"
            f"      - uses: {POOL_SELECT}\n"
        )
        findings = _check(jobs)
        self.assertEqual(1, len(findings))
        f = findings[0]
        self.assertEqual("RUN-006", f.rule)
        self.assertEqual(Status.VIOLATION, f.status)
        self.assertEqual(".github/workflows/ci.yml", f.path)
        self.assertEqual(5, f.line)
        self.assertIn("pool", f.message)
        self.assertIn("pool-select", f.message)
        self.assertIn("vars.FORGE_QUICK_LABELS", f.fix)
        self.assertIn("timeout-minutes: 2", f.fix)
        self.assertIn("forge_quick_allowlist.toml", f.fix)

    def test_pool_select_on_kill_switch_is_clean(self) -> None:
        for runs_on in (KILL, KILL_FORK_GUARD):
            with self.subTest(runs_on=runs_on):
                jobs = (
                    "  pool:\n"
                    f"    runs-on: \"{runs_on}\"\n"
                    "    timeout-minutes: 2\n"
                    "    steps:\n"
                    f"      - uses: {POOL_SELECT}\n"
                )
                self.assertEqual([], _check(jobs))
                with tempfile.TemporaryDirectory() as tmp:
                    wf_dir = Path(tmp) / ".github" / "workflows"
                    wf_dir.mkdir(parents=True)
                    (wf_dir / "ci.yml").write_text(f"name: ci\non: [push]\njobs:\n{jobs}", encoding="utf-8")
                    self.assertEqual([], check_run_004(Path(tmp)))
                    self.assertEqual([], check_run_006(Path(tmp)))

    def test_signal_fleet_route_and_v1_pool_probe_on_hosted_is_violation(self) -> None:
        cases = (
            "      - run: python3 ci/fleet_route.py --lane build\n",
            "      - run: curl -fsS https://signal.forge-ci.com/v1/pool?org=forge-ci\n",
        )
        for step in cases:
            with self.subTest(step=step.strip()):
                jobs = f"  route:\n    runs-on: ubuntu-24.04\n    timeout-minutes: 2\n    steps:\n{step}"
                findings = _check(jobs)
                self.assertEqual(1, len(findings))
                self.assertEqual("RUN-006", findings[0].rule)
                self.assertEqual(Status.VIOLATION, findings[0].status)
                self.assertIn("fleet_route.py", findings[0].message)

    def test_cancel_superseded_on_hosted_or_dell_pool_is_violation(self) -> None:
        cases = (
            ("ubuntu-24.04", "python3 ci/cancel_superseded.py"),
            (f'"{POOL_LABELS}"', "python3 ci/cancel_superseded.py"),
            ("ubuntu-24.04", "python3 -m ci.cancel_superseded"),
            ("[self-hosted, forge-pool, dell]", "python3 -m ci.cancel_superseded"),
        )
        for runs_on, cmd in cases:
            with self.subTest(runs_on=runs_on, cmd=cmd):
                jobs = (
                    "  cancel-superseded:\n"
                    f"    runs-on: {runs_on}\n"
                    "    timeout-minutes: 2\n"
                    "    steps:\n"
                    f"      - run: {cmd}\n"
                )
                findings = _check(jobs)
                self.assertEqual(1, len(findings))
                self.assertEqual("RUN-006", findings[0].rule)
                self.assertEqual(Status.VIOLATION, findings[0].status)
                self.assertIn("cancel-superseded", findings[0].message)

    def test_cancel_superseded_on_kill_switch_is_clean(self) -> None:
        jobs = (
            "  cancel-superseded:\n"
            f"    runs-on: \"{KILL_FORK_GUARD}\"\n"
            "    timeout-minutes: 2\n"
            "    steps:\n"
            "      - run: python3 ci/cancel_superseded.py\n"
        )
        self.assertEqual([], _check(jobs))

    def test_allow_comment_on_runs_on_or_job_header_excuses_violation(self) -> None:
        on_runs_on = (
            "  pool:\n"
            "    runs-on: ubuntu-24.04  # ci-lint: allow RUN-006 hosted canary probe\n"
            "    timeout-minutes: 2\n"
            "    steps:\n"
            f"      - uses: {POOL_SELECT}\n"
        )
        on_header = (
            "  cancel-superseded:  # ci-lint: allow RUN-006 needs repo checkout tool\n"
            "    runs-on: ubuntu-24.04\n"
            "    timeout-minutes: 2\n"
            "    steps:\n"
            "      - run: python3 ci/cancel_superseded.py\n"
        )
        self.assertEqual([], _check(on_runs_on))
        self.assertEqual([], _check(on_header))

    def test_allow_comment_without_reason_or_wrong_rule_still_flags(self) -> None:
        no_reason = (
            "  pool:\n"
            "    runs-on: ubuntu-24.04  # ci-lint: allow RUN-006\n"
            "    steps:\n"
            f"      - uses: {POOL_SELECT}\n"
        )
        wrong_rule = (
            "  pool:\n"
            "    runs-on: ubuntu-24.04  # ci-lint: allow RUN-004 not run 006\n"
            "    steps:\n"
            f"      - uses: {POOL_SELECT}\n"
        )
        self.assertEqual(1, len(_check(no_reason)))
        self.assertEqual(1, len(_check(wrong_rule)))

    def test_reusable_workflow_calls_are_ignored(self) -> None:
        jobs = (
            "  call-pool:\n"
            "    uses: ./.github/workflows/_pool.yml\n"
            "  call-external:\n"
            "    uses: forge-ci/ci.yml/.github/workflows/select.yml@main\n"
        )
        self.assertEqual([], _check(jobs))

    def test_normal_build_and_test_jobs_and_comments_are_ignored(self) -> None:
        jobs = (
            "  build:\n"
            "    runs-on: ubuntu-24.04\n"
            "    timeout-minutes: 30\n"
            "    steps:\n"
            "      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1\n"
            "      - run: |\n"
            "          # python3 ci/cancel_superseded.py\n"
            "          # curl https://signal.forge-ci.com/v1/pool\n"
            "          echo building\n"
            "  test:\n"
            f"    runs-on: \"{POOL_LABELS}\"\n"
            "    timeout-minutes: 30\n"
            "    steps:\n"
            "      - run: pytest -q\n"
        )
        self.assertEqual([], _check(jobs))

    def test_run_006_is_yaml_dependent_and_invoked_by_precheck(self) -> None:
        self.assertIn("RUN-006", YAML_DEPENDENT_RULES)
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "ci.toml").write_text(MINIMAL_CI_TOML, encoding="utf-8")
            wf_dir = root / ".github" / "workflows"
            wf_dir.mkdir(parents=True)
            (wf_dir / "ci.yml").write_text(
                "name: ci\n"
                "on: [push]\n"
                "jobs:\n"
                "  pool:\n"
                "    runs-on: ubuntu-24.04\n"
                "    timeout-minutes: 2\n"
                "    steps:\n"
                f"      - uses: {POOL_SELECT}\n",
                encoding="utf-8",
            )
            result = run_precheck(root)
            run_006 = [f for f in result.findings if f.rule == "RUN-006"]
            self.assertEqual(1, len(run_006))
            self.assertEqual(Status.VIOLATION, run_006[0].status)


if __name__ == "__main__":
    unittest.main()
