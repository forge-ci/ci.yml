"""GEN-050 routing and coverage fixtures, run through precheck without ci.toml."""

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from ci_lint.finding import Finding, Status
from ci_lint.precheck import run_precheck

_STEP = "    steps:\n      - run: soldr lint\n"
# Covers both platforms nightly so a path fixture reports only its own route.
_NIGHTLY = """on: schedule
jobs:
  native:
    strategy:
      matrix:
        os: [macos-15, windows-2025]
    runs-on: ${{ matrix.os }}
    steps:
      - run: soldr test
"""


def _job(runner: str, extra: str = "") -> str:
    return f"  native:\n    runs-on: {runner}\n{extra}{_STEP}"


class _Repo(unittest.TestCase):
    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.repo = Path(tmp.name)
        (self.repo / ".github/workflows").mkdir(parents=True)

    def workflow(self, name: str, text: str) -> None:
        (self.repo / ".github/workflows" / name).write_text(text, encoding="utf-8")

    def findings(self, rule: str = "GEN-050") -> list[Finding]:
        result = run_precheck(self.repo, local=True, workflow_only=True)
        return [f for f in result.findings if f.rule == rule]


class PathTests(_Repo):
    def check(self, events: str, jobs: str, name: str = "ci.yml") -> list[Status]:
        self.workflow("nightly.yml", _NIGHTLY)
        self.workflow(name, f"on: {events}\njobs:\n{jobs}")
        return [f.status for f in self.findings()]

    def test_literal_runner_on_every_forbidden_event(self) -> None:
        for events in ("pull_request", "pull_request_target", "merge_group", "{push: {branches: [main]}}", "push"):
            for runner in ("macos-latest", "windows-2025", "[self-hosted, macOS]", "{labels: [windows-latest]}"):
                with self.subTest(events=events, runner=runner):
                    self.assertEqual(self.check(events, _job(runner)), [Status.VIOLATION])

    def test_allowed_events_and_linux_lint(self) -> None:
        for events in ("schedule", "workflow_dispatch", "release", "{push: {tags: ['v*']}}"):
            with self.subTest(events=events):
                self.assertEqual(self.check(events, _job("macos-15")), [])
        jobs = (
            _job("ubuntu-24.04", "    if: github.event_name == 'pull_request'\n")
            + "  pooled:\n    runs-on: ${{ fromJSON(vars.FORGE_POOL_LABELS || '[\"ubuntu-24.04\"]') }}\n"
            + _STEP
        )
        self.assertEqual(self.check("[pull_request, merge_group, push]", jobs), [])

    def test_other_workflow_name_is_checked(self) -> None:
        self.assertEqual(self.check("pull_request", _job("macos-15"), "anything.yaml"), [Status.VIOLATION])
        self.assertEqual(self.findings()[0].path, ".github/workflows/anything.yaml")

    def test_matrix_leg_and_event_ternary(self) -> None:
        include = (
            "  native:\n    strategy:\n      matrix:\n        include:\n          - os: ubuntu-24.04\n"
            "          - os: macos-15\n    runs-on: ${{ matrix.os }}\n" + _STEP
        )
        self.assertEqual(self.check("pull_request", include), [Status.VIOLATION])
        ternary = (
            "  native:\n    strategy:\n      matrix:\n        os: ${{ fromJSON(github.event_name == 'schedule' "
            '&& \'["ubuntu-24.04","macos-15"]\' || \'["ubuntu-24.04"]\') }}\n'
            "    runs-on: ${{ matrix.os }}\n" + _STEP
        )
        self.assertEqual(self.check("[pull_request, schedule]", ternary), [])

    def test_conditions(self) -> None:
        cases = {
            "github.event_name == 'schedule' || github.event_name == 'workflow_dispatch'": [],
            "github.event_name != 'pull_request'": [],
            "github.ref == 'refs/heads/main'": [],
            "contains(github.event.pull_request.labels.*.name, 'ci-macos')": [Status.VIOLATION],
            "contains(github.event.pull_request.title, '[ci-full]')": [Status.VIOLATION],
            "needs.changes.outputs.mac == 'true'": [Status.NEEDS_REVIEW],
        }
        for condition, expected in cases.items():
            with self.subTest(condition=condition):
                self.assertEqual(self.check("pull_request", _job("macos-15", f"    if: {condition}\n")), expected)

    def test_gen_002_accepts_a_nightly_only_job_in_ci_yml(self) -> None:
        from ci_lint.rules.workflows import check_gen_002
        from ci_lint.workflow_scan import load_workflows

        for condition, expected in (("github.event_name == 'schedule'", 0), ("github.actor == 'x'", 1)):
            self.workflow(
                "ci.yml", "on: [pull_request, schedule]\njobs:\n" + _job("macos-15", f"    if: {condition}\n")
            )
            self.assertEqual(len(check_gen_002(load_workflows(self.repo))), expected)

    def test_typed_plan_runner_needs_review(self) -> None:
        jobs = _job("${{ fromJSON(needs.plan.outputs.plan).runner }}", "    needs: plan\n")
        self.assertEqual(self.check("pull_request", jobs), [Status.NEEDS_REVIEW])

    def test_platform_lanes_are_reachable_by_title_tag(self) -> None:
        example = Path(__file__).parents[2] / "examples" / "rust-pypi-app" / "ci.toml"
        text = example.read_text(encoding="utf-8")
        (self.repo / "ci.toml").write_text(text, encoding="utf-8")
        jobs = (
            "  platform:\n    needs: precheck\n    if: needs.precheck.outputs.needs_platform_lanes == 'true'\n"
            "    strategy:\n      matrix:\n        lane: ${{ fromJSON(needs.precheck.outputs.platform_lanes_json) }}\n"
            "    runs-on: ${{ matrix.lane.runs_on }}\n" + _STEP
        )
        self.workflow("ci.yml", f"on: pull_request\njobs:\n{jobs}")
        from_path = [f for f in self.findings() if f.path == ".github/workflows/ci.yml"]
        self.assertEqual([f.status for f in from_path], [Status.VIOLATION])
        self.assertIn("title tag", from_path[0].message)

    def test_reusable_workflow_caller_and_callee(self) -> None:
        self.workflow(
            "inner.yml",
            "on:\n  workflow_call:\n    inputs:\n      runner: {type: string, default: ubuntu-24.04}\njobs:\n"
            + _job("${{ inputs.runner }}"),
        )
        passing = "  call:\n    uses: ./.github/workflows/inner.yml\n"
        self.assertEqual(self.check("pull_request", passing), [])
        self.assertEqual(self.check("pull_request", passing + "    with: {runner: macos-15}\n"), [Status.VIOLATION])
        finding = self.findings()[0]
        self.assertEqual(finding.path, ".github/workflows/inner.yml")
        self.assertIn("ci.yml#call", finding.message)
        external = "  call:\n    uses: org/repo/.github/workflows/x.yml@v1\n    with: {os: windows-latest}\n"
        self.assertEqual(self.check("pull_request", external), [Status.NEEDS_REVIEW])

    def test_self_repository_uses_is_local(self) -> None:
        # GitHub's `$/` means this repository at the running commit.
        self.workflow("inner.yml", "on: workflow_call\njobs:\n" + _job("macos-15"))
        call = "  call:\n    uses: $/.github/workflows/inner.yml\n"
        self.assertEqual(self.check("pull_request", call), [Status.VIOLATION])
        self.assertIn("inner.yml#", self.findings()[0].message)

    def test_linux_cross_build_is_gen_047(self) -> None:
        for step in (
            "run: maturin build --target x86_64-pc-windows-msvc",
            "run: soldr cargo zigbuild --target x86_64-apple-darwin",
            "uses: PyO3/maturin-action@v1\n        with: {target: x86_64-pc-windows-msvc}",
        ):
            with self.subTest(step=step):
                self.workflow("ci.yml", f"on: pull_request\njobs:\n  wheel:\n    steps:\n      - {step}\n")
                self.assertEqual([f.status for f in self.findings("GEN-047")], [Status.VIOLATION])


class CoverageTests(_Repo):
    def cargo(self) -> None:
        (self.repo / "Cargo.toml").write_text(
            '[workspace.metadata.soldr]\ntargets = ["x86_64-apple-darwin"]\n', encoding="utf-8"
        )

    def status(self) -> list[tuple[str | None, Status]]:
        return [(f.path, f.status) for f in self.findings()]

    def test_declared_target_without_any_nightly(self) -> None:
        self.cargo()
        self.assertEqual(self.status(), [(".github/workflows", Status.VIOLATION)])

    def test_dispatch_only_platform_job(self) -> None:
        self.workflow("manual.yml", "on: workflow_dispatch\njobs:\n" + _job("macos-15"))
        self.assertEqual(self.status(), [(".github/workflows", Status.VIOLATION)])

    def test_unprovable_nightly_needs_review(self) -> None:
        self.cargo()
        self.workflow("nightly.yml", "on: schedule\njobs:\n" + _job("${{ needs.plan.outputs.runner }}"))
        self.assertEqual(self.status(), [(".github/workflows", Status.NEEDS_REVIEW)])

    def test_release_must_need_the_platform(self) -> None:
        self.workflow("nightly.yml", _NIGHTLY)
        publish = (
            "  publish:\n    needs: build\n    runs-on: ubuntu-24.04\n    steps:\n      - run: gh release create v1\n"
        )
        build = "  build:\n    runs-on: {}\n    steps:\n      - run: soldr test\n"
        both = "${{ matrix.os }}\n    strategy:\n      matrix:\n        os: [macos-15, windows-2025]"
        self.workflow("release.yml", "on: {push: {tags: ['v*']}}\njobs:\n" + build.format(both) + publish)
        self.assertEqual(self.status(), [])
        self.workflow("release.yml", "on: release\njobs:\n" + build.format("ubuntu-24.04") + publish)
        release = (".github/workflows/release.yml", Status.VIOLATION)
        # one finding per declared platform
        self.assertEqual(self.status(), [release, release])

    def test_release_that_verifies_another_run_needs_review(self) -> None:
        self.workflow("nightly.yml", _NIGHTLY)
        self.workflow(
            "release.yml",
            "on: release\njobs:\n  publish:\n    env: {FULL_CI_RUN_ID: x}\n"
            "    steps:\n      - run: gh release create v1\n",
        )
        self.assertEqual({status for _, status in self.status()}, {Status.NEEDS_REVIEW})

    def test_release_through_a_reusable_workflow(self) -> None:
        self.workflow("nightly.yml", _NIGHTLY)
        self.workflow("build.yml", _NIGHTLY.replace("on: schedule", "on: workflow_call"))
        self.workflow(
            "release.yml",
            "on: release\njobs:\n  build:\n    uses: ./.github/workflows/build.yml\n"
            "  publish:\n    needs: build\n    steps:\n      - uses: softprops/action-gh-release@v2\n",
        )
        self.assertEqual(self.status(), [])

    def test_exception_waives_the_local_gate_route(self) -> None:
        from ci_lint.rules.platform_runners import check_gen_050_waived

        self.workflow("ci.yml", "on: pull_request\njobs:\n" + _job("macos-15"))
        self.assertTrue(all(f.status is Status.VIOLATION for f in check_gen_050_waived(self.repo)))


if __name__ == "__main__":
    unittest.main()
