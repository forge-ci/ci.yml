"""GEN-047 routing fixtures, including precheck without a ci.toml."""

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from ci_lint.finding import Status
from ci_lint.precheck import run_precheck


class ProductBuildTests(unittest.TestCase):
    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.repo = Path(tmp.name)
        self.workflows = self.repo / ".github/workflows"
        self.workflows.mkdir(parents=True)

    def check(self, events: str, jobs: str):
        (self.workflows / "entry.yml").write_text(f"on: {events}\njobs:\n{jobs}\n", encoding="utf-8")
        result = run_precheck(self.repo, local=True, workflow_only=True)
        return [f for f in result.findings if f.rule == "GEN-047"]

    def test_platforms_and_toolchains(self) -> None:
        for event, runner, command in (
            ("pull_request", "ubuntu-latest", "soldr cargo build -p cli"),
            ("merge_group", "windows-latest", "& soldr.exe ci-test"),
            ("pull_request_target", "macos-latest", "soldr cargo nextest run"),
            ("pull_request", "windows-2025", "soldr test"),
            ("pull_request", "ubuntu-latest", "uv build --wheel"),
            ("merge_group", "macos-latest", "cmake --build out"),
            ("{push: {branches: [main]}}", "ubuntu-latest", "soldr build --release"),
        ):
            with self.subTest(event=event, command=command):
                result = self.check(event, f"  smoke:\n    runs-on: {runner}\n    steps:\n      - run: '{command}'")
                self.assertEqual([f.status for f in result], [Status.VIOLATION])
                self.assertIn("smoke", result[0].message)

    def test_only_builds_reachable_from_the_event(self) -> None:
        jobs = """  lint:
    steps:
      - run: soldr lint --check
      - run: prooft verify
      - run: echo "soldr build"
      - if: github.event_name == 'workflow_dispatch'
        run: soldr build
  release:
    if: ${{ github.event_name == 'schedule' || github.event_name == 'release' }}
    steps:
      - run: soldr cargo test
  tagged:
    if: startsWith(github.ref, 'refs/tags/v')
    steps:
      - run: soldr wheel"""
        self.assertEqual(self.check("[pull_request, merge_group, push, schedule, workflow_dispatch]", jobs), [])
        for trigger in ("schedule", "workflow_dispatch", "release", "{push: {tags: ['v*']}}"):
            self.assertEqual(self.check(trigger, "  build:\n    steps:\n      - run: soldr build"), [])

    def test_labels_and_reusable_workflows(self) -> None:
        (self.workflows / "inner.yaml").write_text(
            "on: workflow_call\njobs:\n  matrix:\n    steps:\n      - run: soldr cargo test --no-run\n",
            encoding="utf-8",
        )
        jobs = """  call:
    if: github.event_name == 'schedule' || contains(github.event.pull_request.labels.*.name, 'ci-full')
    uses: ./.github/workflows/inner.yaml"""
        result = self.check("[pull_request, schedule]", jobs)
        self.assertEqual([f.status for f in result], [Status.VIOLATION])
        self.assertIn("call", result[0].message)
        self.assertEqual(self.check("schedule", jobs), [])

    def test_script_launches_and_unused_helpers(self) -> None:
        (self.repo / "ci").mkdir()
        (self.repo / "ci/test.py").write_text(
            "import subprocess\ndef unused(): subprocess.run(['soldr','test'])\n"
            "def main(): subprocess.run(['soldr','cargo','build'])\n"
            "if __name__ == '__main__': main()\n",
            encoding="utf-8",
        )
        (self.repo / "ci/smoke.sh").write_text("soldr ci-test\n", encoding="utf-8")
        jobs = """  test:
    steps:
      - run: uv run --no-project python ci/test.py
  smoke:
    steps:
      - run: bash ci/smoke.sh"""
        self.assertEqual(len(self.check("merge_group", jobs)), 2)
        (self.repo / "ci/test.py").write_text("def unused(): run(['soldr','test'])\n", encoding="utf-8")
        (self.repo / "ci/smoke.sh").write_text("soldr lint\n", encoding="utf-8")
        self.assertEqual(self.check("merge_group", jobs), [])

    def test_release_prerequisites_and_opaque_planner_outputs(self) -> None:
        jobs = """  release:
    if: github.event_name == 'workflow_dispatch'
    steps:
      - run: echo release
  release_binary:
    needs: release
    steps:
      - run: soldr build
  forced:
    if: always()
    needs: release
    steps:
      - run: soldr build
  dynamic:
    if: fromJSON(needs.plan.outputs.plan).run_build
    steps:
      - run: soldr build"""
        results = self.check("[pull_request, workflow_dispatch]", jobs)
        self.assertEqual([f.status for f in results], [Status.VIOLATION, Status.NEEDS_REVIEW])
        self.assertIn("#forced", results[0].message)
