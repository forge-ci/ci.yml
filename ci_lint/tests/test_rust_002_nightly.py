"""RUST-002 leaves GATE-023's schedule-only, unnarrowed nightly lint out of the one-job count."""

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from ci_lint.rules.tools import check_rust_002
from ci_lint.tests.helpers import requires_yaml_tooling

FULL = "soldr lint rust --check --cross-dylint --locked --all-features"


def duplicate_jobs(triggers: tuple[str, ...], run: str = FULL, step_extra: str = "") -> int:
    """RUST-002 findings for a host-only PR lint beside one other lint job."""

    def workflow(events: tuple[str, ...], job: str, command: str, extra: str) -> str:
        on = "".join(f"  {event}:\n" for event in events).replace(
            "  schedule:\n", "  schedule:\n    - cron: '0 7 * * *'\n"
        )
        return f"on:\n{on}jobs:\n  {job}:\n    runs-on: ubuntu-24.04\n    steps:\n      - run: {command}\n{extra}"

    with tempfile.TemporaryDirectory() as root:
        flows = Path(root) / ".github/workflows"
        flows.mkdir(parents=True)
        (flows / "ci.yml").write_text(workflow(("pull_request",), "lint", "soldr lint rust --host-only", ""))
        (flows / "nightly.yml").write_text(workflow(triggers, "full", run, step_extra))
        return sum("at least one other job" in finding.message for finding in check_rust_002(Path(root)))


@requires_yaml_tooling
class Rust002NightlyTest(unittest.TestCase):
    def test_schedule_only_full_lint_is_not_a_second_job(self) -> None:
        for triggers in (("schedule",), ("schedule", "workflow_dispatch"), ("schedule", "workflow_call")):
            with self.subTest(triggers=triggers):
                self.assertEqual(0, duplicate_jobs(triggers))

    def test_each_change_trigger_still_counts(self) -> None:
        for event in ("push", "pull_request", "pull_request_target", "merge_group"):
            with self.subTest(event=event):
                self.assertEqual(2, duplicate_jobs(("schedule", event)))

    def test_without_a_schedule_it_counts(self) -> None:
        self.assertEqual(2, duplicate_jobs(("workflow_dispatch",)))

    def test_a_narrowed_or_skippable_nightly_still_counts(self) -> None:
        narrowed = (
            f"{FULL} --host-only",
            f"{FULL} --target x86_64-unknown-linux-gnu",
            f"{FULL} --only dylint",
            f"{FULL} -p one",
            f"{FULL} || true",
            "soldr dylint --all",
        )
        for run in narrowed:
            with self.subTest(run=run):
                self.assertEqual(2, duplicate_jobs(("schedule",), run))
        for extra in ("        if: ${{ vars.LINT == 'yes' }}\n", "        continue-on-error: true\n"):
            with self.subTest(extra=extra):
                self.assertEqual(2, duplicate_jobs(("schedule",), step_extra=extra))


if __name__ == "__main__":
    unittest.main()
