"""GEN-040 (ci.yml#703): a pool-select step that can never select the pool."""

from __future__ import annotations

import subprocess
import tempfile
import unittest
from pathlib import Path

from ci_lint.rules.pool_select_faults import check_gen_040

POOL = """'["self-hosted","forge-pool"]'"""
QUICK = """'["self-hosted","forge-quick"]'"""
IDENTITY = "permissions: {contents: read, id-token: write}"


def workflow(inputs: str, *, job: str = IDENTITY, on: str = "push", uses_comment: str = "") -> str:
    body = "".join(f"          {line}\n" for line in inputs.splitlines())
    return (
        f"on: {on}\njobs:\n  select:\n    runs-on: [self-hosted, forge-quick]\n    {job}\n    steps:\n"
        f"      - uses: forge-ci/ci.yml/actions/pool-select@0000{uses_comment}\n        with:\n{body}"
    )


def check(text: str, *, owner: str = "forge-ci") -> list[str]:
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        (root / ".github" / "workflows").mkdir(parents=True)
        (root / ".github" / "workflows" / "ci.yml").write_text(text, encoding="utf-8")
        subprocess.run(["git", "init", "-q", tmp], check=True)
        url = f"git@github.com:{owner}/demo.git"
        subprocess.run(["git", "-C", tmp, "remote", "add", "origin", url], check=True)
        return [finding.message for finding in check_gen_040(root)]


class FaultTest(unittest.TestCase):
    def assert_one(self, needle: str, text: str, **kwargs: str) -> None:
        found = check(text, **kwargs)
        self.assertEqual(len(found), 1, found)
        self.assertIn(needle, found[0])

    def test_missing_onboarded_labels(self) -> None:
        self.assert_one("no `onboarded-labels`", workflow(f"labels: {POOL}"))
        self.assert_one("no `onboarded-labels`", workflow(f"labels: {QUICK}"))
        expression = 'labels: ${{ vars.L || \'["self-hosted","forge-pool"]\' }}'
        self.assert_one("no `onboarded-labels`", workflow(expression))

    def test_unequal_onboarded_labels(self) -> None:
        self.assert_one("unequal", workflow(f"labels: {POOL}\nonboarded-labels: {QUICK}"))

    def test_tokenless_probe_of_forge_pool(self) -> None:
        for source in ("signal", "auto", "github"):
            with self.subTest(source=source):
                text = workflow(f"labels: {POOL}\nonboarded-labels: {POOL}\nsource: {source}")
                self.assert_one("no `token:`", text)

    def test_routing_or_lease_without_identity(self) -> None:
        onboarded = f"labels: {POOL}\nonboarded-labels: {POOL}\nlease-job: build"
        self.assert_one("id-token: write", workflow(onboarded, job="permissions: {}"))
        self.assert_one("id-token: write", workflow(onboarded, job="timeout-minutes: 2"))
        lease = f"{onboarded}\nsource: lease\nlease-class: large"
        self.assert_one("id-token: write", workflow(lease, job="permissions: read-all"))
        self.assert_one("lease-class", workflow(f"{onboarded}\nsource: lease"))


class RightStepsTest(unittest.TestCase):
    def test_nothing_is_reported(self) -> None:
        onboarded = f"labels: {POOL}\nonboarded-labels: {POOL}"
        expression = "${{ vars.L }}"
        cases = {
            "routed": workflow(onboarded),
            "write-all": workflow(onboarded, job="permissions: write-all"),
            "probe with a token": workflow(f"{onboarded}\nsource: signal\ntoken: ${{{{ secrets.T }}}}"),
            "reusable inherits": workflow(onboarded, job="timeout-minutes: 2", on="workflow_call"),
            "matching expressions": workflow(f"labels: {expression}\nonboarded-labels: {expression}"),
            "source expression": workflow(f"labels: {POOL}\nsource: {expression}"),
            "no labels": workflow("mode: idle"),
            "excused": workflow(f"labels: {POOL}", uses_comment=" # ci-lint: allow GEN-040 migrating"),
        }
        for name, text in cases.items():
            with self.subTest(case=name):
                self.assertEqual(check(text), [])

    def test_a_quick_lane_outside_the_house_needs_no_opt_in(self) -> None:
        self.assertEqual(check(workflow(f"labels: {QUICK}"), owner="someone"), [])


if __name__ == "__main__":
    unittest.main()
