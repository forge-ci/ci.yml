# pyright: strict
"""WF-CONC-001 (forge-ci/soldr#5391, #5468): RED -> GREEN tests for static
cross-workflow `concurrency.group` collision detection."""

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from ci_lint.finding import Status
from ci_lint.precheck import YAML_DEPENDENT_RULES
from ci_lint.rules.workflow_concurrency import (
    RULE,
    CancelMode,
    ConcurrencyEntry,
    ConcurrencyScope,
    check_wf_conc_001,
    evaluate_concurrency_collisions,
)
from ci_lint.tests.helpers import requires_yaml_tooling


class PureConcurrencyDecisionTests(unittest.TestCase):
    def test_pure_cancel_conflict_is_violation(self) -> None:
        a = ConcurrencyEntry(
            workflow_path=".github/workflows/ci-pre.yml",
            scope=ConcurrencyScope.JOB,
            job_id="cache-janitor",
            raw_group="cache-janitor",
            normalized_group="cache-janitor",
            is_static_group=True,
            cancel_mode=CancelMode.TRUE,
            raw_cancel="true",
            has_workflow_call=True,
            uses_github_workflow_var=False,
            line=10,
            allowed_exception=False,
        )
        b = ConcurrencyEntry(
            workflow_path=".github/workflows/cache-budget.yml",
            scope=ConcurrencyScope.WORKFLOW,
            job_id=None,
            raw_group="cache-janitor",
            normalized_group="cache-janitor",
            is_static_group=True,
            cancel_mode=CancelMode.FALSE,
            raw_cancel="false",
            has_workflow_call=False,
            uses_github_workflow_var=False,
            line=5,
            allowed_exception=False,
        )
        findings = evaluate_concurrency_collisions((a, b))
        self.assertEqual(1, len(findings))
        self.assertEqual(RULE, findings[0].rule)
        self.assertEqual(Status.VIOLATION, findings[0].status)
        self.assertIn("mismatched-semantics", findings[0].message)

    def test_pure_non_cancelling_shared_static_group_is_needs_review(self) -> None:
        a = ConcurrencyEntry(
            workflow_path=".github/workflows/a.yml",
            scope=ConcurrencyScope.WORKFLOW,
            job_id=None,
            raw_group="shared-lock",
            normalized_group="shared-lock",
            is_static_group=True,
            cancel_mode=CancelMode.FALSE,
            raw_cancel="false",
            has_workflow_call=False,
            uses_github_workflow_var=False,
            line=4,
            allowed_exception=False,
        )
        b = ConcurrencyEntry(
            workflow_path=".github/workflows/b.yml",
            scope=ConcurrencyScope.WORKFLOW,
            job_id=None,
            raw_group="shared-lock",
            normalized_group="shared-lock",
            is_static_group=True,
            cancel_mode=CancelMode.FALSE,
            raw_cancel="false",
            has_workflow_call=False,
            uses_github_workflow_var=False,
            line=4,
            allowed_exception=False,
        )
        findings = evaluate_concurrency_collisions((a, b))
        self.assertEqual(1, len(findings))
        self.assertEqual(Status.NEEDS_REVIEW, findings[0].status)
        self.assertIn("shared-static-group", findings[0].message)


@requires_yaml_tooling
class WorkflowConcurrencyIntegrationTests(unittest.TestCase):
    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)

    def write(self, rel: str, content: str) -> None:
        path = self.root / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content, encoding="utf-8")

    def test_red_reproduces_5391_cross_workflow_cache_janitor_collision(self) -> None:
        self.write(
            ".github/workflows/ci-pre.yml",
            "name: ci-pre\non: workflow_call\njobs:\n"
            "  cache-janitor:\n"
            "    runs-on: ubuntu-24.04\n"
            "    concurrency:\n"
            "      group: cache-janitor\n"
            "      cancel-in-progress: true\n"
            "    steps: [{run: echo janitor}]\n",
        )
        self.write(
            ".github/workflows/cache-budget.yml",
            "name: cache-budget\non: schedule\n"
            "concurrency:\n"
            "  group: cache-janitor\n"
            "  cancel-in-progress: false\n"
            "jobs:\n"
            "  sweep:\n"
            "    runs-on: ubuntu-24.04\n"
            "    steps: [{run: echo sweep}]\n",
        )
        findings = check_wf_conc_001(self.root)
        self.assertEqual(1, len(findings), findings)
        self.assertEqual(RULE, findings[0].rule)
        self.assertEqual(Status.VIOLATION, findings[0].status)
        self.assertIn("cache-janitor", findings[0].message)

    def test_green_distinct_workflow_groups_pass(self) -> None:
        self.write(
            ".github/workflows/ci-pre.yml",
            "name: ci-pre\non: workflow_call\njobs:\n"
            "  cache-janitor:\n"
            "    runs-on: ubuntu-24.04\n"
            "    concurrency:\n"
            "      group: ci-pre-cache-janitor\n"
            "      cancel-in-progress: false\n"
            "    steps: [{run: echo janitor}]\n",
        )
        self.write(
            ".github/workflows/cache-budget.yml",
            "name: cache-budget\non: schedule\n"
            "concurrency:\n"
            "  group: cache-budget-sweep\n"
            "  cancel-in-progress: false\n"
            "jobs:\n"
            "  sweep:\n"
            "    runs-on: ubuntu-24.04\n"
            "    steps: [{run: echo sweep}]\n",
        )
        self.assertEqual([], check_wf_conc_001(self.root))

    def test_red_workflow_call_inheriting_github_workflow_is_flagged(self) -> None:
        self.write(
            ".github/workflows/_reusable.yml",
            "name: reusable\non: workflow_call\n"
            "concurrency:\n"
            "  group: ${{ github.workflow }}-${{ github.ref }}\n"
            "  cancel-in-progress: true\n"
            "jobs:\n"
            "  work:\n"
            "    runs-on: ubuntu-24.04\n"
            "    steps: [{run: echo work}]\n",
        )
        findings = check_wf_conc_001(self.root)
        self.assertEqual(1, len(findings), findings)
        self.assertEqual(Status.VIOLATION, findings[0].status)
        self.assertIn("workflow-call-inherited-name", findings[0].message)

    def test_allow_comment_excuses_intentional_shared_group(self) -> None:
        self.write(
            ".github/workflows/a.yml",
            "name: a\non: push\nconcurrency:\n"
            "  group: shared-group  # ci-lint: allow WF-CONC-001 intentional single-flight\n"
            "  cancel-in-progress: false\n"
            "jobs:\n  j:\n    runs-on: ubuntu-24.04\n    steps: [{run: echo a}]\n",
        )
        self.write(
            ".github/workflows/b.yml",
            "name: b\non: schedule\nconcurrency:\n"
            "  group: shared-group\n"
            "  cancel-in-progress: false\n"
            "jobs:\n  j:\n    runs-on: ubuntu-24.04\n    steps: [{run: echo b}]\n",
        )
        self.assertEqual([], check_wf_conc_001(self.root))

    def test_registered_in_yaml_dependent_rules(self) -> None:
        self.assertIn(RULE, YAML_DEPENDENT_RULES)


if __name__ == "__main__":
    unittest.main()
