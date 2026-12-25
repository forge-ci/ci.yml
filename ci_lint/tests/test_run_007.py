"""RUN-007: forge-ci first -- heavy jobs reach forge-pool through a
pool-select lease, not the legacy JIT path -- ci_lint/rules/forge_first.py."""

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from ci_lint.finding import Finding, Status
from ci_lint.precheck import YAML_DEPENDENT_RULES
from ci_lint.rules.forge_first import check_run_007
from ci_lint.tests.helpers import requires_yaml_tooling

POOL_SELECT = "forge-ci/ci.yml/actions/pool-select@f8fc3b6771d6fb9ca5444d86e7a88ef04a3057b7"


def _check(jobs: str) -> list[Finding]:
    with tempfile.TemporaryDirectory() as tmp:
        wf_dir = Path(tmp) / ".github" / "workflows"
        wf_dir.mkdir(parents=True)
        (wf_dir / "ci.yml").write_text(f"name: ci\non: [push, pull_request]\njobs:\n{jobs}", encoding="utf-8")
        return check_run_007(Path(tmp))


def _job(runs_on: str, name: str = "lint") -> str:
    return f"  {name}:\n    runs-on: {runs_on}\n    timeout-minutes: 10\n    steps:\n      - run: echo hi\n"


@requires_yaml_tooling
class Run007Test(unittest.TestCase):
    def test_fromjson_pool_var_is_report_only_finding(self) -> None:
        findings = _check(
            _job("${{ vars.FORGE_POOL_LABELS != '' && fromJSON(vars.FORGE_POOL_LABELS) || 'ubuntu-24.04' }}")
        )
        self.assertEqual(1, len(findings))
        self.assertEqual("RUN-007", findings[0].rule)
        self.assertEqual(Status.NEEDS_REVIEW, findings[0].status)
        self.assertEqual(5, findings[0].line)

    def test_literal_forge_pool_list_is_flagged(self) -> None:
        findings = _check(_job("[self-hosted, forge-pool]"))
        self.assertEqual(["RUN-007"], [f.rule for f in findings])

    def test_selector_output_is_clean(self) -> None:
        self.assertEqual([], _check(_job("${{ fromJSON(needs.pool.outputs.runs-on) }}")))

    def test_hosted_and_forge_quick_are_clean(self) -> None:
        self.assertEqual([], _check(_job("ubuntu-24.04") + _job("[self-hosted, forge-quick]", "q")))

    def test_pool_select_decision_maker_is_skipped(self) -> None:
        jobs = (
            "  pool:\n"
            "    runs-on: ${{ fromJSON(vars.FORGE_POOL_LABELS) }}\n"
            "    timeout-minutes: 2\n"
            "    steps:\n"
            f"      - uses: {POOL_SELECT}\n"
        )
        self.assertEqual([], _check(jobs))

    def test_allow_comment_excuses(self) -> None:
        self.assertEqual([], _check(_job("[self-hosted, forge-pool]  # ci-lint: allow RUN-007 pool canary")))

    def test_registered_as_yaml_dependent(self) -> None:
        self.assertIn("RUN-007", YAML_DEPENDENT_RULES)


if __name__ == "__main__":
    unittest.main()
