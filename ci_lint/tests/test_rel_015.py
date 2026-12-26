# pyright: strict
"""REL-015 (ban hardcoded CARGO_BUILD_JOBS <= 2 / SOLDR_JOBS <= 2 on FORGE_CI Dell release jobs)
+ RUN-006 extension for lightweight release control jobs (forge-ci/soldr#5465, #5468)."""

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from ci_lint.finding import Status
from ci_lint.precheck import YAML_DEPENDENT_RULES
from ci_lint.rules.forge_quick import check_run_006
from ci_lint.rules.release_parallelism import (
    RULE,
    EnvScope,
    ParallelismVar,
    ReleaseJobCapEntry,
    check_rel_015,
    evaluate_release_parallelism,
)
from ci_lint.tests.helpers import requires_yaml_tooling


class PureRel015Tests(unittest.TestCase):
    def test_pure_decision_flags_forge_cap_le_2_and_allows_higher_or_hosted(self) -> None:
        entries = (
            ReleaseJobCapEntry(
                "auto-release.yml", "build", EnvScope.JOB, ParallelismVar.CARGO_BUILD_JOBS, 2, True, 12, False
            ),
            ReleaseJobCapEntry(
                "auto-release.yml", "build", EnvScope.STEP, ParallelismVar.SOLDR_JOBS, 1, True, 20, False
            ),
            ReleaseJobCapEntry(
                "auto-release.yml", "build", EnvScope.JOB, ParallelismVar.CARGO_BUILD_JOBS, 4, True, 25, False
            ),
            ReleaseJobCapEntry(
                "auto-release.yml", "mac", EnvScope.JOB, ParallelismVar.CARGO_BUILD_JOBS, 2, False, 30, False
            ),
            ReleaseJobCapEntry(
                "auto-release.yml", "oom", EnvScope.JOB, ParallelismVar.CARGO_BUILD_JOBS, 2, True, 35, True
            ),
        )
        findings = evaluate_release_parallelism(entries)
        self.assertEqual(2, len(findings))
        self.assertTrue(all(f.rule == RULE and f.status == Status.VIOLATION for f in findings))


@requires_yaml_tooling
class Rel015AndRun006ReleaseControlTests(unittest.TestCase):
    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)

    def write(self, rel: str, content: str) -> None:
        path = self.root / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content, encoding="utf-8")

    def test_red_cargo_build_jobs_2_on_forge_dell_release_even_with_gen012_allow(self) -> None:
        self.write(
            ".github/workflows/auto-release.yml",
            "name: Auto Release\n"
            "on: workflow_dispatch\n"
            "jobs:\n"
            "  build:\n"
            "    runs-on: ${{ fromJSON(needs.route.outputs.runs-on) }}\n"
            "    env:\n"
            '      CARGO_BUILD_JOBS: "2"  # ci-lint: allow GEN-012 legacy hosted oom cap\n'
            "    steps:\n"
            "      - run: gh release create v1.0.0\n",
        )
        findings = check_rel_015(self.root)
        self.assertEqual(1, len(findings), findings)
        self.assertEqual(RULE, findings[0].rule)
        self.assertEqual(Status.VIOLATION, findings[0].status)
        self.assertIn("CARGO_BUILD_JOBS=2", findings[0].message)

    def test_green_uncapped_or_rel015_allowed_release_job_passes(self) -> None:
        self.write(
            ".github/workflows/auto-release.yml",
            "name: Auto Release\n"
            "on: workflow_dispatch\n"
            "jobs:\n"
            "  build:\n"
            "    runs-on: ${{ fromJSON(needs.route.outputs.runs-on) }}\n"
            "    steps:\n"
            "      - run: gh release create v1.0.0\n"
            "  exempt:\n"
            "    runs-on: [self-hosted, forge-pool]\n"
            "    env:\n"
            '      SOLDR_JOBS: "2"  # ci-lint: allow REL-015 verified linker peak memory cap\n'
            "    steps:\n"
            "      - run: echo ok\n",
        )
        self.assertEqual([], check_rel_015(self.root))

    def test_run_006_flags_hosted_release_control_jobs_and_passes_forge_quick(self) -> None:
        self.write(
            ".github/workflows/auto-release.yml",
            "name: Auto Release\n"
            "on: workflow_dispatch\n"
            "jobs:\n"
            "  full_ci_gate:\n"
            "    runs-on: ubuntu-24.04\n"
            "    timeout-minutes: 5\n"
            "    steps:\n"
            "      - run: python .github/scripts/release_full_ci_gate.py\n"
            "  prepare:\n"
            "    runs-on: \"${{ vars.FORGE_QUICK_LABELS != '' && fromJSON(vars.FORGE_QUICK_LABELS) || 'ubuntu-24.04' }}\"\n"
            "    timeout-minutes: 5\n"
            "    steps:\n"
            "      - run: python .github/scripts/release_detect.py\n",
        )
        findings = check_run_006(self.root)
        self.assertEqual(1, len(findings), findings)
        self.assertEqual("RUN-006", findings[0].rule)
        self.assertIn("full_ci_gate", findings[0].message)

    def test_registered_in_yaml_dependent_rules(self) -> None:
        self.assertIn(RULE, YAML_DEPENDENT_RULES)


if __name__ == "__main__":
    unittest.main()
