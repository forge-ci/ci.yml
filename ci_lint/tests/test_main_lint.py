"""GATE-023: lint skippable on a proof must provably run on every default-branch push."""

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from ci_lint.precheck import run_precheck
from ci_lint.rules.main_lint import check_gate_023
from ci_lint.tests.helpers import requires_yaml_tooling

_GATE = """
on:
  pull_request:
  merge_group:
  push:
    branches: [main]
jobs:
  verify:
    runs-on: ubuntu-24.04
    steps:
      - run: python3 -m ci_lint local-gate verify --repo . --trust --github-output
"""

_LINT = """  lint:
    needs: [verify]
{job}    runs-on: ubuntu-24.04
    steps:
      - run: {run}
{step}"""

_BOTH = frozenset({"Cargo.toml", "pyproject.toml"})
_EXAMPLE = Path(__file__).parents[2] / "examples" / "rust-pypi-app" / "ci.toml"


@requires_yaml_tooling
class MainLintTest(unittest.TestCase):
    root: Path = Path()

    def setUp(self):
        scratch = tempfile.TemporaryDirectory()
        self.addCleanup(scratch.cleanup)
        self.root = Path(scratch.name)
        for name in _BOTH:
            self.write(name, "")

    def write(self, rel: str, text: str) -> None:
        path = self.root / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        _ = path.write_text(text, encoding="utf-8")

    def findings(self, run: str = "soldr lint", job: str = "", step: str = "", gate: str = _GATE):
        self.write(".github/workflows/ci.yml", gate + _LINT.format(run=run, job=job, step=step))
        return check_gate_023(self.root)

    def test_an_unconditional_plain_lint_passes(self):
        for run in (
            "soldr lint",
            "soldr lint --check --cross-dylint --lib --bins",
            'PYO3_PYTHON="$(command -v python)" soldr lint --check --features a/b',
        ):
            with self.subTest(run=run):
                self.assertEqual(self.findings(run), [])

    def test_conditions_provably_true_on_a_main_push_pass(self):
        for condition in (
            "always()",
            "!cancelled() && needs.verify.result == 'success'",
            "github.event_name == 'push' || needs.verify.outputs.skip_lint != 'true'",
            "github.ref == 'refs/heads/main' || github.event_name == 'pull_request'",
        ):
            with self.subTest(condition=condition):
                self.assertEqual(self.findings(job=f'    if: "{condition}"\n'), [])

    def test_anything_that_might_skip_the_push_is_a_violation(self):
        cases = {
            "plan output": {"job": "    if: fromJSON(needs.verify.outputs.plan).run_lint\n"},
            "gate output": {"job": "    if: needs.verify.outputs.skip_lint != 'true'\n"},
            "step condition": {"step": "        if: steps.plan.outputs.lint == 'true'\n"},
            "job continue-on-error": {"job": "    continue-on-error: true\n"},
            "step continue-on-error": {"step": "        continue-on-error: true\n"},
            "swallowed": {"run": "soldr lint || true"},
            "narrowed": {"run": "soldr lint --only fmt"},
            "host only": {"run": "soldr lint --host-only"},
            "plan only": {"run": "soldr lint plan --format json"},
            "shell branch": {"run": '|\n          if [ "$X" = 1 ]; then\n            soldr lint\n          fi'},
        }
        for name, change in cases.items():
            with self.subTest(name=name):
                (finding,) = self.findings(**change)
                self.assertEqual(finding.rule, "GATE-023")
                self.assertIn(".github/workflows/ci.yml:lint", finding.message)

    def test_a_skippable_prerequisite_or_a_filtered_push_is_a_violation(self):
        conditional = _GATE.replace("  verify:\n", "  verify:\n    if: github.event_name != 'push'\n")
        self.assertTrue(self.findings(gate=conditional))
        filtered = _GATE.replace("    branches: [main]\n", "    branches: [main]\n    paths: ['src/**']\n")
        self.assertTrue(self.findings(gate=filtered))
        elsewhere = _GATE.replace("    branches: [main]\n", "    branches: [release]\n")
        self.assertTrue(self.findings(gate=elsewhere))

    def test_the_rust_suite_alone_does_not_lint_python(self):
        (finding,) = self.findings("soldr lint rust --check")
        self.assertIn("no python lint", finding.message)
        self.write(
            ".github/workflows/python.yml",
            "on:\n  push:\njobs:\n  python:\n    runs-on: ubuntu-24.04\n    steps:\n"
            + "      - run: soldr lint python --check\n",
        )
        self.assertEqual(self.findings("soldr lint rust --check"), [])

    def test_a_reusable_workflow_counts_only_when_its_call_always_runs(self):
        callee = (
            "on:\n  workflow_call:\njobs:\n  lint:\n    runs-on: ubuntu-24.04\n    steps:\n      - run: soldr lint\n"
        )
        self.write(".github/workflows/_lint.yml", callee)
        call = _GATE + "  call:\n    uses: ./.github/workflows/_lint.yml\n"
        self.write(".github/workflows/ci.yml", call)
        self.assertEqual(check_gate_023(self.root), [])
        self.write(".github/workflows/ci.yml", call + "    if: needs.verify.outputs.skip != 'true'\n")
        self.assertTrue(check_gate_023(self.root))

    def test_a_repository_without_a_proof_path_is_out_of_scope(self):
        plain = _GATE.replace("python3 -m ci_lint local-gate verify --repo . --trust --github-output", "true")
        self.assertEqual(self.findings(job="    if: github.event_name != 'push'\n", gate=plain), [])
        self.write("local-gate.toml", "")
        self.assertTrue(self.findings(job="    if: github.event_name != 'push'\n", gate=plain))

    def test_precheck_reports_it(self):
        self.write(".github/workflows/ci.yml", _GATE)
        self.write("ci.toml", _EXAMPLE.read_text(encoding="utf-8"))
        self.assertIn("GATE-023", {finding.rule for finding in run_precheck(self.root, local=True).findings})


if __name__ == "__main__":
    _ = unittest.main()
