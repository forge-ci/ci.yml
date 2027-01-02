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

    def nightly(self, run: str, job: str = "", step: str = "", on: str = "schedule:\n    - cron: '0 9 * * *'"):
        body = _LINT.format(run=run, job=job, step=step).replace("    needs: [verify]\n", "")
        self.write(".github/workflows/nightly.yml", f"on:\n  {on}\njobs:\n{body}")

    def test_a_host_only_push_without_a_full_nightly_is_a_violation(self):
        [finding] = self.findings(run="soldr lint --host-only")
        self.assertIn("no scheduled workflow", finding.message)
        self.assertIn("plain `soldr lint` on push", finding.fix)
        self.assertIn("add a scheduled workflow", finding.fix)

    def test_a_host_only_push_with_a_full_nightly_passes(self):
        for run in ("soldr lint", "soldr lint rust --check --cross-dylint --locked"):
            with self.subTest(run=run):
                self.nightly(run, job="    if: github.event_name != 'push'\n")
                self.assertEqual([], self.findings(run="soldr lint --host-only --check"))

    def test_a_narrowed_or_skippable_nightly_does_not_count(self):
        cases = {
            "host only": {"run": "soldr lint --host-only"},
            "one target": {"run": "soldr lint --target x86_64-unknown-linux-gnu"},
            "one package": {"run": "soldr lint rust -p core"},
            "lib and bins only": {"run": "soldr lint --lib --bins"},
            "python only": {"run": "soldr lint python"},
            "shell logic": {"run": "soldr lint || true"},
            "input gated": {"run": "soldr lint", "step": "        if: inputs.all_targets\n"},
            "not on a schedule": {"run": "soldr lint", "job": "    if: github.event_name == 'push'\n"},
            "no schedule trigger": {"run": "soldr lint", "on": "workflow_dispatch: {}"},
        }
        for name, case in cases.items():
            with self.subTest(name):
                self.nightly(**case)
                self.assertTrue(self.findings(run="soldr lint --host-only"))

    def test_a_full_nightly_excuses_no_other_narrowing_of_the_push(self):
        self.nightly("soldr lint")
        for run in ("soldr lint --host-only -p core", "soldr lint --target wasm32-unknown-unknown"):
            with self.subTest(run=run):
                self.assertTrue(self.findings(run=run))
        self.assertTrue(self.findings(run="soldr lint --host-only", job="    if: github.event_name != 'push'\n"))

    def test_a_skippable_prerequisite_or_a_filtered_push_is_a_violation(self):
        conditional = _GATE.replace("  verify:\n", "  verify:\n    if: github.event_name != 'push'\n")
        self.assertTrue(self.findings(gate=conditional))
        filtered = _GATE.replace("    branches: [main]\n", "    branches: [main]\n    paths: ['src/**']\n")
        self.assertTrue(self.findings(gate=filtered))
        elsewhere = _GATE.replace("    branches: [main]\n", "    branches: [release]\n")
        self.assertTrue(self.findings(gate=elsewhere))

    def test_an_output_of_local_gate_verify_never_skips_a_push(self):
        # GATE-008 answers `not-pull-request` for a push, so these outputs are not `true` there.
        gate = _GATE.replace(
            "  verify:\n    runs-on: ubuntu-24.04\n    steps:\n      - run:",
            "  verify:\n    runs-on: ubuntu-24.04\n    outputs:\n      skip_lint: ${{ steps.gate.outputs.skip_lint }}\n"
            + "      skip_py: ${{ steps.gate.outputs['skip_python-static'] }}\n"
            + "    steps:\n      - id: gate\n        run:",
        )
        for condition in (
            "needs.verify.outputs.skip_lint != 'true'",
            "!cancelled() && needs.verify.outputs['skip_py'] != 'true'",
        ):
            with self.subTest(condition=condition):
                self.assertEqual(self.findings(job=f'    if: "{condition}"\n', gate=gate), [])
        # The same name from any other step, or a step that can write `true`, proves nothing.
        other = gate.replace("ci_lint local-gate verify --repo . --trust --github-output", "ci_lint reuse-check")
        forged = gate.replace(
            "--trust --github-output", '--trust --github-output; echo skip_lint=true >> "$GITHUB_OUTPUT"'
        )
        fallback = gate.replace(
            "steps.gate.outputs.skip_lint }}", "steps.gate.outputs.skip_lint || steps.x.outputs.skip }}"
        )
        for name, changed in (("other step", other), ("forged", forged), ("fallback", fallback)):
            with self.subTest(name):
                self.assertTrue(self.findings(job="    if: needs.verify.outputs.skip_lint != 'true'\n", gate=changed))

    def test_a_push_has_no_pull_request_payload(self):
        for condition in ("github.event.action != 'closed'", "!github.event.pull_request.closed_at"):
            with self.subTest(condition=condition):
                self.assertEqual(self.findings(job=f'    if: "{condition}"\n'), [])

    def test_a_status_override_job_needs_only_the_results_it_reads(self):
        gate = _GATE + (
            "  pool:\n    if: github.event_name == 'pull_request'\n    runs-on: ubuntu-24.04\n"
            + "    steps:\n      - run: true\n"
        )
        needs = "    needs: [verify, pool]\n"
        lint = _LINT.replace("    needs: [verify]\n", needs)
        self.write(
            ".github/workflows/ci.yml", gate + lint.format(run="soldr lint", job='    if: "!cancelled()"\n', step="")
        )
        self.assertEqual(check_gate_023(self.root), [])
        for job in ("", "    if: \"!cancelled() && needs.pool.result == 'success'\"\n"):
            with self.subTest(job=job):
                self.write(".github/workflows/ci.yml", gate + lint.format(run="soldr lint", job=job, step=""))
                self.assertTrue(check_gate_023(self.root))

    def test_an_env_prefix_and_a_custom_skip_still_lint(self):
        self.assertEqual(self.findings("env -u RUSTUP_TOOLCHAIN soldr lint --check --locked"), [])
        self.assertEqual(self.findings("soldr lint --check --skip py-policy"), [])
        self.assertTrue(self.findings("soldr lint --skip dylint"))
        self.assertTrue(self.findings("soldr lint --skip clippy+dylint"))
        self.assertTrue(self.findings("soldr lint --skip=python"))

    def test_ignoring_prose_paths_does_not_skip_code(self):
        prose = _GATE.replace(
            "    branches: [main]\n", "    branches: [main]\n    paths-ignore: ['**.md', 'docs/**/*.md', 'LICENSE*']\n"
        )
        self.assertEqual(self.findings(gate=prose), [])
        self.assertTrue(self.findings(gate=prose.replace("'LICENSE*'", "'docs/**'")))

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
