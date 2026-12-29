"""RUST-045 -- static `setup-soldr` pin uniformity & poisoned-SHA denylist
(forge-ci/soldr#5798, PR #5803).

RED -> GREEN unit, precheck, local-gate lint, and CLI tests covering:
- poisoned/retired SHA denylist (e8afda6905e71b904237ee6e71befdc4ee178e7e, etc.),
- invalid ref shapes (non-SHA, non-@v0),
- split pins across workflows, composite actions, and sub-actions (/cleanup, /cook, /s3-save),
- mixing @v0 with a 40-hex SHA,
- --require-sha enforcement,
- inline `# ci-lint: allow RUST-045 <reason>` handling (accepted for uniformity/shape,
  rejected for bare allow or poisoned SHAs),
- comment lines ignored, and org-alias equivalence (forge-ci/ vs zackees/).
"""

from __future__ import annotations

import io
import shutil
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path

from ci_lint.cli import main as cli_main
from ci_lint.finding import Status
from ci_lint.precheck import YAML_DEPENDENT_RULES, run_precheck
from ci_lint.rules.setup_soldr_pins import POISONED_SETUP_SOLDR_SHAS, RULE, check_rust_045
from ci_lint.tests.helpers import fixture, requires_yaml_tooling

SHA_A = "5ec869715f2363844374124e82221571e6303d85"
SHA_B = "b" * 40
POISONED_PATCHED_SHA = "e8afda6905e71b904237ee6e71befdc4ee178e7e"


class _Repo(unittest.TestCase):
    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)

    def write(self, rel: str, content: str) -> None:
        path = self.root / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content, encoding="utf-8")


@requires_yaml_tooling
class Rust045UnitTests(_Repo):
    def test_green_no_setup_soldr_pins_has_no_findings(self) -> None:
        self.write(
            ".github/workflows/ci.yml",
            "name: CI\non: push\njobs:\n  lint:\n    runs-on: ubuntu-24.04\n"
            "    steps:\n      - uses: actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683\n",
        )
        self.assertEqual([], check_rust_045(self.root))

    def test_green_uniform_sha_across_workflows_subactions_composite_and_org_alias(self) -> None:
        self.write(
            ".github/workflows/ci.yml",
            "name: CI\non: push\njobs:\n  build:\n    runs-on: ubuntu-24.04\n    steps:\n"
            f"      # ignore comment: zackees/setup-soldr@{POISONED_PATCHED_SHA}\n"
            f"      - uses: forge-ci/setup-soldr@{SHA_A}\n"
            f"      - uses: zackees/setup-soldr/cleanup@{SHA_A}\n"
            f"      - uses: zackees/setup-soldr/s3-save@{SHA_A.upper()}\n",
        )
        self.write(
            ".github/workflows/cook.yml",
            "name: Cook\non: push\njobs:\n  cook:\n    runs-on: ubuntu-24.04\n    steps:\n"
            f"      - uses: zackees/setup-soldr/cook@{SHA_A}\n",
        )
        self.write(
            ".github/actions/soldr/action.yml",
            f"name: Soldr\nruns:\n  using: composite\n  steps:\n    - uses: zackees/setup-soldr@{SHA_A}\n",
        )
        self.assertEqual([], check_rust_045(self.root))
        self.assertEqual([], check_rust_045(self.root, require_sha=True))

    def test_green_uniform_v0_default_and_red_when_require_sha(self) -> None:
        self.write(
            ".github/workflows/ci.yml",
            "name: CI\non: push\njobs:\n  build:\n    runs-on: ubuntu-24.04\n    steps:\n"
            "      - uses: forge-ci/setup-soldr@v0\n"
            "      - uses: forge-ci/setup-soldr/cleanup@v0\n",
        )
        self.assertEqual([], check_rust_045(self.root))
        strict_findings = check_rust_045(self.root, require_sha=True)
        self.assertEqual(2, len(strict_findings), strict_findings)
        self.assertTrue(all(f.rule == RULE and f.status == Status.VIOLATION for f in strict_findings))

    def test_red_split_sha_across_workflows(self) -> None:
        self.write(
            ".github/workflows/a.yml",
            "name: A\non: push\njobs:\n  j:\n    runs-on: ubuntu-24.04\n    steps:\n"
            f"      - uses: zackees/setup-soldr@{SHA_A}\n",
        )
        self.write(
            ".github/workflows/b.yml",
            "name: B\non: push\njobs:\n  j:\n    runs-on: ubuntu-24.04\n    steps:\n"
            f"      - uses: zackees/setup-soldr@{SHA_B}\n",
        )
        findings = check_rust_045(self.root)
        self.assertEqual(1, len(findings), findings)
        self.assertEqual(Status.VIOLATION, findings[0].status)
        self.assertIn("split `setup-soldr` action refs", findings[0].message)
        self.assertIn(SHA_A[:12], findings[0].message)
        self.assertIn(SHA_B[:12], findings[0].message)

    def test_red_split_sha_on_subactions_cleanup_cook_s3_save(self) -> None:
        for subaction in ("cleanup", "cook", "s3-save"):
            with self.subTest(subaction=subaction):
                self.write(
                    ".github/workflows/ci.yml",
                    "name: CI\non: push\njobs:\n  j:\n    runs-on: ubuntu-24.04\n    steps:\n"
                    f"      - uses: zackees/setup-soldr@{SHA_A}\n"
                    f"      - uses: zackees/setup-soldr/{subaction}@{SHA_B}\n",
                )
                findings = check_rust_045(self.root)
                self.assertEqual(1, len(findings), findings)
                self.assertIn("split `setup-soldr` action refs", findings[0].message)
                self.assertIn(f"setup-soldr/{subaction}", findings[0].message)

    def test_red_mixing_v0_and_sha_is_split_violation(self) -> None:
        self.write(
            ".github/workflows/ci.yml",
            "name: CI\non: push\njobs:\n  j:\n    runs-on: ubuntu-24.04\n    steps:\n"
            f"      - uses: zackees/setup-soldr@{SHA_A}\n"
            "      - uses: zackees/setup-soldr/cook@v0\n",
        )
        findings = check_rust_045(self.root)
        self.assertEqual(1, len(findings), findings)
        self.assertIn("split `setup-soldr` action refs", findings[0].message)

    def test_red_invalid_non_sha_non_v0_refs(self) -> None:
        self.write(
            ".github/workflows/ci.yml",
            "name: CI\non: push\njobs:\n  j:\n    runs-on: ubuntu-24.04\n    steps:\n"
            "      - uses: zackees/setup-soldr@v0.9.67\n"
            "      - uses: forge-ci/setup-soldr/cook@main\n"
            "      - uses: zackees/setup-soldr/cleanup@deadbeef\n",
        )
        findings = check_rust_045(self.root)
        self.assertEqual(3, len(findings), findings)
        self.assertTrue(all("neither a full 40-hex commit SHA" in f.message for f in findings), findings)

    def test_red_denylisted_poisoned_shas_cannot_be_silenced_by_inline_allow(self) -> None:
        self.assertTrue(any(p.sha == POISONED_PATCHED_SHA for p in POISONED_SETUP_SOLDR_SHAS))
        self.write(
            ".github/workflows/ci.yml",
            "name: CI\non: push\njobs:\n  j:\n    runs-on: ubuntu-24.04\n    steps:\n"
            f"      - uses: zackees/setup-soldr@{POISONED_PATCHED_SHA}  # ci-lint: allow RUST-045 try ignore\n"
            f"      - uses: forge-ci/setup-soldr/cleanup@{POISONED_PATCHED_SHA.upper()}\n",
        )
        findings = check_rust_045(self.root)
        poisoned = [f for f in findings if "denylisted/poisoned" in f.message]
        self.assertEqual(2, len(poisoned), findings)
        self.assertTrue(all("forge-ci/soldr#5798" in f.message for f in poisoned), poisoned)
        self.assertTrue(all(f.status == Status.VIOLATION for f in poisoned))

    def test_inline_allow_excuses_documented_experiment_split_pin_only_with_reason(self) -> None:
        self.write(
            ".github/workflows/ci.yml",
            "name: CI\non: push\njobs:\n  j:\n    runs-on: ubuntu-24.04\n    steps:\n"
            f"      - uses: zackees/setup-soldr@{SHA_A}\n",
        )
        self.write(
            ".github/workflows/cache-delta-experiment.yml",
            "name: Exp\non: workflow_dispatch\njobs:\n  j:\n    runs-on: ubuntu-24.04\n    steps:\n"
            f"      - uses: zackees/setup-soldr@{SHA_B}  # ci-lint: allow RUST-045 frozen baseline experiment\n",
        )
        self.assertEqual([], check_rust_045(self.root))

        # Bare allow without a reason is rejected.
        self.write(
            ".github/workflows/cache-delta-experiment.yml",
            "name: Exp\non: workflow_dispatch\njobs:\n  j:\n    runs-on: ubuntu-24.04\n    steps:\n"
            f"      - uses: zackees/setup-soldr@{SHA_B}  # ci-lint: allow RUST-045\n",
        )
        findings = check_rust_045(self.root)
        self.assertEqual(1, len(findings), findings)
        self.assertIn("split `setup-soldr` action refs", findings[0].message)


class Rust045WiringTests(unittest.TestCase):
    def test_registered_in_yaml_dependent_rules(self) -> None:
        self.assertIn(RULE, YAML_DEPENDENT_RULES)

    @requires_yaml_tooling
    def test_wired_into_precheck_and_cli(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp) / "repo"
            shutil.copytree(fixture("_e2e", "green"), repo)
            action = repo / ".github" / "actions" / "soldr" / "action.yml"
            action.write_text(
                action.read_text(encoding="utf-8").replace(
                    "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
                    POISONED_PATCHED_SHA,
                ),
                encoding="utf-8",
            )
            pre = run_precheck(repo, title="x", local=True)
            rust_045 = [f for f in pre.findings if f.rule == RULE and f.status == Status.VIOLATION]
            self.assertEqual(1, len(rust_045), rust_045)
            self.assertIn("denylisted/poisoned", rust_045[0].message)

            buf = io.StringIO()
            with redirect_stdout(buf):
                rc = cli_main(["setup-soldr-pins", "--repo", str(repo)])
            self.assertEqual(1, rc, buf.getvalue())
            self.assertIn(RULE, buf.getvalue())


if __name__ == "__main__":
    unittest.main()
