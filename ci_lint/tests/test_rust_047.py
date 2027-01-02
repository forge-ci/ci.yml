"""RUST-047: Clippy and Dylint share one compiler pass per platform (forge-ci/soldr#6015)."""

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from ci_lint.finding import Finding, Status
from ci_lint.gate_push_prooft import check_gate_019
from ci_lint.rules.main_lint import check_gate_023
from ci_lint.rules.rust_one_lint_pass import check_rust_047
from ci_lint.rules.tools import check_rust_002
from ci_lint.soldr_lint_steps import CLIPPY_IN_DYLINT_SINCE
from ci_lint.tests.helpers import requires_yaml_tooling

SHA = "fefe6822a8832d7db550ea2baae70b17c0760dcd"
LIBRARIES = '[workspace.metadata.dylint]\nlibraries = [{ path = "dylints/*" }]\n'
HEADER = "[workspace.metadata.soldr.lint]"
ON = "clippy_in_dylint = true\n"
OFF = "clippy_in_dylint = false\n"


def manifest(lint: str = "", *, header: str = HEADER, libraries: str = LIBRARIES) -> str:
    return f"[workspace]\nmembers = []\n\n{libraries}\n{header}\n{lint}"


class _Repo(unittest.TestCase):
    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.write("Cargo.toml", manifest())
        self.pin("v0")

    def write(self, rel: str, text: str) -> None:
        path = self.root / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        _ = path.write_text(text, encoding="utf-8")

    def pin(self, ref: str, version: str | None = None, rel: str = "ci.yml") -> None:
        given = f"        with:\n          version: '{version}'\n" if version is not None else ""
        self.write(
            f".github/workflows/{rel}",
            "on:\n  pull_request:\n  push:\n    branches: [main]\njobs:\n  lint:\n    runs-on: ubuntu-24.04\n"
            f"    steps:\n      - uses: forge-ci/setup-soldr@{ref}\n{given}"
            "      - run: soldr lint --check --cross-dylint\n",
        )

    def findings(self) -> list[Finding]:
        return check_rust_047(self.root)


@requires_yaml_tooling
class DefaultTests(_Repo):
    def test_a_repository_that_says_nothing_passes(self) -> None:
        for text in (manifest(), f"[workspace]\nmembers = []\n\n{LIBRARIES}", manifest(ON)):
            with self.subTest(text=text):
                self.write("Cargo.toml", text)
                self.assertEqual([], self.findings())

    def test_silent_when_soldr_lint_does_not_run_both(self) -> None:
        for steps in ('["fmt", "python", "shell"]', '["fmt", "clippy"]', '["dylint"]'):
            with self.subTest(steps=steps):
                self.write("Cargo.toml", manifest(f"steps = {steps}\n{OFF}"))
                self.assertEqual([], self.findings())

    def test_silent_without_dylint_libraries_or_rust(self) -> None:
        self.write("Cargo.toml", manifest(OFF, libraries=""))
        self.assertEqual([], self.findings())
        (self.root / "Cargo.toml").unlink()
        self.assertEqual([], self.findings())


@requires_yaml_tooling
class TwoPassesTests(_Repo):
    def test_false_is_needs_review_and_never_a_violation(self) -> None:
        self.write("Cargo.toml", manifest(OFF))
        (finding,) = self.findings()
        self.assertEqual(("RUST-047", "Cargo.toml", Status.NEEDS_REVIEW), (finding.rule, finding.path, finding.status))
        self.assertEqual(7, finding.line)
        self.assertIn(str(CLIPPY_IN_DYLINT_SINCE), finding.fix)

    def test_a_documented_reason_opts_out(self) -> None:
        allow = "  # ci-lint: allow RUST-047 the Clippy step needs --all-features"
        for text in (manifest(OFF.strip() + allow + "\n"), manifest(OFF, header=HEADER + allow)):
            with self.subTest(text=text):
                self.write("Cargo.toml", text)
                self.assertEqual([], self.findings())

    def test_an_opt_out_needs_a_reason(self) -> None:
        self.write("Cargo.toml", manifest(OFF.strip() + "  # ci-lint: allow RUST-047\n"))
        self.assertEqual(1, len(self.findings()))

    def env(self, line: str) -> list[Finding]:
        self.write(
            ".github/workflows/lint.yml",
            f"on: push\nenv:\n  A: b\n  {line}\njobs:\n  a:\n    runs-on: x\n    steps: [{{run: soldr lint}}]\n",
        )
        return self.findings()

    def test_the_environment_switch_is_reported_where_it_is_set(self) -> None:
        for line in (
            "SOLDR_LINT_SEPARATE_CLIPPY: 1",
            'SOLDR_LINT_SEPARATE_CLIPPY: "true"',
            "RUN: SOLDR_LINT_SEPARATE_CLIPPY=1 soldr lint",
            "SOLDR_LINT_SEPARATE_CLIPPY: ${{ inputs.separate }}",
        ):
            with self.subTest(line=line):
                (finding,) = self.env(line)
                self.assertEqual((".github/workflows/lint.yml", 4), (finding.path, finding.line))
                self.assertEqual(Status.NEEDS_REVIEW, finding.status)

    def test_an_inactive_or_explained_switch_passes(self) -> None:
        for line in (
            'SOLDR_LINT_SEPARATE_CLIPPY: "0"',
            "SOLDR_LINT_SEPARATE_CLIPPY: false",
            "# SOLDR_LINT_SEPARATE_CLIPPY: 1",
            "SOLDR_LINT_SEPARATE_CLIPPY: 1 # ci-lint: allow RUST-047 until forge-ci/soldr#6047 ships",
        ):
            with self.subTest(line=line):
                self.assertEqual([], self.env(line))


@requires_yaml_tooling
class OlderSoldrTests(_Repo):
    """A soldr before the release rejects the key, whatever its value."""

    def setUp(self) -> None:
        super().setUp()
        self.write("Cargo.toml", manifest(ON))

    def test_a_pin_decides(self) -> None:
        for ref, version, reported in (
            ("v0", "0.9.71", 1),
            (SHA, "v0.9.70", 1),
            ("v0", "0.9.72", 0),
            (SHA, "v1.0.0", 0),
            # These name no version that can be read here.
            ("v0", None, 0),
            ("v0", "latest", 0),
            (SHA, None, 0),
            ("dev", None, 0),
            ("v0", "${{ inputs.soldr }}", 0),
            ("v0", "dev-3ec807ed200b38467f6b03f3ce196f976d322dc3", 0),
        ):
            with self.subTest(ref=ref, version=version):
                self.pin(ref, version)
                self.assertEqual(reported, len(self.findings()))

    def test_the_finding_names_the_old_pin(self) -> None:
        self.pin("v0", "0.9.70", rel="release.yml")
        (finding,) = self.findings()
        self.assertEqual(Status.NEEDS_REVIEW, finding.status)
        self.assertIn("release.yml allows soldr 0.9.70", finding.message)

    def test_without_the_key_an_older_soldr_is_fine(self) -> None:
        self.write("Cargo.toml", manifest())
        self.pin("v0", "0.9.70")
        self.assertEqual([], self.findings())

    def test_a_composite_action_counts_and_a_sub_action_does_not(self) -> None:
        for slug, reported in (("zackees/setup-soldr", 1), ("forge-ci/setup-soldr/cleanup", 0)):
            with self.subTest(slug=slug):
                self.write(
                    ".github/actions/soldr/action.yml",
                    "runs:\n  using: composite\n  steps:\n"
                    f"    - uses: {slug}@{SHA}\n      with:\n        version: 0.9.70\n",
                )
                self.assertEqual(reported, len(self.findings()))

    def test_the_pyproject_floor_is_the_minimum_soldr(self) -> None:
        for requirement, reported in (
            ("soldr", 0),
            ("soldr>=0.9.72", 0),
            ("soldr >= 0.9.22", 1),
            ("soldr==0.9.70", 1),
            ("soldr-maturin==0.1.0", 0),
        ):
            with self.subTest(requirement=requirement):
                self.write("pyproject.toml", f'[build-system]\nrequires = ["{requirement}"]\n')
                self.assertEqual(reported, len(self.findings()))


@requires_yaml_tooling
class CombinedStepIsAcceptedTests(_Repo):
    """The combined step proves `rust/<target>/clippy` and `rust/<target>/dylint` from one lane."""

    def test_the_gate_rules_do_not_change_with_the_key(self) -> None:
        target = "x86_64-pc-windows-msvc"
        soldr = f'[workspace.metadata.soldr]\ntargets = ["{target}"]\n\n'
        self.write(
            "ci-attestations.yml",
            "version: 1\nlanes:\n  rust: {run: soldr, stage: lint}\ngates:\n"
            f"  rust/{target}/clippy: {{lane: rust}}\n  rust/{target}/dylint: {{lane: rust}}\n"
            "jobs:\n  ci.yml:lint: [rust/all/lint]\n",
        )
        for text in (manifest(), manifest(ON), manifest(OFF)):
            with self.subTest(text=text):
                self.write("Cargo.toml", text.replace(HEADER, soldr + HEADER))
                for check in (check_gate_019, check_gate_023, check_rust_002):
                    self.assertEqual([], check(self.root), check.__name__)


if __name__ == "__main__":
    unittest.main()
