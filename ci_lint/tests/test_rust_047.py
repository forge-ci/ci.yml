"""RUST-047: Clippy and Dylint share one compiler pass per platform (forge-ci/soldr#6015)."""

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from ci_lint.finding import Finding, Status
from ci_lint.gate_push_prooft import check_gate_019
from ci_lint.rules.main_lint import check_gate_023
from ci_lint.rules.rust_one_lint_pass import check_rust_047
from ci_lint.rules.rust_toolchain import FLEET_RUST_TOOLCHAIN
from ci_lint.rules.tools import check_rust_002
from ci_lint.soldr_lint_steps import CLIPPY_IN_DYLINT_SINCE, SoldrVersion
from ci_lint.tests.helpers import requires_yaml_tooling

# A stand-in: the real release is not known yet.
SINCE = SoldrVersion(0, 9, 99)
SHA = "fefe6822a8832d7db550ea2baae70b17c0760dcd"
LIBRARIES = '[workspace.metadata.dylint]\nlibraries = [{ path = "dylints/*" }]\n'
HEADER = "[workspace.metadata.soldr.lint]"
OPTED_IN = "clippy_in_dylint = true\n"


def manifest(lint: str = "", *, header: str = HEADER, libraries: str = LIBRARIES) -> str:
    return f"[workspace]\nmembers = []\n\n{libraries}\n{header}\n{lint}"


class _Repo(unittest.TestCase):
    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.write("Cargo.toml", manifest())
        self.write("rust-toolchain.toml", f'[toolchain]\nchannel = "{FLEET_RUST_TOOLCHAIN}"\n')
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
        return check_rust_047(self.root, SINCE)


@requires_yaml_tooling
class AskTests(_Repo):
    def test_a_separate_pass_is_needs_review_and_never_a_violation(self) -> None:
        (finding,) = self.findings()
        self.assertEqual(("RUST-047", "Cargo.toml", Status.NEEDS_REVIEW), (finding.rule, finding.path, finding.status))
        self.assertEqual(7, finding.line)
        self.assertIn("clippy_in_dylint = true", finding.fix)
        self.assertIn("0.9.99", finding.fix)

    def test_opting_in_passes(self) -> None:
        self.write("Cargo.toml", manifest(OPTED_IN))
        self.assertEqual([], self.findings())

    def test_a_repository_without_a_lint_table_runs_both_steps_by_default(self) -> None:
        self.write("Cargo.toml", f"[workspace]\nmembers = []\n\n{LIBRARIES}")
        (finding,) = self.findings()
        self.assertIsNone(finding.line)

    def test_false_without_a_reason_is_still_asked(self) -> None:
        self.write("Cargo.toml", manifest("clippy_in_dylint = false\n"))
        self.assertEqual(1, len(self.findings()))

    def test_a_documented_reason_opts_out(self) -> None:
        allow = "  # ci-lint: allow RUST-047 the Clippy step needs --all-features"
        for text in (
            manifest(f"clippy_in_dylint = false{allow}\n"),
            # Before the key exists, the comment can stand on the table header.
            manifest(header=HEADER + allow),
        ):
            with self.subTest(text=text):
                self.write("Cargo.toml", text)
                self.assertEqual([], self.findings())

    def test_an_opt_out_needs_a_reason(self) -> None:
        self.write("Cargo.toml", manifest("clippy_in_dylint = false  # ci-lint: allow RUST-047\n"))
        self.assertEqual(1, len(self.findings()))


@requires_yaml_tooling
class NotApplicableTests(_Repo):
    def test_silent_until_the_soldr_release_is_known(self) -> None:
        for text in (manifest(), manifest(OPTED_IN)):
            self.write("Cargo.toml", text)
            self.assertEqual([], check_rust_047(self.root, None))

    def test_the_default_is_the_one_constant(self) -> None:
        self.assertEqual(check_rust_047(self.root, CLIPPY_IN_DYLINT_SINCE), check_rust_047(self.root))

    def test_silent_when_soldr_lint_does_not_run_both(self) -> None:
        for steps in ('["fmt", "python", "shell"]', '["fmt", "clippy"]', '["dylint"]'):
            with self.subTest(steps=steps):
                self.write("Cargo.toml", manifest(f"steps = {steps}\n"))
                self.assertEqual([], self.findings())

    def test_silent_without_dylint_libraries_or_rust(self) -> None:
        self.write("Cargo.toml", manifest(libraries=""))
        self.assertEqual([], self.findings())
        (self.root / "Cargo.toml").unlink()
        self.assertEqual([], self.findings())

    def test_silent_until_the_repository_uses_the_fleet_pair(self) -> None:
        self.write("rust-toolchain.toml", '[toolchain]\nchannel = "1.100.1"\n')
        self.assertEqual([], self.findings())
        self.write("rust-toolchain.toml", f'[toolchain]\nchannel = "{FLEET_RUST_TOOLCHAIN}"\n')
        table = f'\n[workspace.metadata.soldr.toolchain]\nchannel = "{FLEET_RUST_TOOLCHAIN}"\ndylint = "6.6.0"\n'
        self.write("Cargo.toml", manifest(table))
        self.assertEqual([], self.findings())


@requires_yaml_tooling
class SoldrVersionTests(_Repo):
    """An older soldr rejects the key, so only a soldr that is provably new enough is asked."""

    def test_new_enough(self) -> None:
        for ref, version in (("v0", None), ("v0", ""), ("v0", "latest"), (SHA, "0.9.99"), (SHA, "v1.0.0")):
            with self.subTest(ref=ref, version=version):
                self.pin(ref, version)
                self.assertEqual(1, len(self.findings()))

    def test_older_or_unreadable(self) -> None:
        for ref, version in (
            ("v0", "0.9.98"),
            (SHA, None),
            (SHA, ""),
            ("dev", None),
            ("v0", "${{ inputs.soldr }}"),
            ("v0", "dev-3ec807ed200b38467f6b03f3ce196f976d322dc3"),
        ):
            with self.subTest(ref=ref, version=version):
                self.pin(ref, version)
                self.assertEqual([], self.findings())

    def test_one_older_pin_is_enough_to_stay_silent(self) -> None:
        self.pin("v0", "0.9.70", rel="release.yml")
        self.assertEqual([], self.findings())

    def test_a_composite_action_counts(self) -> None:
        self.write(
            ".github/actions/soldr/action.yml",
            f"runs:\n  using: composite\n  steps:\n    - uses: zackees/setup-soldr@{SHA}\n",
        )
        self.assertEqual([], self.findings())

    def test_a_sub_action_installs_no_soldr(self) -> None:
        self.write(
            ".github/workflows/clean.yml",
            f"on: push\njobs:\n  a:\n    runs-on: x\n    steps:\n      - uses: forge-ci/setup-soldr/cleanup@{SHA}\n",
        )
        self.assertEqual(1, len(self.findings()))

    def test_the_pyproject_floor_is_the_minimum_soldr(self) -> None:
        for requirement, asked in (
            ("soldr", 1),
            ("soldr>=0.9.99", 1),
            ("soldr >= 0.9.22", 0),
            ("soldr==0.9.70", 0),
            ("soldr-maturin==1.14.1", 1),
        ):
            with self.subTest(requirement=requirement):
                self.write("pyproject.toml", f'[build-system]\nrequires = ["{requirement}"]\n')
                self.assertEqual(asked, len(self.findings()))

    def test_no_soldr_source_at_all_is_unknown(self) -> None:
        (self.root / ".github/workflows/ci.yml").unlink()
        self.assertEqual([], self.findings())

    def test_the_key_with_an_older_pin_is_reported(self) -> None:
        self.write("Cargo.toml", manifest(OPTED_IN))
        self.pin("v0", "0.9.70")
        (finding,) = self.findings()
        self.assertEqual(Status.NEEDS_REVIEW, finding.status)
        self.assertIn("0.9.70", finding.message)
        self.pin(SHA)
        self.assertEqual([], self.findings())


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
        for text in (manifest(), manifest(OPTED_IN)):
            with self.subTest(text=text):
                self.write("Cargo.toml", text.replace(HEADER, soldr + HEADER))
                for check in (check_gate_019, check_gate_023, check_rust_002):
                    self.assertEqual([], check(self.root), check.__name__)


if __name__ == "__main__":
    unittest.main()
