"""Issue #598: recognize `soldr lint`, `Cargo.toml [workspace.metadata.soldr.lint]`,
Dell `pool-select` runners, and `prooft` release-evidence calls across
GATE-020, GEN-004, RUST-002, RUST-008, and REL-007."""

from __future__ import annotations

import tempfile
import textwrap
import unittest
from pathlib import Path

from ci_lint.finding import Status
from ci_lint.proc import run_captured
from ci_lint.python_attestation import check_gate_020
from ci_lint.python_toolchain import commands, lint_surface, soldr_lint_extra_commands
from ci_lint.rules.m2_22 import check_rust_008
from ci_lint.rules.release_recompute import check_rel_007
from ci_lint.rules.tools import (
    _is_soldr_dylint_invocation,
    _runs_on_is_linux,
    check_gen_004,
    check_rust_002,
)
from ci_lint.schema import load_ci_toml
from ci_lint.tests.helpers import fixture, requires_yaml_tooling
from ci_lint.tests.test_complexity import _Repo

CARGO_WITH_SOLDR_EXTRAS = """\
[workspace]
members = ["crates/demo"]

[workspace.metadata.soldr]
targets = ["x86_64-unknown-linux-gnu", "x86_64-pc-windows-msvc"]

[workspace.metadata.soldr.lint]
extra = [
  ["uv", "run", "--no-project", "python", "-m", "ruff", "check", "."],
  ["uv", "run", "--no-project", "python", "-m", "ruff", "format", "--check", "."],
  ["uv", "run", "--no-project", "basedpyright"],
]
"""

CARGO_WITH_STRING_EXTRAS = """\
[workspace]
members = ["crates/demo"]

[workspace.metadata.soldr]
targets = ["x86_64-unknown-linux-gnu", "x86_64-pc-windows-msvc"]

[workspace.metadata.soldr.lint]
extra = [
  "uv run --no-project ruff check --extend-select I .",
  "uv run --no-project ruff format --check .",
  "uv run --no-project basedpyright",
]
"""

PYPROJECT_STANDARD = """\
[tool.basedpyright]
typeCheckingMode = "basic"

[tool.ruff.lint]
select = ["E", "F", "I"]
"""

ATTESTATIONS_STANDARD = """\
version: 1
gates:
  python/all/basedpyright: {lane: py-static}
  python/all/ruff-check: {lane: py-static}
  python/all/ruff-format: {lane: py-static}
"""


def _git_repo(files: dict[str, str]) -> tempfile.TemporaryDirectory[str]:
    tmp = tempfile.TemporaryDirectory()
    root = Path(tmp.name)
    for rel, content in files.items():
        path = root / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(textwrap.dedent(content), encoding="utf-8")
    init = run_captured(["git", "init", "-q"], cwd=root)
    assert init.ok, init.stderr
    add = run_captured(["git", "add", "."], cwd=root)
    assert add.ok, add.stderr
    return tmp


class PythonToolchainCargoExtraTest(unittest.TestCase):
    def test_lint_surface_includes_root_cargo_toml_only(self) -> None:
        self.assertTrue(lint_surface("Cargo.toml"))
        self.assertFalse(lint_surface("crates/demo/Cargo.toml"))
        self.assertFalse(lint_surface("tests/Cargo.toml"))
        self.assertFalse(lint_surface("fixtures/Cargo.toml"))

    def test_commands_parses_argv_arrays_and_strings_from_cargo_toml(self) -> None:
        with _Repo({"Cargo.toml": CARGO_WITH_SOLDR_EXTRAS}) as root:
            found = list(commands(root / "Cargo.toml"))
        self.assertEqual(
            [
                ("ruff", "check", "."),
                ("ruff", "format", "--check", "."),
                ("basedpyright",),
            ],
            found,
        )

        with _Repo({"Cargo.toml": CARGO_WITH_STRING_EXTRAS}) as root:
            found_str = list(commands(root / "Cargo.toml"))
        self.assertEqual(
            [
                ("ruff", "check", "--extend-select", "I", "."),
                ("ruff", "format", "--check", "."),
                ("basedpyright",),
            ],
            found_str,
        )

    def test_soldr_lint_extra_commands_ignores_unrelated_cargo_toml(self) -> None:
        with _Repo({"Cargo.toml": '[package]\nname = "demo"\nversion = "0.1.0"\n'}) as root:
            self.assertEqual([], soldr_lint_extra_commands(root / "Cargo.toml"))
            self.assertEqual([], list(commands(root / "Cargo.toml")))

    def test_gate_020_passes_when_python_lint_is_wired_via_cargo_toml_extras(self) -> None:
        tmp = _git_repo(
            {
                "app.py": "x = 1\n",
                "pyproject.toml": PYPROJECT_STANDARD,
                "Cargo.toml": CARGO_WITH_SOLDR_EXTRAS,
                "ci-attestations.yml": ATTESTATIONS_STANDARD,
            }
        )
        self.addCleanup(tmp.cleanup)
        self.assertEqual([], check_gate_020(Path(tmp.name)))

    def test_gate_020_flags_legacy_tool_in_cargo_toml_extras(self) -> None:
        cargo = CARGO_WITH_SOLDR_EXTRAS.replace(
            '["uv", "run", "--no-project", "basedpyright"],',
            '["uv", "run", "--no-project", "basedpyright"],\n  ["uv", "run", "--no-project", "mypy", "."],',
        )
        tmp = _git_repo(
            {
                "app.py": "x = 1\n",
                "pyproject.toml": PYPROJECT_STANDARD,
                "Cargo.toml": cargo,
                "ci-attestations.yml": ATTESTATIONS_STANDARD,
            }
        )
        self.addCleanup(tmp.cleanup)
        messages = " ".join(f.message for f in check_gate_020(Path(tmp.name)))
        self.assertIn("primary Python lint uses mypy", messages)


class Rust002SoldrLintAndPoolSelectTest(unittest.TestCase):
    def test_soldr_lint_is_recognized_as_soldr_dylint_invocation(self) -> None:
        for argv in (
            ["soldr", "lint"],
            ["soldr", "lint", "--check"],
            ["soldr", "lint", "rust", "--check", "--cross-dylint"],
            ["./target/release/soldr", "lint", "--check"],
            ["soldr", "dylint", "--all"],
            ["soldr", "cargo", "dylint", "--all"],
        ):
            self.assertTrue(_is_soldr_dylint_invocation(argv), argv)
        for argv in (
            ["soldr", "cargo", "test"],
            ["cargo", "dylint", "--all"],
            [],
        ):
            self.assertFalse(_is_soldr_dylint_invocation(argv), argv)

    def test_runs_on_is_linux_recognizes_dell_and_pool_select(self) -> None:
        linux_values = (
            "ubuntu-24.04",
            "forge-pool",
            "forge-quick",
            "dell",
            "linux-x64",
            ["self-hosted", "forge-pool"],
            ["self-hosted", "linux", "x64", "dell"],
            ["self-hosted", "forge-quick"],
            "${{ needs.pool.outputs.runs_on }}",
            "${{ needs.pool.outputs.runs-on }}",
            "${{ fromJSON(needs.pool.outputs.runs-on) }}",
            "${{ fromJSON(needs.select.outputs.runner) }}",
            "${{ vars.FORGE_POOL_LABELS != '' && fromJSON(vars.FORGE_POOL_LABELS) || 'ubuntu-latest' }}",
            "${{ vars.FORGE_QUICK_LABELS != '' && fromJSON(vars.FORGE_QUICK_LABELS) || 'ubuntu-24.04' }}",
            {"group": "default", "labels": ["self-hosted", "forge-pool"]},
        )
        for value in linux_values:
            self.assertIs(True, _runs_on_is_linux(value), value)

        non_linux_values = (
            "macos-15",
            "windows-2025",
            ["self-hosted", "macos"],
            ["self-hosted", "forge-pool", "windows"],
            "${{ fromJSON(needs.pool.outputs.windows_runs_on) }}",
        )
        for value in non_linux_values:
            self.assertIs(False, _runs_on_is_linux(value), value)

        unknown_values = (
            "${{ matrix.os }}",
            "${{ matrix.platform.runs_on }}",
            ["self-hosted", "custom-box"],
            None,
        )
        for value in unknown_values:
            self.assertIsNone(_runs_on_is_linux(value), value)

    @requires_yaml_tooling
    def test_rust_002_passes_for_soldr_lint_on_dell_pool_select_runner(self) -> None:
        wf = """\
        on: [pull_request]
        jobs:
          pool:
            runs-on: ubuntu-24.04
            outputs:
              runs-on: ${{ steps.select.outputs.runs-on }}
            steps:
              - id: select
                uses: forge-ci/ci.yml/actions/pool-select@aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa
          lint:
            needs: pool
            runs-on: ${{ fromJSON(needs.pool.outputs.runs-on) }}
            steps:
              - run: soldr lint rust --check --cross-dylint --workspace
        """
        with _Repo({".github/workflows/ci.yml": wf}) as root:
            self.assertEqual([], check_rust_002(root))

    @requires_yaml_tooling
    def test_rust_002_flags_soldr_lint_on_non_linux_and_duplicate_jobs(self) -> None:
        wf_macos = """\
        on: [pull_request]
        jobs:
          lint:
            runs-on: macos-15
            steps:
              - run: soldr lint --check
        """
        with _Repo({".github/workflows/ci.yml": wf_macos}) as root:
            findings = check_rust_002(root)
            self.assertEqual(["RUST-002"], [f.rule for f in findings])
            self.assertEqual([Status.VIOLATION], [f.status for f in findings])

        wf_dup = """\
        on: [pull_request]
        jobs:
          lint-a:
            runs-on: [self-hosted, forge-pool]
            steps:
              - run: soldr lint --check
          lint-b:
            runs-on: ubuntu-24.04
            steps:
              - run: soldr dylint --all -- --workspace
        """
        with _Repo({".github/workflows/ci.yml": wf_dup}) as root:
            findings = check_rust_002(root)
            self.assertEqual(2, len(findings))
            self.assertTrue(all(f.rule == "RUST-002" and f.status == Status.VIOLATION for f in findings))

        wf_matrix = """\
        on: [pull_request]
        jobs:
          lint:
            runs-on: ${{ matrix.os }}
            steps:
              - run: soldr lint --check
        """
        with _Repo({".github/workflows/ci.yml": wf_matrix}) as root:
            findings = check_rust_002(root)
            self.assertEqual([Status.NEEDS_REVIEW], [f.status for f in findings])


@requires_yaml_tooling
class Gen004SoldrLintTest(unittest.TestCase):
    def test_lint_job_invoking_soldr_lint_reads_cargo_toml_extras(self) -> None:
        wf = """\
        on: [pull_request]
        jobs:
          lint:
            runs-on: ${{ fromJSON(needs.pool.outputs.runs-on) }}
            steps:
              - run: soldr lint --check
        """
        for cargo in (CARGO_WITH_SOLDR_EXTRAS, CARGO_WITH_STRING_EXTRAS):
            with _Repo(
                {
                    ".github/workflows/ci.yml": wf,
                    "Cargo.toml": cargo,
                    "pyproject.toml": PYPROJECT_STANDARD,
                    "app.py": "x = 1\n",
                }
            ) as root:
                self.assertEqual([], check_gen_004(root))

    def test_cargo_extras_not_credited_unless_workflow_runs_soldr_lint(self) -> None:
        wf = """\
        on: [pull_request]
        jobs:
          lint:
            runs-on: ubuntu-24.04
            steps:
              - run: echo nothing
        """
        with _Repo(
            {
                ".github/workflows/ci.yml": wf,
                "Cargo.toml": CARGO_WITH_SOLDR_EXTRAS,
                "pyproject.toml": PYPROJECT_STANDARD,
                "app.py": "x = 1\n",
            }
        ) as root:
            findings = check_gen_004(root)
            self.assertEqual(["GEN-004"], [f.rule for f in findings])
            self.assertEqual([Status.VIOLATION], [f.status for f in findings])

    def test_legacy_tool_in_cargo_extras_is_flagged_by_gen_004(self) -> None:
        cargo = CARGO_WITH_SOLDR_EXTRAS.replace(
            '["uv", "run", "--no-project", "basedpyright"],',
            '["uv", "run", "--no-project", "basedpyright"],\n  ["uv", "run", "--no-project", "flake8", "."],',
        )
        wf = """\
        on: [pull_request]
        jobs:
          lint:
            runs-on: ubuntu-24.04
            steps:
              - run: soldr lint
        """
        with _Repo(
            {
                ".github/workflows/ci.yml": wf,
                "Cargo.toml": cargo,
                "pyproject.toml": PYPROJECT_STANDARD,
                "app.py": "x = 1\n",
            }
        ) as root:
            findings = check_gen_004(root)
            self.assertEqual(["GEN-004"], [f.rule for f in findings])
            self.assertIn("flake8", findings[0].message)


@requires_yaml_tooling
class Rust008SoldrLintTest(unittest.TestCase):
    def _base_ci(self):
        ci = load_ci_toml(fixture("RUST-008", "red")).ci
        assert ci is not None
        return ci

    def test_soldr_lint_with_workspace_metadata_targets_satisfies_rust_008(self) -> None:
        ci = self._base_ci()
        wf = """\
        on: [pull_request]
        jobs:
          lint:
            runs-on: ${{ fromJSON(needs.pool.outputs.runs-on) }}
            steps:
              - run: soldr lint rust --check --cross-dylint
        """
        with _Repo({".github/workflows/ci.yml": wf, "Cargo.toml": CARGO_WITH_SOLDR_EXTRAS}) as root:
            self.assertEqual([], check_rust_008(ci, root))

    def test_soldr_lint_with_explicit_targets_satisfies_rust_008(self) -> None:
        ci = self._base_ci()
        wf = """\
        on: [pull_request]
        jobs:
          fast:
            runs-on: ubuntu-24.04
            steps:
              - run: soldr lint --target x86_64-unknown-linux-gnu --target=x86_64-pc-windows-msvc
        """
        with _Repo({".github/workflows/ci.yml": wf}) as root:
            self.assertEqual([], check_rust_008(ci, root))

    def test_soldr_lint_with_incomplete_workspace_targets_still_flags_missing(self) -> None:
        ci = self._base_ci()
        cargo = """\
        [workspace]
        members = ["crates/demo"]

        [workspace.metadata.soldr]
        targets = ["x86_64-unknown-linux-gnu"]
        """
        wf = """\
        on: [pull_request]
        jobs:
          lint:
            runs-on: ubuntu-24.04
            steps:
              - run: soldr lint --check
        """
        with _Repo({".github/workflows/ci.yml": wf, "Cargo.toml": cargo}) as root:
            findings = check_rust_008(ci, root)
            self.assertEqual(["RUST-008"], [f.rule for f in findings])
            self.assertIn("x86_64-pc-windows-msvc", findings[0].message)


@requires_yaml_tooling
class Rel007ProoftEvidenceTest(unittest.TestCase):
    def test_prooft_skip_and_attestation_commands_flagged_in_release_workflow(self) -> None:
        for cmd in (
            "prooft verify --base origin/main",
            "prooft plan --output plan.json",
            "prooft queue --pr 123",
            "prooft verify-signed --ref HEAD",
        ):
            wf = (
                "on:\n  push:\n    tags: ['v*']\n"
                "jobs:\n  gate:\n    runs-on: ubuntu-24.04\n    steps:\n"
                f"      - run: {cmd}\n"
            )
            with _Repo({".github/workflows/release.yml": wf}) as root:
                findings = check_rel_007(root)
                self.assertEqual(["REL-007"], [f.rule for f in findings], cmd)
                self.assertEqual([Status.VIOLATION], [f.status for f in findings], cmd)
                self.assertIn(cmd.split()[0] + " " + cmd.split()[1], findings[0].message)

    def test_pr_gated_prooft_and_non_skip_prooft_commands_are_clean(self) -> None:
        wf_gated = """\
        on:
          push:
            tags: ['v*']
          pull_request:
        jobs:
          gate:
            runs-on: ubuntu-24.04
            steps:
              - if: github.event_name == 'pull_request'
                run: prooft verify --base origin/main
              - run: prooft --version
              - run: echo prooft-verify.json
        """
        with _Repo({".github/workflows/release.yml": wf_gated}) as root:
            self.assertEqual([], check_rel_007(root))


@requires_yaml_tooling
class EndToEnd598AcceptanceTest(unittest.TestCase):
    def test_soldr_lint_repo_on_dell_pool_passes_all_four_rules(self) -> None:
        ci = load_ci_toml(fixture("RUST-008", "red")).ci
        assert ci is not None
        wf = """\
        on: [pull_request]
        jobs:
          pool:
            runs-on: ubuntu-24.04
            outputs:
              runs-on: ${{ steps.select.outputs.runs-on }}
            steps:
              - id: select
                uses: forge-ci/ci.yml/actions/pool-select@aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa
          lint:
            needs: pool
            runs-on: ${{ fromJSON(needs.pool.outputs.runs-on) }}
            steps:
              - run: soldr lint --check
        """
        tmp = _git_repo(
            {
                ".github/workflows/ci.yml": wf,
                "Cargo.toml": CARGO_WITH_SOLDR_EXTRAS,
                "pyproject.toml": PYPROJECT_STANDARD,
                "ci-attestations.yml": ATTESTATIONS_STANDARD,
                "app.py": "x = 1\n",
            }
        )
        self.addCleanup(tmp.cleanup)
        repo = Path(tmp.name)
        self.assertEqual([], check_rust_002(repo))
        self.assertEqual([], check_rust_008(ci, repo))
        self.assertEqual([], check_gen_004(repo, ci))
        self.assertEqual([], check_gate_020(repo))


if __name__ == "__main__":
    unittest.main()
