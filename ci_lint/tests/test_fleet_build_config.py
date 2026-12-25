"""Tests for the warn-only fleet build-config rules (forge-ci/soldr#5300):
RUST-041..043 and GEN-039."""

from __future__ import annotations

import tempfile
import unittest
from dataclasses import replace
from pathlib import Path

from ci_lint.finding import Finding, Status
from ci_lint.precheck import has_violations, run_precheck
from ci_lint.rules.fleet_build_config import (
    CANONICAL_DEV_TOML,
    check_rust_041,
    check_rust_042,
    check_rust_043,
)
from ci_lint.rules.lint_entrypoint import check_gen_039

WARN_RULES = ("RUST-041", "RUST-042", "RUST-043", "GEN-039")
MANIFEST = '[package]\nname = "a"\nversion = "0.1.0"\n\n[lib]\ndoctest = false\n' + CANONICAL_DEV_TOML


class _Repo(unittest.TestCase):
    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)

    def write(self, rel: str, content: str) -> None:
        path = self.root / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content, encoding="utf-8")

    def lines(self, findings: list[Finding]) -> list[int | None]:
        self.assertTrue(all(f.status == Status.NEEDS_REVIEW for f in findings))
        return sorted((f.line for f in findings), key=lambda n: n or 0)


class CanonicalProfileTests(_Repo):
    def test_canonical_block_passes(self) -> None:
        self.write("Cargo.toml", MANIFEST)
        self.assertEqual([], check_rust_041(self.root))

    def test_test_profile_mirroring_dev_passes(self) -> None:
        self.write("Cargo.toml", MANIFEST + '\n[profile.test.package."*"]\ncodegen-units = 256\n')
        self.assertEqual([], check_rust_041(self.root))

    def test_drift_is_reported(self) -> None:
        drifted = MANIFEST.replace("codegen-units = 256", "codegen-units = 16")
        drifted += "\n[profile.dev.package.sha1]\nopt-level = 3\n\n[profile.test]\nopt-level = 1\n"
        self.write("Cargo.toml", drifted)
        findings = check_rust_041(self.root)
        self.lines(findings)
        messages = "\n".join(f.message for f in findings)
        self.assertEqual(3, len(findings), messages)
        self.assertIn('package."*".codegen-units must be 256', messages)
        self.assertIn("package.sha1.opt-level is not part", messages)
        self.assertIn("[profile.test] opt-level = 1 differs", messages)

    def test_non_rust_repo_is_ignored(self) -> None:
        self.assertEqual([], check_rust_041(self.root))


class RustflagsTests(_Repo):
    def test_allowlisted_contexts_pass(self) -> None:
        self.write(
            ".github/workflows/ci.yml",
            "jobs:\n"
            "  asan:\n    env:\n      RUSTFLAGS: -Cdebuginfo=1\n"
            "  musl:\n    env:\n      RUSTFLAGS: -C target-feature=+crt-static\n"
            "  build:\n    steps:\n"
            "      - run: RUSTFLAGS=-Cinstrument-coverage soldr cargo build\n"
            "      - run: RUSTFLAGS=-Dwarnings soldr cargo build  # ci-lint: allow RUST-042 docs only\n",
        )
        self.write(".github/workflows/release.yml", "env:\n  RUSTFLAGS: -Cstrip=symbols\n")
        self.write("ci/run.py", 'import os\nprint(os.environ.get("RUSTFLAGS", ""))\n# RUSTFLAGS=x\n')
        self.assertEqual([], check_rust_042(self.root))

    def test_overrides_are_reported(self) -> None:
        self.write(
            ".github/workflows/ci.yml",
            "env:\n  RUSTFLAGS: -Dwarnings\njobs:\n  test:\n    steps:\n"
            '      - run: |\n          echo "CARGO_ENCODED_RUSTFLAGS=--cfg=x" >> "$GITHUB_ENV"\n',
        )
        self.write("ci/run.py", 'import os\nos.environ["RUSTFLAGS"] = "--cfg tokio_unstable"\n')
        self.write("scripts/gate.sh", "export RUSTFLAGS='--cfg x'\n")
        findings = check_rust_042(self.root)
        self.assertEqual([1, 2, 2, 7], self.lines(findings))


class DoctestTests(_Repo):
    def test_selected_targets_and_nextest_pass(self) -> None:
        self.write("Cargo.toml", MANIFEST)
        self.write(
            ".github/workflows/ci.yml",
            "jobs:\n  test:\n    steps:\n"
            "      - run: soldr cargo nextest run --workspace\n"
            "      - run: |\n          soldr cargo test --workspace \\\n            --lib --bins --tests\n"
            "      - run: cargo test --test e2e\n"
            "      - run: echo cargo test --doc\n",
        )
        self.assertEqual([], check_rust_043(self.root))

    def test_doc_runs_and_lib_without_doctest_false_are_reported(self) -> None:
        self.write("Cargo.toml", '[workspace]\nmembers = ["crates/a"]\n')
        self.write("crates/a/Cargo.toml", '[package]\nname = "a"\nversion = "0.1.0"\n\n[lib]\nname = "a"\n')
        self.write(
            ".github/workflows/ci.yml",
            "jobs:\n  test:\n    steps:\n      - run: soldr cargo test --doc\n      - run: cargo test --workspace\n",
        )
        self.write("ci/test.py", 'import subprocess\nsubprocess.run(["soldr", "cargo", "test", "-p", "a"])\n')
        self.write("local-gate.toml", '[gate]\nrun = ["soldr", "test", "--doc"]\n')
        findings = check_rust_043(self.root)
        self.lines(findings)
        self.assertEqual(
            [".github/workflows/ci.yml"] * 2 + ["ci/test.py", "crates/a/Cargo.toml", "local-gate.toml"],
            sorted(f.path or "" for f in findings),
        )


class SoldrLintOnlyTests(_Repo):
    def test_allowed_forms_pass(self) -> None:
        self.write(
            "Cargo.toml",
            "[workspace]\nmembers = []\n[workspace.metadata.soldr.lint]\n"
            'extra = [["uv", "run", "ruff", "check", "."], ["python3", "ci/ratchet.py"]]\n',
        )
        self.write("ci/ratchet.py", 'import subprocess\nsubprocess.run(["basedpyright"])\n')
        self.write(
            "ci/names.py",
            'TOOLS = ["ruff", "mypy"]\nCRATES = ("cargo-dylint", "dylint-link")\nHELP = "run cargo fmt"\n',
        )
        self.write("ci/tests/test_x.py", 'ARGV = ["cargo", "clippy", "-q"]\n')
        self.write("vendor/x/scripts/lint.sh", "cargo clippy\n")
        self.write(
            "scripts/setup.sh",
            "rustup component add clippy rustfmt\n"
            "command -v shellcheck\n"
            "soldr lint --only fmt\n"
            "ruff --version\n"
            "soldr cargo deny check\n"
            "cargo fmt --check  # ci-lint: allow GEN-039 out-of-workspace manifest\n",
        )
        self.write(".github/workflows/ci.yml", "jobs:\n  l:\n    steps:\n      - run: uv run ruff check .\n")
        self.assertEqual([], check_gen_039(self.root))

    def test_direct_invocations_are_reported(self) -> None:
        self.write(
            ".github/workflows/ci.yml",
            "jobs:\n  lint:\n    steps:\n"
            "      - run: soldr cargo clippy --all-targets\n"
            "      - run: |\n          uvx ruff@0.15 check .\n          bash -c 'cargo +nightly fmt --check'\n",
        )
        self.write(".github/actions/x/action.yml", "runs:\n  steps:\n    - run: actionlint\n")
        self.write("Dockerfile", "FROM x\nRUN apt-get update && \\\n    shellcheck a.sh\n")
        self.write("lint", "#!/usr/bin/env bash\npython3 -m mypy src\n")
        self.write("ci/gate.py", 'TOOL = ["uv", "run"]\nLANE = [*TOOL, "basedpyright"]\n')
        self.write("ci.toml", '[local.gate]\nrun = ["cargo", "deny", "check"]\n')
        self.write("ci/lint.py", 'import subprocess, sys\nsubprocess.run([sys.executable, "-m", "pylint", "x"])\n')
        findings = check_gen_039(self.root)
        self.lines(findings)
        tools = sorted(f.message.split("`")[1] for f in findings)
        self.assertEqual(
            [
                "actionlint",
                "basedpyright",
                "cargo deny",
                "cargo fmt",
                "mypy",
                "pylint",
                "ruff",
                "shellcheck",
                "soldr cargo clippy",
            ],
            tools,
        )

    def test_checker_repository_is_exempt(self) -> None:
        self.write("ci_lint/precheck.py", "")
        self.write("scripts/x.sh", "ruff check .\n")
        self.assertEqual([], check_gen_039(self.root))


class WarnOnlyTests(_Repo):
    def test_findings_never_change_the_exit_status(self) -> None:
        self.write("ci.toml", 'schema = 3\nprofile = "rust"\n')
        self.write("Cargo.toml", '[package]\nname = "a"\nversion = "0.1.0"\n\n[lib]\nname = "a"\n')
        self.write("scripts/x.sh", "export RUSTFLAGS=-Dwarnings\ncargo test --doc\ncargo clippy\n")
        result = run_precheck(self.root)
        self.assertIsNotNone(result.ci)
        warned = [f for f in result.findings if f.rule in WARN_RULES]
        self.assertEqual(set(WARN_RULES), {f.rule for f in warned})
        self.assertTrue(all(f.status == Status.NEEDS_REVIEW for f in warned))
        others = tuple(f for f in result.findings if f.rule not in WARN_RULES)
        self.assertEqual(has_violations(replace(result, findings=others)), has_violations(result))
        self.assertFalse(has_violations(replace(result, findings=tuple(warned))))


if __name__ == "__main__":
    unittest.main()
