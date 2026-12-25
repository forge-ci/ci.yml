"""Tests for the warn-only fleet build-config rules (forge-ci/soldr#5300):
RUST-041..043 and GEN-039, and RUST-042's required `--cfg tokio_unstable`
(forge-ci/soldr#5346)."""

from __future__ import annotations

import tempfile
import unittest
from dataclasses import replace
from pathlib import Path

from ci_lint.finding import Finding, Status
from ci_lint.precheck import has_violations, render_json, render_markdown_summary, render_text, run_precheck
from ci_lint.rules.fleet_build_config import (
    CANONICAL_DEV_TOML,
    check_rust_041,
    check_rust_042,
    check_rust_043,
    evaluate_rust_042,
)
from ci_lint.rules.lint_entrypoint import check_gen_039

WARN_RULES = ("RUST-041", "RUST-042", "RUST-043", "GEN-039")
FLAG = '"--cfg", "tokio_unstable"'
CONFIG = f"[build]\nrustflags = [{FLAG}]\n"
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
            "  asan:\n    env:\n      RUSTFLAGS: --cfg tokio_unstable -Cdebuginfo=1\n"
            "  musl:\n    env:\n      RUSTFLAGS: >-\n        --cfg tokio_unstable\n        -C target-feature=+crt-static\n"
            "  build:\n    steps:\n"
            "      - run: RUSTFLAGS='--cfg tokio_unstable -Cinstrument-coverage' soldr cargo build\n"
            "      - run: RUSTFLAGS=-Dwarnings soldr cargo build  # ci-lint: allow RUST-042 docs only\n",
        )
        self.write(".github/workflows/release.yml", 'env:\n  RUSTFLAGS: "--cfg tokio_unstable -Cstrip=symbols"\n')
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
        by_path = {f.path: f.message for f in findings}
        self.assertIn("outside an allowlisted context", by_path["ci/run.py"])
        self.assertNotIn("does not start with", by_path["ci/run.py"])
        self.assertIn("does not start with `--cfg tokio_unstable`", by_path["scripts/gate.sh"])


class RequiredFlagTests(_Repo):
    """forge-ci/soldr#5346: every rustflags source starts with the fleet flag."""

    def config_findings(self, config: str | None) -> list[Finding]:
        self.write("Cargo.toml", MANIFEST)
        if config is not None:
            self.write(".cargo/config.toml", config)
        findings = check_rust_042(self.root)
        self.lines(findings)
        self.assertTrue(all(f.rule == "RUST-042" and f.path == ".cargo/config.toml" for f in findings))
        return findings

    def test_workspace_without_the_flag_is_reported(self) -> None:
        for config in (None, "[alias]\nx = 'check'\n", '[build]\nrustflags = ["-Dwarnings"]\n'):
            with self.subTest(config=config):
                findings = self.config_findings(config)
                self.assertEqual(1, len(findings), findings)
                self.assertIn('[build] rustflags must start with "--cfg", "tokio_unstable"', findings[0].message)

    def test_flag_not_leading_or_spelled_as_one_element_is_reported(self) -> None:
        for flags in (
            '"-Dwarnings", "--cfg", "tokio_unstable"',
            '"--cfg=tokio_unstable"',
            '"--cfg", "tokio_unstable_x"',
        ):
            with self.subTest(flags=flags):
                self.assertEqual(1, len(self.config_findings(f"[build]\nrustflags = [{flags}]\n")))

    def test_workspace_with_the_flag_passes(self) -> None:
        self.assertEqual([], self.config_findings(CONFIG))
        self.assertEqual([], self.config_findings('[build]\nrustflags = "--cfg tokio_unstable -Dwarnings"\n'))

    def test_target_list_that_drops_the_flag_is_reported(self) -> None:
        target = "\n[target.x86_64-unknown-linux-gnu]\nlinker = 'clang'\nrustflags = [{}]\n"
        cfg = "\n[target.'cfg(windows)']\nrustflags = [\n  {},\n  \"-Ctarget-feature=+crt-static\",\n]\n"
        dropped = CONFIG + target.format('"-Clink-arg=-fuse-ld=lld"') + cfg.format('"-Clink-arg=/DEBUG"')
        findings = self.config_findings(dropped)
        self.assertEqual([6, 9], [f.line for f in findings])
        self.assertIn("[target.x86_64-unknown-linux-gnu] rustflags must start with", findings[0].message)
        self.assertIn("[target.cfg(windows)] rustflags", findings[1].message)
        fixed = CONFIG + target.format(FLAG + ', "-Clink-arg=-fuse-ld=lld"') + cfg.format(FLAG)
        self.assertEqual([], self.config_findings(fixed))

    def test_quoted_cfg_target_is_located_and_can_opt_out(self) -> None:
        header = "[target.'cfg(all(unix, target_arch = \"x86_64\"))']"
        findings = self.config_findings(CONFIG + f'{header}\nrustflags = ["-Ctarget-cpu=native"]\n')
        self.assertEqual([4], [f.line for f in findings])
        self.assertEqual([], self.config_findings(CONFIG + f"{header}  # ci-lint: allow RUST-042 x\nrustflags = []\n"))

    def test_setdefault_without_arguments_is_ignored(self) -> None:
        self.write("ci/run.py", "import os\nos.environ.setdefault()\n")
        self.assertEqual([], check_rust_042(self.root))

    def test_non_rust_repo_needs_no_cargo_config(self) -> None:
        self.assertEqual([], check_rust_042(self.root))

    def test_workflow_rustflags_that_drops_the_flag_is_reported(self) -> None:
        self.write("Cargo.toml", MANIFEST)
        self.write(".cargo/config.toml", CONFIG)
        workflow = (
            "jobs:\n  coverage:\n    env:\n      RUSTFLAGS: {plain}\n"
            "      CARGO_ENCODED_RUSTFLAGS: '{encoded}'\n"
            "      CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_RUSTFLAGS: >-\n        {plain}\n"
            '    steps:\n      - run: CARGO_BUILD_RUSTFLAGS="{plain}" soldr cargo build\n'
        )
        script = 'import os\nos.environ["RUSTFLAGS"] = "{plain}"\nENV = {{"CARGO_ENCODED_RUSTFLAGS": "{encoded}"}}\n'
        self.write(
            ".github/workflows/ci.yml",
            workflow.format(plain="-Cinstrument-coverage", encoded="-Cinstrument-coverage\\x1f-Dwarnings"),
        )
        self.write("ci/coverage.py", script.format(plain="-Cinstrument-coverage", encoded="-Dwarnings"))
        findings = check_rust_042(self.root)
        self.assertEqual([2, 3, 4, 5, 6, 9], self.lines(findings))
        self.assertTrue(all("does not start with `--cfg tokio_unstable`" in f.message for f in findings))
        self.assertTrue(all("allowlisted" not in f.message for f in findings))
        self.assertIn("CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_RUSTFLAGS", findings[4].message + findings[2].message)

        plain = "--cfg tokio_unstable -Cinstrument-coverage"
        encoded = "--cfg\\x1ftokio_unstable\\x1f-Cinstrument-coverage"
        self.write(".github/workflows/ci.yml", workflow.format(plain=plain, encoded=encoded))
        self.write("ci/coverage.py", script.format(plain=plain, encoded=encoded))
        self.assertEqual([], check_rust_042(self.root))

    def test_values_that_extend_another_source_are_not_judged(self) -> None:
        self.write(
            ".github/workflows/coverage.yml",
            "jobs:\n  cov:\n    env:\n      RUSTFLAGS: ${{ env.BASE_FLAGS }} -Cinstrument-coverage\n"
            '    steps:\n      - run: export RUSTFLAGS="$RUSTFLAGS -Cinstrument-coverage"\n'
            '      - run: RUSTFLAGS+=" -Cinstrument-coverage"\n',
        )
        self.write(
            "ci/coverage.py", 'import os\nos.environ["RUSTFLAGS"] = flags()\nENV = {"RUSTFLAGS": f"{BASE} -g"}\n'
        )
        self.write("ci/coverage_env.py", 'import os\nos.environ["CARGO_ENCODED_RUSTFLAGS"] = "\\x1f".join(FLAGS)\n')
        self.assertEqual([], check_rust_042(self.root))

    def test_opted_out_repo_has_no_finding_and_is_listed_in_the_report(self) -> None:
        self.write("ci.toml", 'schema = 3\nprofile = "rust"\n')
        self.write("Cargo.toml", MANIFEST)
        self.write(
            ".cargo/config.toml",
            "[build]  # ci-lint: allow RUST-042 no tokio in this workspace\n"
            "[target.wasm32-unknown-unknown]\n"
            'rustflags = ["-Ctarget-feature=+atomics"]  # ci-lint: allow RUST-042 wasm has no tokio\n',
        )
        self.write(
            ".github/workflows/coverage.yml",
            "env:\n  RUSTFLAGS: -Cinstrument-coverage  # ci-lint: allow RUST-042 llvm-cov sets its own\n",
        )
        report = evaluate_rust_042(self.root)
        self.assertEqual((), report.findings)
        self.assertEqual(
            [
                (".cargo/config.toml", 1, "no tokio in this workspace"),
                (".cargo/config.toml", 3, "wasm has no tokio"),
                (".github/workflows/coverage.yml", 2, "llvm-cov sets its own"),
            ],
            [(o.path, o.line, o.reason) for o in report.opt_outs],
        )
        result = run_precheck(self.root)
        self.assertEqual([], [f for f in result.findings if f.rule == "RUST-042"])
        self.assertEqual(report.opt_outs, result.opt_outs)
        self.assertFalse(has_violations(replace(result, findings=())))
        text = render_text(result)
        self.assertIn("== opt-outs (3) ==", text)
        self.assertIn("[RUST-042] OPT-OUT .cargo/config.toml:1\n    why:   no tokio in this workspace", text)
        self.assertIn("| RUST-042 | `.cargo/config.toml:3` | wasm has no tokio |", render_markdown_summary(result))
        self.assertIn('"reason": "llvm-cov sets its own"', render_json(result))

    def test_opt_out_without_a_reason_does_not_count(self) -> None:
        self.write("Cargo.toml", MANIFEST)
        self.write(".cargo/config.toml", "[build]  # ci-lint: allow RUST-042\n")
        report = evaluate_rust_042(self.root)
        self.assertEqual(1, len(report.findings))
        self.assertEqual((), report.opt_outs)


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
            'extra = [["uv", "run", "mypy", "src"], ["python3", "ci/ratchet.py"]]\n',
        )
        self.write("ci/ratchet.py", 'import subprocess\nsubprocess.run(["pyright"])\n')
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
        self.write(".github/workflows/ci.yml", "jobs:\n  l:\n    steps:\n      - run: uv run mypy src\n")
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
