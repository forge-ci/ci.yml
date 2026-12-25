"""GEN-004 and GATE-020 accept `soldr lint`'s own Python step (soldr#5337), and only when it runs."""

from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import TestCase

from ci_lint.finding import Status
from ci_lint.proc import run_captured
from ci_lint.python_attestation import check_gate_020
from ci_lint.rules.tools import check_gen_004
from ci_lint.shell_lint import check_gate_021

LINT_TABLE = "[workspace.metadata.soldr.lint]\n"
DECLARED = LINT_TABLE + 'steps = ["python", "shell", "fmt", "clippy", "dylint"]\n'
PYRIGHT_OFF = '[workspace.metadata.soldr.lint.python.basedpyright]\nmode = "off"\n'
RUST_LINT = "soldr lint rust --check --cross-dylint"
# clud 829b2490: Ruff and shellcheck moved into `soldr lint`, basedpyright stayed in the script.
CLUD_SCRIPT = """import sys

from running_process import RunningProcess


def run(cmd: list[str]) -> int:
    return RunningProcess(cmd).wait()


def main() -> int:
    return run([sys.executable, "-m", "basedpyright"])
"""


class SoldrLintCase(TestCase):
    def repo(self, run: str, manifest: str | None = DECLARED, *extra: tuple[str, str], version: str = "") -> Path:
        tmp = TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        root = Path(tmp.name)
        pin = f"\n        with:\n          version: '{version}'" if version else ""
        lines = "".join(f"          {line}\n" for line in run.splitlines())
        files = [
            ("app.py", "x = 1\n"),
            ("pyproject.toml", "[tool.basedpyright]\n"),
            (
                ".github/workflows/ci.yml",
                "on: pull_request\njobs:\n  lint:\n    runs-on: ubuntu-24.04\n    steps:\n"
                f"      - uses: forge-ci/setup-soldr@v0{pin}\n      - run: |\n{lines}",
            ),
            *([("Cargo.toml", manifest)] if manifest is not None else []),
            *extra,
        ]
        for name, content in files:
            path = root / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(content, encoding="utf-8")
        for command in (("git", "init", "-q"), ("git", "add", "-A")):
            self.assertTrue(run_captured([*command], cwd=root).ok)
        return root

    def missing(self, root: Path) -> list[str]:
        """What GEN-004 and GATE-020 still ask for; both must agree."""
        gen = " ".join(f.message for f in check_gen_004(root) if f.status == Status.VIOLATION)
        gate = " ".join(f.message for f in check_gate_020(root) if "missing primary" in f.message)
        names = (
            ("ruff-check", "'ruff check' with I", "Ruff check with I"),
            ("ruff-format", "'ruff format --check'", "Ruff format --check"),
            ("basedpyright", "'basedpyright'", ": basedpyright"),
        )
        self.assertEqual([n for n, a, _ in names if a in gen], [n for n, _, b in names if b in gate])
        return [n for n, a, _ in names if a in gen]


ALL = ["ruff-check", "ruff-format", "basedpyright"]
RUFF = ALL[:2]


class PythonStepTests(SoldrLintCase):
    def test_declared_step_satisfies_both_rules(self) -> None:
        for run in ("soldr lint", "soldr lint --check", RUST_LINT, "soldr --no-cache lint all", "soldr lint python"):
            with self.subTest(run=run):
                self.assertEqual([], self.missing(self.repo(run)))

    def test_a_python_table_declares_the_step(self) -> None:
        table = LINT_TABLE + "[workspace.metadata.soldr.lint.python]\npaths = []\n"
        for manifest in (table, LINT_TABLE + "python = true\n"):
            self.assertEqual([], self.missing(self.repo(RUST_LINT, manifest)), manifest)

    def test_package_metadata_is_read_like_soldr(self) -> None:
        package = DECLARED.replace("workspace", "package")
        self.assertEqual([], self.missing(self.repo(RUST_LINT, package)))
        shadowed = "[workspace.metadata.soldr]\ntargets = []\n" + package
        self.assertEqual(ALL, self.missing(self.repo(RUST_LINT, shadowed)))

    def test_an_undeclared_step_still_fails(self) -> None:
        for manifest in (None, "[workspace]\n", LINT_TABLE, LINT_TABLE + 'steps = ["fmt", "clippy", "dylint"]\n'):
            with self.subTest(manifest=manifest):
                self.assertEqual(ALL, self.missing(self.repo("soldr lint rust", manifest)))

    def test_the_python_suite_needs_no_declaration(self) -> None:
        self.assertEqual([], self.missing(self.repo("soldr lint python --check", None)))
        off = LINT_TABLE + 'steps = ["fmt"]\n'
        self.assertEqual(ALL, self.missing(self.repo("soldr lint python", off)))

    def test_a_disabled_step_still_fails(self) -> None:
        self.assertEqual(ALL, self.missing(self.repo(RUST_LINT, DECLARED + "python = false\n")))
        root = self.repo(RUST_LINT)
        (root / "pyproject.toml").unlink()
        self.assertEqual(ALL, self.missing(root))

    def test_suites_without_the_step_still_fail(self) -> None:
        for suite in ("deps", "ci", "plan", "gate", "attest-plan", "--ci-only", "rust --remote-only", "--help"):
            with self.subTest(suite=suite):
                self.assertEqual(ALL, self.missing(self.repo(f"soldr lint {suite}")))

    def test_only_and_skip_leave_checks_out(self) -> None:
        cases = (
            ("--only fmt", ALL),
            ('--only "python: ruff check"', ["ruff-format", "basedpyright"]),
            ("--only='python: ruff format' --only='python: ruff check'", ["basedpyright"]),
            ('--skip "python: ruff check"', ["ruff-check"]),
            ("--skip='python: ruff format'", ["ruff-format"]),
            ('\\\n  --skip "python: ruff check"', ["ruff-check"]),
            ("--skip dylint", []),
        )
        for flags, expected in cases:
            with self.subTest(flags=flags):
                self.assertEqual(expected, self.missing(self.repo(f"soldr lint rust --check {flags}")))

    def test_two_partial_runs_add_up(self) -> None:
        run = "soldr lint --only 'python: ruff check'\nsoldr lint --skip 'python: ruff check'"
        self.assertEqual([], self.missing(self.repo(run)))

    def test_another_manifest_is_no_evidence(self) -> None:
        self.assertEqual(ALL, self.missing(self.repo("soldr lint --manifest-path sub/Cargo.toml")))
        self.assertEqual([], self.missing(self.repo("soldr lint --manifest-path ./Cargo.toml")))

    def test_tool_switches(self) -> None:
        ruff = DECLARED + "[workspace.metadata.soldr.lint.python.ruff]\n"
        cases = (
            (ruff + "check = false\nisort = false\n", "", ["ruff-check"]),
            (ruff + "check = false\n", "", ["ruff-check"]),
            (ruff + "isort = false\n", "", ["ruff-check"]),
            (ruff + "isort = false\n", " --isort", []),
            (ruff + "black = false\n", "", ["ruff-format"]),
            (ruff + "black = false\n", " --black", []),
            (DECLARED, " --fix", ["ruff-format"]),
            (DECLARED + PYRIGHT_OFF, "", ["basedpyright"]),
        )
        for manifest, flags, expected in cases:
            with self.subTest(manifest=manifest, flags=flags):
                self.assertEqual(expected, self.missing(self.repo("soldr lint" + flags, manifest)))

    def test_import_sorting_may_come_from_the_ruff_config(self) -> None:
        manifest = DECLARED + "[workspace.metadata.soldr.lint.python.ruff]\nisort = false\n"
        config = ("pyproject.toml", '[tool.basedpyright]\n[tool.ruff.lint]\nselect = ["E", "I"]\n')
        self.assertEqual([], self.missing(self.repo(RUST_LINT, manifest, config)))

    def test_an_extra_that_runs_the_tool_replaces_the_built_in(self) -> None:
        """soldr skips its Ruff checks when `extra` runs Ruff, so only the extra counts."""
        extra = LINT_TABLE + 'steps = ["python"]\nextra = [["uvx", "ruff", "format", "--check", "."]]\n'
        self.assertEqual(["ruff-check"], self.missing(self.repo(RUST_LINT, extra)))

    def test_soldr_older_than_the_step_still_fails(self) -> None:
        self.assertEqual(ALL, self.missing(self.repo("soldr lint", version="0.9.66")))
        self.assertEqual([], self.missing(self.repo("soldr lint", version="0.9.67")))

    def test_prooft_soldr_lane_counts_for_gate_020(self) -> None:
        root = self.repo("true", DECLARED, ("ci-attestations.yml", "version: 1\nlanes:\n  rust:\n    run: soldr\n"))
        self.assertFalse([f for f in check_gate_020(root) if "missing primary" in f.message])

    def test_soldr_lint_outside_the_lint_job_is_no_evidence_for_gen_004(self) -> None:
        other = "on: push\njobs:\n  nightly:\n    runs-on: ubuntu-24.04\n    steps:\n      - run: soldr lint\n"
        root = self.repo("true", DECLARED, (".github/workflows/nightly.yml", other))
        self.assertIn("ruff check", check_gen_004(root)[0].message)


class CludLayoutTests(SoldrLintCase):
    """The layout of clud 829b2490 passes; dropping either half still fails."""

    RUN = f".venv/bin/python ci/lint.py --static-only\n{RUST_LINT}"

    def test_ruff_from_soldr_and_basedpyright_from_the_script(self) -> None:
        root = self.repo(self.RUN, DECLARED + PYRIGHT_OFF, ("ci/lint.py", CLUD_SCRIPT))
        self.assertEqual([], self.missing(root))

    def test_soldr_is_not_credited_for_basedpyright(self) -> None:
        root = self.repo(self.RUN, DECLARED + PYRIGHT_OFF, ("ci/lint.py", "print('x')\n"))
        self.assertEqual(["basedpyright"], self.missing(root))

    def test_a_list_that_no_runner_receives_is_no_evidence(self) -> None:
        script = CLUD_SCRIPT.replace("return run([", "return len([")
        root = self.repo(self.RUN, DECLARED + PYRIGHT_OFF, ("ci/lint.py", script))
        self.assertIn("basedpyright", check_gen_004(root)[0].message)


class ShellStepFilterTests(SoldrLintCase):
    """GATE-021 honours the same filters as the Python checks."""

    def test_only_and_skip(self) -> None:
        script = ("run.sh", "#!/bin/sh\ntrue\n")
        cases = (
            ("--only fmt", 1),
            ("--skip 'shell: shellcheck'", 1),
            ("--only 'shell: shellcheck'", 0),
            ("--skip fmt", 0),
        )
        for flags, expected in cases:
            with self.subTest(flags=flags):
                self.assertEqual(expected, len(check_gate_021(self.repo(f"soldr lint {flags}", DECLARED, script))))
