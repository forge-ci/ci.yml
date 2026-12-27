"""GATE-021: shell sources need a shellcheck invocation in the lint entry point."""

import tempfile
from pathlib import Path
from unittest import TestCase

from ci_lint.proc import run_captured
from ci_lint.shell_lint import check_gate_021

SHELLCHECK = "uvx --from shellcheck-py==0.11.0.1 shellcheck -S info a.sh\n"


def _repo(files: dict[str, str]) -> tempfile.TemporaryDirectory[str]:
    tmp = tempfile.TemporaryDirectory()
    root = Path(tmp.name)
    for rel, content in files.items():
        path = root / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content, encoding="utf-8")
    assert run_captured(["git", "init", "-q"], cwd=root).ok
    assert run_captured(["git", "add", "."], cwd=root).ok
    return tmp


class ShellLintGateTests(TestCase):
    def findings(self, files: dict[str, str]) -> list[str]:
        tmp = _repo(files)
        self.addCleanup(tmp.cleanup)
        return [finding.message for finding in check_gate_021(Path(tmp.name))]

    def test_repo_without_shell_passes(self) -> None:
        self.assertEqual([], self.findings({"app.py": "x = 1\n", "lint": "ruff check .\n"}))

    def test_shell_without_shellcheck_is_flagged(self) -> None:
        messages = self.findings({"a.sh": "echo a\n", "lint": "ruff check .\n"})
        self.assertEqual(1, len(messages))
        self.assertIn("no shellcheck invocation", messages[0])

    def test_shebang_script_counts_as_shell(self) -> None:
        messages = self.findings({"bin/tool": "#!/usr/bin/env bash\necho a\n", "lint": "ruff check .\n"})
        self.assertEqual(1, len(messages))

    def test_python_shebang_and_vendored_shell_are_ignored(self) -> None:
        self.assertEqual(
            [],
            self.findings(
                {
                    "bin/tool": "#!/usr/bin/env python3\n",
                    "vendor/x.sh": "echo\n",
                    "lint": "true\n",
                }
            ),
        )

    def test_shellcheck_at_info_passes(self) -> None:
        self.assertEqual([], self.findings({"a.sh": "echo a\n", "lint": SHELLCHECK}))

    def test_shellcheck_default_severity_passes(self) -> None:
        self.assertEqual([], self.findings({"a.sh": "echo a\n", "lint": "shellcheck a.sh\n"}))

    def test_weak_severity_is_flagged(self) -> None:
        for flag in ("-S warning", "-Swarning", "--severity=error", "--severity warning"):
            messages = self.findings({"a.sh": "echo a\n", "lint": f"shellcheck {flag} a.sh\n"})
            self.assertEqual(1, len(messages), flag)
            self.assertIn("severity", messages[0])

    def test_workflow_invocation_counts(self) -> None:
        workflow = "jobs:\n  lint:\n    runs-on: ubuntu-latest\n    steps:\n      - run: shellcheck -S style a.sh\n"
        self.assertEqual([], self.findings({"a.sh": "echo\n", ".github/workflows/ci.yml": workflow}))

    def test_untracked_non_ignored_shell_file_is_flagged_before_git_add(self) -> None:
        tmp = _repo({".gitignore": "ignored.sh\n", "lint": "ruff check .\n"})
        self.addCleanup(tmp.cleanup)
        root = Path(tmp.name)
        (root / "ignored.sh").write_text("echo ignored\n", encoding="utf-8")
        self.assertEqual([], check_gate_021(root))
        (root / "new_script.sh").write_text("echo new\n", encoding="utf-8")
        messages = [finding.message for finding in check_gate_021(root)]
        self.assertEqual(1, len(messages), messages)
        self.assertIn("no shellcheck invocation", messages[0])


class SoldrLintShellStepTests(TestCase):
    """#656: `soldr lint` runs pinned shellcheck (`-S info`) since soldr 0.9.69."""

    def findings(self, files: dict[str, str]) -> list[str]:
        tmp = _repo({"a.sh": "echo a\n", "Cargo.toml": "[package]\n", **files})
        self.addCleanup(tmp.cleanup)
        return [finding.message for finding in check_gate_021(Path(tmp.name))]

    def workflow(self, run: str, version: str = "") -> dict[str, str]:
        pin = (
            f"      - uses: forge-ci/setup-soldr@v0\n        with:\n          version: '{version}'\n" if version else ""
        )
        return {".github/workflows/ci.yml": f"jobs:\n  lint:\n    steps:\n{pin}      - run: {run}\n"}

    def test_soldr_lint_suites_with_the_shell_step_pass(self) -> None:
        for run in ("soldr lint", "soldr lint --check", "soldr lint rust", "soldr --no-cache lint all"):
            self.assertEqual([], self.findings(self.workflow(run)), run)

    def test_prooft_soldr_lane_passes(self) -> None:
        definition = "version: 1\nlanes:\n  rust: {run: soldr}\ngates:\n  rust/all/lint: {lane: rust}\n"
        self.assertEqual([], self.findings({"ci-attestations.yml": definition}))
        block = "version: 1\nlanes:\n  rust:\n    run: soldr\ngates:\n  rust/all/lint: {lane: rust}\n"
        self.assertEqual([], self.findings({"ci-attestations.yml": block}))

    def test_suites_without_the_shell_step_are_flagged(self) -> None:
        for run in ("soldr lint python", "soldr lint deps", "soldr lint ci", "soldr lint plan", "soldr cargo clippy"):
            self.assertEqual(1, len(self.findings(self.workflow(run))), run)

    def test_disabled_shell_step_is_flagged(self) -> None:
        for table in ("shell = false\n", 'steps = ["fmt", "clippy"]\n'):
            manifest = f"[workspace.metadata.soldr.lint]\n{table}"
            self.assertEqual(1, len(self.findings({**self.workflow("soldr lint"), "Cargo.toml": manifest})), table)

    def test_weak_soldr_severity_is_flagged(self) -> None:
        manifest = '[workspace.metadata.soldr.lint]\nshell = { severity = "warning" }\n'
        messages = self.findings({**self.workflow("soldr lint"), "Cargo.toml": manifest})
        self.assertIn("severity warning", messages[0])

    def test_direct_shellcheck_still_passes_when_the_soldr_step_is_off(self) -> None:
        self.assertEqual(
            [], self.findings({"lint": SHELLCHECK, "Cargo.toml": "[workspace.metadata.soldr.lint]\nshell = false\n"})
        )

    def test_soldr_older_than_the_shell_step_is_flagged(self) -> None:
        self.assertEqual(1, len(self.findings(self.workflow("soldr lint", version="0.9.68"))))
        self.assertEqual([], self.findings(self.workflow("soldr lint", version="0.9.69")))

    def test_old_pin_in_a_job_without_lint_is_ignored(self) -> None:
        experiment = (
            "jobs:\n  bench:\n    steps:\n      - uses: forge-ci/setup-soldr@v0\n        with:\n"
            "          version: '0.9.60'\n      - run: soldr cargo build\n"
        )
        files = {**self.workflow("soldr lint"), ".github/workflows/experiment.yml": experiment}
        self.assertEqual([], self.findings(files))
        indirect = experiment.replace("soldr cargo build", "./lint")
        files[".github/workflows/experiment.yml"] = indirect
        self.assertEqual(1, len(self.findings(files)))
