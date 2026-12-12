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
        self.assertEqual([], self.findings({
            "bin/tool": "#!/usr/bin/env python3\n", "vendor/x.sh": "echo\n", "lint": "true\n",
        }))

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
