"""The ordinary push-time py lint command must reject import and launcher drift."""

import contextlib
import io
import tempfile
import unittest
from pathlib import Path

from ci_lint.cli import main
from ci_lint.proc import run_captured


class LaunchGateTests(unittest.TestCase):
    def test_python_under_github_is_rejected_even_if_sparse_or_excluded(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            for name in (".github/scripts/lint.py", ".github/actions/setup/check.PY", ".github/tool", "ci/check.py"):
                path = root / name
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_text("#!/usr/bin/env -S uv run --script\n", encoding="utf-8")
            for args in (["init", "-q"], ["add", "."]):
                self.assertTrue(run_captured(["git", "-C", directory, *args]).ok)
            (root / ".github/scripts/lint.py").rename(root / "not-checked-out")
            (root / ".github/tool").rename(root / "missing-tool")
            with contextlib.redirect_stdout(io.StringIO()) as output:
                self.assertEqual(main(["py", "lint", "--root", directory, "--exclude", ".github/**"]), 1)
            report = output.getvalue()
            self.assertIn("[PY-008] .github/scripts/lint.py:1", report)
            self.assertIn("[PY-008] .github/actions/setup/check.PY:1", report)
            self.assertIn("[PY-008] .github/tool:1", report)
            self.assertNotIn("[PY-008] ci/check.py", report)

    def test_default_gate_checks_python_shell_and_workflows_before_publication(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            workflow = root / ".github/workflows/check.yml"
            workflow.parent.mkdir(parents=True)
            script = root / "check.py"
            script.write_text('import sys\nsys.path.insert(0, "src")\n', encoding="utf-8")
            runner = root / "lint"
            runner.write_text("#!/bin/sh\npython3 check.py\n", encoding="utf-8")
            workflow.write_text("jobs:\n  check:\n    steps:\n      - run: python check.py\n", encoding="utf-8")
            for args in (["init", "-q"], ["add", "."]):
                self.assertTrue(run_captured(["git", "-C", directory, *args]).ok)
            baseline = root / "baseline.json"
            baseline.write_text('{"rules":{"PY-006":{"check.py":1},"PY-007":{"lint":1}}}', encoding="utf-8")
            command = ["py", "lint", "--root", directory, "--baseline", str(baseline)]
            for extra in ([], ["--write-baseline"], ["--rules", "PY-006,PY-007"]):
                with self.subTest(extra=extra), contextlib.redirect_stdout(io.StringIO()) as output:
                    self.assertEqual(main(command + extra), 1)
                    for message in ("[PY-006] check.py:2", "[PY-007] lint:2", "[PY-007] .github/workflows/check.yml:4"):
                        self.assertIn(message, output.getvalue())
            script.write_text("import sys\nprint(sys.version)\n", encoding="utf-8")
            runner.write_text("#!/bin/sh\nuv run python check.py\n", encoding="utf-8")
            workflow.write_text("jobs:\n  check:\n    steps:\n      - run: uv run python check.py\n", encoding="utf-8")
            with contextlib.redirect_stdout(io.StringIO()):
                self.assertEqual(main(command), 0)

    def test_mutation_in_launchers(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            for name in ("tool", "app.pyw"):
                (Path(directory) / name).write_text("import sys\nsys.path.append('src')\n", encoding="utf-8")
            for args in (["init", "-q"], ["add", "."]):
                self.assertTrue(run_captured(["git", "-C", directory, *args]).ok)
            for extra in ([], ["--rules", "PY-006"]):
                with self.subTest(extra=extra), contextlib.redirect_stdout(io.StringIO()) as output:
                    self.assertEqual(main(["py", "lint", "--root", directory, *extra]), 1)
                    for name in ("tool", "app.pyw"):
                        self.assertIn(f"[PY-006] {name}:2", output.getvalue())
