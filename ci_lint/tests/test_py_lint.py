# pyright: strict
"""RED -> GREEN tests for `ci-lint py lint` file discovery (forge-ci/ci.yml#743)."""

from __future__ import annotations

import argparse
import io
import shutil
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from dataclasses import dataclass
from pathlib import Path

from ci_lint.proc import run_captured
from ci_lint.py_lint import register, tracked_python


@dataclass(frozen=True)
class CliRunResult:
    returncode: int
    stdout: str
    stderr: str


def _run_py_lint_cli(*argv: str) -> CliRunResult:
    parser = argparse.ArgumentParser(prog="ci-lint")
    sub = parser.add_subparsers(dest="command", required=True)
    register(sub)
    args = parser.parse_args(["py", "lint", *argv])
    stdout = io.StringIO()
    stderr = io.StringIO()
    with redirect_stdout(stdout), redirect_stderr(stderr):
        rc: int = args.func(args)
    return CliRunResult(returncode=rc, stdout=stdout.getvalue(), stderr=stderr.getvalue())


class PyLintFileDiscoveryTest(unittest.TestCase):
    def setUp(self) -> None:
        if shutil.which("git") is None:
            self.skipTest("git not on PATH")
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        proc = run_captured(["git", "init", "-q"], cwd=self.root)
        self.assertTrue(proc.ok, proc.stderr)

    def _write(self, rel: str, content: str) -> Path:
        path = self.root / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content, encoding="utf-8")
        return path

    def _git_add(self, *paths: str) -> None:
        proc = run_captured(["git", "add", *paths], cwd=self.root)
        self.assertTrue(proc.ok, proc.stderr)

    def test_untracked_non_ignored_py_file_with_py002_violation_is_caught_before_git_add(self) -> None:
        """Issue #743: brand-new untracked `.py` files must be scanned before `git add`,
        while `.gitignore`d `.py` files remain excluded."""

        self._write(".gitignore", "ignored.py\nbuild/\n")
        self._write("src/clean.py", "def ok() -> int:\n    return 1\n")
        self._git_add(".gitignore", "src/clean.py")

        # Untracked, non-gitignored file in a nested directory with a PY-002 violation.
        untracked_rel = ".github/scripts/sign_pr_attestation.py"
        self._write(untracked_rel, "def load_claim() -> tuple[str, int]:\n    return ('a', 1)\n")

        # Gitignored files with PY-002 violations that must NOT be scanned.
        self._write("ignored.py", "def bad() -> tuple[str, int]:\n    return ('x', 2)\n")
        self._write("build/generated.py", "def gen() -> dict[str, int]:\n    return {}\n")

        discovered = tracked_python(self.root)
        self.assertEqual(discovered, [untracked_rel, "src/clean.py"])

        run = _run_py_lint_cli("--root", str(self.root), "--rules", "PY-002")
        self.assertEqual(
            run.returncode, 1, f"expected PY-002 failure on untracked file; stdout={run.stdout!r} stderr={run.stderr!r}"
        )
        self.assertIn(f"[PY-002] {untracked_rel}:1:", run.stdout)
        self.assertNotIn("ignored.py", run.stdout)
        self.assertNotIn("build/generated.py", run.stdout)

        # Fixing the untracked file to use a frozen dataclass turns the check GREEN before `git add`.
        self._write(
            untracked_rel,
            "from dataclasses import dataclass\n\n"
            "@dataclass(frozen=True)\n"
            "class Claim:\n"
            "    subject: str\n"
            "    issued_at: int\n\n"
            "def load_claim() -> Claim:\n"
            "    return Claim('a', 1)\n",
        )
        run_green = _run_py_lint_cli("--root", str(self.root), "--rules", "PY-002")
        self.assertEqual(
            run_green.returncode, 0, f"expected clean check; stdout={run_green.stdout!r} stderr={run_green.stderr!r}"
        )

    def test_deleted_in_worktree_tracked_py_file_is_skipped_gracefully(self) -> None:
        """A tracked `.py` file removed on disk without `git rm` must not break discovery or scanning."""

        old_path = self._write("src/removed.py", "def legacy() -> tuple[str, int]:\n    return ('a', 1)\n")
        self._write("src/keep.py", "def ok() -> int:\n    return 1\n")
        self._git_add("src/removed.py", "src/keep.py")

        old_path.unlink()

        self.assertEqual(tracked_python(self.root), ["src/keep.py"])
        run = _run_py_lint_cli("--root", str(self.root), "--rules", "PY-002")
        self.assertEqual(
            run.returncode,
            0,
            f"expected clean check after worktree deletion; stdout={run.stdout!r} stderr={run.stderr!r}",
        )


if __name__ == "__main__":
    unittest.main()
