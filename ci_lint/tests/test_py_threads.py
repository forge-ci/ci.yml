# pyright: strict
"""PY-006 (parallel `--threads` default) and `forge-ci/pyrighter` recognition tests."""

from __future__ import annotations

import subprocess
import tempfile
import unittest
from pathlib import Path

from ci_lint.finding import Status
from ci_lint.python_attestation import check_gate_020
from ci_lint.rules.py_threads import (
    ThreadFlagKind,
    TypecheckInvocation,
    check_py_006,
    classify_threads_flag,
    evaluate_typecheck_invocation,
)
from ci_lint.rules.tools import check_gen_004
from ci_lint.tests.helpers import requires_yaml_tooling


class ClassifyThreadsFlagTest(unittest.TestCase):
    def test_parallel_variants(self) -> None:
        self.assertEqual(classify_threads_flag(("--threads",)), ThreadFlagKind.PARALLEL)
        self.assertEqual(classify_threads_flag(("--threads", "8")), ThreadFlagKind.PARALLEL)
        self.assertEqual(classify_threads_flag(("--threads=8",)), ThreadFlagKind.PARALLEL)
        self.assertEqual(classify_threads_flag(("--threads", "auto", "src/")), ThreadFlagKind.PARALLEL)

    def test_serial_variants(self) -> None:
        self.assertEqual(classify_threads_flag(("--threads", "1")), ThreadFlagKind.SERIAL)
        self.assertEqual(classify_threads_flag(("--threads=1", "src/")), ThreadFlagKind.SERIAL)

    def test_omitted_and_exempt(self) -> None:
        self.assertEqual(classify_threads_flag(("src/",)), ThreadFlagKind.OMITTED)
        for flag in ("--version", "--help", "--watch", "-w", "--stats", "--dependencies", "--verifytypes"):
            self.assertEqual(classify_threads_flag((flag,)), ThreadFlagKind.EXEMPT)


class EvaluatePy006Test(unittest.TestCase):
    def test_red_basedpyright_without_threads_is_needs_review(self) -> None:
        inv = TypecheckInvocation(".github/workflows/ci.yml", 21, "basedpyright", ThreadFlagKind.OMITTED, False)
        finding = evaluate_typecheck_invocation(inv)
        self.assertIsNotNone(finding)
        assert finding is not None
        self.assertEqual(finding.rule, "PY-006")
        self.assertEqual(finding.status, Status.NEEDS_REVIEW)

    def test_red_explicit_threads_1_is_violation_for_both_tools(self) -> None:
        for tool in ("basedpyright", "pyrighter"):
            inv = TypecheckInvocation("lint", 4, tool, ThreadFlagKind.SERIAL, False)
            finding = evaluate_typecheck_invocation(inv)
            self.assertIsNotNone(finding)
            assert finding is not None
            self.assertEqual(finding.rule, "PY-006")
            self.assertEqual(finding.status, Status.VIOLATION)

    def test_green_bare_pyrighter_is_parallel_by_default(self) -> None:
        inv = TypecheckInvocation(".github/workflows/ci.yml", 21, "pyrighter", ThreadFlagKind.OMITTED, False)
        self.assertIsNone(evaluate_typecheck_invocation(inv))

    def test_green_basedpyright_with_threads_and_allow_comment(self) -> None:
        parallel = TypecheckInvocation("lint", 3, "basedpyright", ThreadFlagKind.PARALLEL, False)
        allowed = TypecheckInvocation("lint", 4, "basedpyright", ThreadFlagKind.SERIAL, True)
        self.assertIsNone(evaluate_typecheck_invocation(parallel))
        self.assertIsNone(evaluate_typecheck_invocation(allowed))


class Py006RepoScanTest(unittest.TestCase):
    def _init_git_repo(self, root: Path, files: dict[str, str]) -> None:
        subprocess.run(["git", "init", "-q"], cwd=root, check=True, timeout=30)
        for rel, content in files.items():
            path = root / rel
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(content, encoding="utf-8")
        subprocess.run(["git", "add", "."], cwd=root, check=True, timeout=30)

    def test_red_to_green_repo_scan(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            self._init_git_repo(
                root,
                {
                    "src/app.py": "x: int = 1\n",
                    "lint": "uv run basedpyright src/\n",
                },
            )
            red = check_py_006(root)
            self.assertEqual([f.rule for f in red], ["PY-006"])
            self.assertEqual(red[0].status, Status.NEEDS_REVIEW)

            (root / "lint").write_text("uv run basedpyright --threads 8 src/\n", encoding="utf-8")
            self.assertEqual(check_py_006(root), [])

            (root / "lint").write_text("uv run pyrighter src/\n", encoding="utf-8")
            self.assertEqual(check_py_006(root), [])

            (root / "lint").write_text("uv run pyrighter --threads 1 src/\n", encoding="utf-8")
            serial = check_py_006(root)
            self.assertEqual([f.status for f in serial], [Status.VIOLATION])

            (root / "lint").write_text(
                "uv run pyrighter --threads 1 src/ # ci-lint: allow PY-006 debugging single-thread trace\n",
                encoding="utf-8",
            )
            self.assertEqual(check_py_006(root), [])

    @requires_yaml_tooling
    def test_gen_004_and_gate_020_accept_pyrighter_and_tool_pyrighter(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            self._init_git_repo(
                root,
                {
                    "src/app.py": "x: int = 1\n",
                    "pyproject.toml": "[tool.pyrighter]\n[tool.ruff.lint]\nselect = ['I']\n",
                    "lint": "uv run pyrighter src/\nuv run ruff check .\nuv run ruff format --check .\n",
                    ".github/workflows/ci.yml": (
                        "name: CI\non: [push]\njobs:\n  lint:\n    runs-on: ubuntu-24.04\n"
                        "    steps:\n"
                        "      - run: uv run --no-project pyrighter src/\n"
                        "      - run: uv run --no-project ruff check .\n"
                        "      - run: uv run --no-project ruff format --check .\n"
                    ),
                },
            )
            self.assertEqual(check_gen_004(root), [])
            self.assertEqual(check_gate_020(root), [])
            self.assertEqual(check_py_006(root), [])


if __name__ == "__main__":
    unittest.main()
