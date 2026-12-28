"""Tests for Slice E pyrighter policy integration (forge-ci/pyrighter#13, forge-ci/ci.yml#643)."""

from __future__ import annotations

import subprocess
import tempfile
import unittest
from pathlib import Path

from ci_lint.merge_queue_trust import _PYTHON_MANIFEST_EXACT
from ci_lint.proof_v3 import _matches_python_static
from ci_lint.python_attestation import check_gate_020, python_input
from ci_lint.rules.lint_sources import _RUST_HINT_RE
from ci_lint.soldr_lint_steps import BASEDPYRIGHT, PYRIGHTER, RUFF_CHECK, RUFF_FORMAT, active_checks


class PyrighterPolicyTests(unittest.TestCase):
    def test_soldr_lint_steps_recognizes_pyrighter_config_and_extra(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "pyproject.toml").write_text("[tool.pyrighter]\n", encoding="utf-8")
            (root / "Cargo.toml").write_text(
                '[workspace.metadata.soldr.lint]\nsteps = ["python"]\n'
                '[workspace.metadata.soldr.lint.python.pyrighter]\nmode = "all"\n',
                encoding="utf-8",
            )
            checks = active_checks(("soldr", "lint", "all"), root)
            self.assertIn(PYRIGHTER, checks)
            self.assertNotIn(BASEDPYRIGHT, checks)
            self.assertIn(RUFF_CHECK, checks)
            self.assertIn(RUFF_FORMAT, checks)

            # When extra runs pyrighter, built-in basedpyright/pyrighter does not duplicate it.
            (root / "Cargo.toml").write_text(
                '[workspace.metadata.soldr.lint]\nsteps = ["python"]\nextra = [["uvx", "pyrighter"]]\n',
                encoding="utf-8",
            )
            checks_extra = active_checks(("soldr", "lint", "all"), root)
            self.assertNotIn(BASEDPYRIGHT, checks_extra)
            self.assertNotIn(PYRIGHTER, checks_extra)

    def test_proof_v3_and_merge_queue_track_pyrighter_baselines(self) -> None:
        for path in (
            ".pyrighter/baseline.json",
            ".basedpyright/baseline.json",
            "ci/py-lint-baseline.json",
            "ci/py_lint_baseline.json",
        ):
            self.assertTrue(_matches_python_static(path), path)
            self.assertIn(path, _PYTHON_MANIFEST_EXACT, path)
            self.assertTrue(python_input(path), path)

    def test_rust_hint_regex_recognizes_pyrighter(self) -> None:
        self.assertIsNotNone(_RUST_HINT_RE.search('Command::new("pyrighter")'))

    def test_gate_020_accepts_python_all_pyrighter_gate(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            subprocess.run(["git", "init", "-q"], cwd=root, check=True)
            (root / "pyproject.toml").write_text(
                "[tool.pyrighter]\n[tool.ruff.lint]\nselect = ['I']\n",
                encoding="utf-8",
            )
            (root / "app.py").write_text("x: int = 1\n", encoding="utf-8")
            (root / "lint").write_text(
                "#!/bin/sh\nruff check .\nruff format --check .\npyrighter\n",
                encoding="utf-8",
            )
            (root / "ci-attestations.yml").write_text(
                "version: 1\n"
                "gates:\n"
                "  python/all/pyrighter:\n"
                "    lane: py-static\n"
                "  python/all/ruff-check:\n"
                "    lane: py-static\n"
                "  python/all/ruff-format:\n"
                "    lane: py-static\n",
                encoding="utf-8",
            )
            subprocess.run(["git", "add", "."], cwd=root, check=True)
            findings = check_gate_020(root)
            self.assertEqual(findings, [])
