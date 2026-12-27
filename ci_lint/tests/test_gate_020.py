"""Exact-tree Python lint admission for a changed PR."""

from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import TestCase

from ci_lint.attestations import make
from ci_lint.proc import run_captured
from ci_lint.python_attestation import check_gate_020, python_changed, require_python_attestation

STANDARD_GATES = ("python/all/basedpyright", "python/all/ruff-check", "python/all/ruff-format")


class PythonAttestationTests(TestCase):
    def setUp(self) -> None:
        tmp = TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.git("init", "-q")
        self.git("config", "user.name", "Test")
        self.git("config", "user.email", "test@example.test")
        self.base = self.commit("app.py", "x = 1\n")

    def git(self, *args: str) -> str:
        result = run_captured(["git", *args], cwd=self.root)
        self.assertTrue(result.ok, result.stderr)
        return result.stdout.strip()

    def commit(self, path: str, content: str) -> str:
        (self.root / path).write_text(content, encoding="utf-8")
        self.git("add", path)
        self.git("commit", "-qm", path)
        return self.git("rev-parse", "HEAD")

    def stamp(self, gate: str = "python/all/lint", lane: str = "py-static") -> str:
        proof = make(
            gate,
            tree=self.git("rev-parse", "HEAD^{tree}"),
            parents=(self.base,),
            lane=lane,
            key="",
            via="run",
            secs=1,
        )
        self.git("commit", "--amend", "-qm", f"Python change\n\n{proof.trailer()}")
        return self.git("rev-parse", "HEAD")

    def test_python_change_needs_exact_proof_and_cannot_claim_unchanged(self) -> None:
        head = self.commit("app.py", "x = 2\n")
        self.assertIn("GATE-020", require_python_attestation(self.root, self.base, head) or "")
        skipped = self.stamp("python/all/unchanged", "py-static")
        self.assertIsNotNone(require_python_attestation(self.root, self.base, skipped))
        attested = self.stamp()
        self.assertIsNotNone(require_python_attestation(self.root, self.base, attested))
        proofs = [
            make(
                gate,
                tree=self.git("rev-parse", "HEAD^{tree}"),
                parents=(self.base,),
                lane="py-static",
                key="",
                via="run",
                secs=1,
            ).trailer()
            for gate in STANDARD_GATES
        ]
        for count in (2, 3):
            self.git("commit", "--amend", "-qm", "Python change\n\n" + "\n".join(proofs[:count]))
            error = require_python_attestation(self.root, self.base, self.git("rev-parse", "HEAD"))
            if count == 2:
                self.assertIsNotNone(error)
            else:
                self.assertIsNone(error)
        (self.root / "app.py").write_text("x = 3\n", encoding="utf-8")
        self.git("commit", "--amend", "--no-edit", "-aq")
        self.assertIsNotNone(require_python_attestation(self.root, self.base, self.git("rev-parse", "HEAD")))

    def test_unrelated_change_and_changed_configuration(self) -> None:
        docs = self.commit("README.md", "docs\n")
        self.assertFalse(python_changed(self.root, self.base, docs))
        self.assertIsNone(require_python_attestation(self.root, self.base, docs))
        lint_config = self.commit("ruff.toml", "[lint]\n")
        self.assertTrue(python_changed(self.root, self.base, lint_config))

    def test_push_contract_requires_declaration_when_opted_in(self) -> None:
        self.commit("push", "prooft --push\n")
        self.commit("pyproject.toml", "[tool.basedpyright]\n[tool.ruff.lint]\nselect = ['I']\n")
        self.commit("lint", "uv run basedpyright\nuv run ruff check .\nuv run ruff format --check .\n")
        # Omitting ci-attestations.yml is valid (Python lint runs in CI, #597).
        self.assertEqual(check_gate_020(self.root), [])
        # Once a repo opts into ci-attestations.yml, all three gates are required.
        self.commit("ci-attestations.yml", "version: 1\ngates:\n  python/all/lint: {lane: py-static}\n")
        self.assertEqual([finding.rule for finding in check_gate_020(self.root)], ["GATE-020"])
        self.commit(
            "ci-attestations.yml",
            "version: 1\ngates:\n" + "".join(f"  {gate}: {{lane: py-static}}\n" for gate in STANDARD_GATES),
        )
        self.assertEqual(check_gate_020(self.root), [])

    def test_python_repo_checks_toolchain_without_requiring_ci_attestations(self) -> None:
        findings = check_gate_020(self.root)
        self.assertTrue(any("basedpyright configuration" in f.message for f in findings))
        self.assertFalse(any(f.path == "ci-attestations.yml" for f in findings))

    def test_detects_legacy_commands_but_not_inactive_dependencies(self) -> None:
        self.commit(
            "pyproject.toml",
            "[tool.basedpyright]\n[tool.ruff.lint]\nselect = ['I']\n[dependency-groups]\ndev = ['mypy']\n",
        )
        self.commit(
            "lint", "uv run --with pylint python -m pylint src\nruff check .\nruff format --check .\nbasedpyright\n"
        )
        messages = " ".join(f.message for f in check_gate_020(self.root))
        self.assertIn("primary Python lint uses pylint", messages)
        self.assertNotIn("primary Python lint uses mypy", messages)

    def test_ruff_requires_import_sorting_and_check_only_formatting(self) -> None:
        self.commit("pyrightconfig.json", '{"typeCheckingMode": "basic"}\n')
        self.commit("lint", "basedpyright\nruff check .\nruff format .\n")
        messages = " ".join(f.message for f in check_gate_020(self.root))
        self.assertIn("Ruff check with I", messages)
        self.assertIn("Ruff format --check", messages)

    def test_py_lint_baseline_requires_local_push_or_lint_wiring(self) -> None:
        (self.root / "ci").mkdir(exist_ok=True)
        self.commit("pyproject.toml", "[tool.basedpyright]\n[tool.ruff.lint]\nselect = ['I']\n")
        self.commit("lint", "basedpyright\nruff check .\nruff format --check .\n")
        baseline = self.commit("ci/py-lint-baseline.json", '{"files": {}}\n')
        # Editing py-lint-baseline.json counts as a Python input change.
        self.assertTrue(python_changed(self.root, self.base, baseline))
        # Missing local `ci-lint py lint` wiring -> GATE-020 violation.
        findings = check_gate_020(self.root)
        self.assertTrue(any("ci/py-lint-baseline.json" in f.message for f in findings), findings)
        # Wiring `ci-lint py lint` into local lint clears the finding.
        self.commit(
            "lint",
            "basedpyright\nruff check .\nruff format --check .\nci-lint py lint --root . --baseline ci/py-lint-baseline.json\n",
        )
        self.assertEqual(check_gate_020(self.root), [])

    def test_untracked_non_ignored_python_file_triggers_gate_020_before_git_add(self) -> None:
        with TemporaryDirectory() as tmp:
            repo = Path(tmp)
            self.assertTrue(run_captured(["git", "init", "-q"], cwd=repo).ok)
            (repo / ".gitignore").write_text("ignored.py\n", encoding="utf-8")
            (repo / "ignored.py").write_text("x = 1\n", encoding="utf-8")
            self.assertTrue(run_captured(["git", "add", ".gitignore"], cwd=repo).ok)
            # Only a gitignored Python file exists -> GATE-020 stays quiet.
            self.assertEqual(check_gate_020(repo), [])
            # Adding an untracked non-ignored Python file triggers GATE-020 before `git add`.
            (repo / "new_script.py").write_text("x = 1\n", encoding="utf-8")
            findings = check_gate_020(repo)
            self.assertTrue(any("basedpyright configuration" in f.message for f in findings), findings)
