"""GATE-022: a non-Rust lint lane keyed on include-globs must cover what its checkers read (#532)."""

import tempfile
from pathlib import Path
from unittest import TestCase

from ci_lint.finding import Status
from ci_lint.input_audit import check_gate_022
from ci_lint.proc import run_captured

SOURCES = {"src/a.py": "x = 1\n", "pyproject.toml": "[project]\n", "README.md": "```python\nx = 1\n```\n"}


def _definition(inputs: str, gates: str = "  python/all/fmt: {lane: lint}\n") -> str:
    return f"version: 1\nlanes:\n  lint:\n    run: [./lint]\n    inputs: {inputs}\ngates:\n{gates}"


class InputAuditTest(TestCase):
    def audit(self, files: dict[str, str]):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        root = Path(tmp.name)
        for rel, content in files.items():
            (root / rel).parent.mkdir(parents=True, exist_ok=True)
            (root / rel).write_text(content, encoding="utf-8")
        assert run_captured(["git", "init", "-q"], cwd=root).ok
        assert run_captured(["git", "add", "."], cwd=root).ok
        return check_gate_022(root)

    def test_markdown_missing_from_a_fmt_lane_is_reported_without_failing(self) -> None:
        findings = self.audit({**SOURCES, "ci-attestations.yml": _definition('["src/**", pyproject.toml]')})
        self.assertEqual(["GATE-022"], [f.rule for f in findings])
        self.assertEqual(Status.NEEDS_REVIEW, findings[0].status)
        self.assertIn("README.md", findings[0].message)

    def test_covering_globs_pass(self) -> None:
        inputs = '["src/**", pyproject.toml, "**/*.md"]'
        self.assertEqual([], self.audit({**SOURCES, "ci-attestations.yml": _definition(inputs)}))

    def test_lint_without_fmt_does_not_read_markdown(self) -> None:
        definition = _definition('["src/**", pyproject.toml]', "  python/all/lint: {lane: lint}\n")
        self.assertEqual([], self.audit({**SOURCES, "ci-attestations.yml": definition}))

    def test_sources_and_nested_config_outside_the_globs_are_reported(self) -> None:
        definition = _definition('["src/**"]', "  python/all/types: {lane: lint}\n")
        findings = self.audit({**SOURCES, "tools/b.py": "y = 1\n", "ci-attestations.yml": definition})
        self.assertIn("pyproject.toml", findings[0].message)
        self.assertIn("tools/b.py", findings[0].message)

    def test_cpp_lane(self) -> None:
        definition = _definition('["src/**"]', "  cpp/all/lint: {lane: lint}\n")
        findings = self.audit(
            {"src/a.cpp": "", "include/a.h": "", "CMakeLists.txt": "", "ci-attestations.yml": definition}
        )
        self.assertIn("include/a.h", findings[0].message)
        self.assertIn("CMakeLists.txt", findings[0].message)

    def test_rust_gates_and_lanes_without_inputs_are_not_audited(self) -> None:
        rust = _definition('["src/**"]', "  rust/all/lint: {lane: lint}\n")
        self.assertEqual([], self.audit({**SOURCES, "ci-attestations.yml": rust}))
        keyless = "version: 1\nlanes:\n  lint:\n    run: [./lint]\ngates:\n  python/all/fmt: {lane: lint}\n"
        self.assertEqual([], self.audit({**SOURCES, "ci-attestations.yml": keyless}))

    def test_no_definition(self) -> None:
        self.assertEqual([], self.audit(SOURCES))
