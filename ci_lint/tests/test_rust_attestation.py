# pyright: strict
"""GATE-020 (stringly parity) + GATE-022 (`rust_attestation.py`: `include_str!` lane parity & `rust/all/unchanged`)."""

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from ci_lint.attestations import make
from ci_lint.finding import Status
from ci_lint.input_audit import check_gate_022
from ci_lint.proc import run_captured
from ci_lint.python_attestation import PythonParitySurface, check_gate_020, evaluate_python_parity, python_input
from ci_lint.rust_attestation import (
    RUST_LINT,
    RUST_UNCHANGED,
    EmbeddedInclude,
    IncludeKind,
    RustLaneConfig,
    check_rust_include_str_parity,
    evaluate_rust_include_str_parity,
    extract_embedded_includes,
    require_rust_attestation,
    rust_changed,
)


class PureGateParityTests(unittest.TestCase):
    def test_pure_python_stringly_parity_decision(self) -> None:
        red = evaluate_python_parity(
            PythonParitySurface(
                has_py_lint_baseline=False,
                py_lint_wired=False,
                has_stringly_baseline=True,
                stringly_wired=False,
            )
        )
        self.assertEqual(1, len(red))
        self.assertEqual("GATE-020", red[0].rule)
        self.assertIn("python-stringly-baseline.json", red[0].message)
        self.assertTrue(python_input("ci/python-stringly-baseline.json"))

        green = evaluate_python_parity(
            PythonParitySurface(
                has_py_lint_baseline=False,
                py_lint_wired=False,
                has_stringly_baseline=True,
                stringly_wired=True,
            )
        )
        self.assertEqual((), green)

    def test_pure_rust_include_str_parity_decision(self) -> None:
        lane = RustLaneConfig(
            config_path="local-gate.toml",
            lane_id="rust",
            exclude=("src/**", "contracts/**"),
            keep=("contracts/kept.json",),
        )
        inc_dropped = EmbeddedInclude(
            source_file="crates/cli/src/main.rs",
            line=12,
            kind=IncludeKind.INCLUDE_STR,
            raw_target="../../../src/pkg/_bundle.py",
            resolved_path="src/pkg/_bundle.py",
        )
        inc_kept = EmbeddedInclude(
            source_file="crates/cli/src/main.rs",
            line=14,
            kind=IncludeKind.INCLUDE_STR,
            raw_target="../../../contracts/kept.json",
            resolved_path="contracts/kept.json",
        )
        existing = frozenset({"src/pkg/_bundle.py", "contracts/kept.json"})
        findings = evaluate_rust_include_str_parity((lane,), (inc_dropped, inc_kept), existing)
        self.assertEqual(1, len(findings))
        self.assertEqual("GATE-022", findings[0].rule)
        self.assertEqual(Status.NEEDS_REVIEW, findings[0].status)
        self.assertIn("src/pkg/_bundle.py", findings[0].message)
        self.assertNotIn("contracts/kept.json", findings[0].message)

    def test_extract_embedded_includes_ignores_comments(self) -> None:
        src = (
            '// include_str!("../../../ignored.py")\n'
            '/* include_bytes!("../../../also_ignored.bin") */\n'
            'const PY: &str = include_str!("../../../src/pkg/_bundle.py");\n'
        )
        found = extract_embedded_includes("crates/cli/src/lib.rs", src)
        self.assertEqual(1, len(found))
        self.assertEqual("src/pkg/_bundle.py", found[0].resolved_path)
        self.assertEqual(3, found[0].line)


class Gate022RustAttestationRepoTests(unittest.TestCase):
    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.git("init", "-q")
        self.git("config", "user.name", "Test")
        self.git("config", "user.email", "test@example.test")

    def git(self, *args: str) -> str:
        res = run_captured(["git", *args], cwd=self.root)
        self.assertTrue(res.ok, res.stderr)
        return res.stdout.strip()

    def write_and_add(self, rel: str, content: str) -> None:
        path = self.root / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content, encoding="utf-8")
        self.git("add", rel)

    def commit(self, msg: str) -> str:
        self.git("commit", "-qm", msg)
        return self.git("rev-parse", "HEAD")

    def test_red_to_green_local_gate_rust_lane_include_str_parity(self) -> None:
        self.write_and_add("src/pkg/_bundle.py", "BINS = ()\n")
        self.write_and_add(
            "crates/cli/src/lib.rs",
            'pub const BUNDLE: &str = include_str!("../../../src/pkg/_bundle.py");\n',
        )
        self.write_and_add(
            "local-gate.toml",
            '[gate.lanes.rust]\nrun = ["soldr", "lint"]\nexclude = ["src/**"]\n',
        )
        self.commit("initial red")
        red = check_gate_022(self.root)
        self.assertEqual(["GATE-022"], [f.rule for f in red])
        self.assertIn("src/pkg/_bundle.py", red[0].message)

        # GREEN: adding embedded file to keep clears GATE-022.
        self.write_and_add(
            "local-gate.toml",
            '[gate.lanes.rust]\nrun = ["soldr", "lint"]\nexclude = ["src/**"]\nkeep = ["src/pkg/_bundle.py"]\n',
        )
        self.commit("green keep")
        self.assertEqual([], check_rust_include_str_parity(self.root))
        self.assertEqual([], check_gate_022(self.root))

    def test_rust_all_unchanged_rejects_embedded_file_change_and_allows_docs_only(self) -> None:
        self.write_and_add("src/pkg/_bundle.py", "BINS = ()\n")
        self.write_and_add(
            "crates/cli/src/lib.rs",
            'pub const BUNDLE: &str = include_str!("../../../src/pkg/_bundle.py");\n',
        )
        self.write_and_add("README.md", "v1\n")
        base = self.commit("base")

        # Docs-only change: rust_changed is False, rust/all/unchanged valid.
        self.write_and_add("README.md", "v2\n")
        docs_head = self.commit("docs")
        self.assertFalse(rust_changed(self.root, base, docs_head))
        self.assertIsNone(require_rust_attestation(self.root, base, docs_head))

        # Editing embedded Python file triggers rust_changed -> rust/all/unchanged rejected.
        self.write_and_add("src/pkg/_bundle.py", "BINS = ('soldr',)\n")
        embedded_head = self.commit("edit embedded")
        self.assertTrue(rust_changed(self.root, base, embedded_head))
        unchanged_proof = make(
            RUST_UNCHANGED.path,
            tree=self.git("rev-parse", "HEAD^{tree}"),
            parents=(docs_head,),
            lane="rust",
            key="",
            via="run",
            secs=1,
        )
        self.git("commit", "--amend", "-qm", f"embedded\n\n{unchanged_proof.trailer()}")
        self.assertIsNotNone(require_rust_attestation(self.root, base, self.git("rev-parse", "HEAD")))

        # Valid rust/all/lint receipt clears require_rust_attestation.
        lint_proof = make(
            RUST_LINT.path,
            tree=self.git("rev-parse", "HEAD^{tree}"),
            parents=(docs_head,),
            lane="rust",
            key="",
            via="run",
            secs=1,
        )
        self.git("commit", "--amend", "-qm", f"embedded\n\n{lint_proof.trailer()}")
        self.assertIsNone(require_rust_attestation(self.root, base, self.git("rev-parse", "HEAD")))

    def test_gate_020_stringly_baseline_requires_local_wiring(self) -> None:
        self.write_and_add("app.py", "x = 1\n")
        self.write_and_add("pyproject.toml", "[tool.basedpyright]\n[tool.ruff.lint]\nselect = ['I']\n")
        self.write_and_add("lint", "basedpyright\nruff check .\nruff format --check .\n")
        self.write_and_add("ci/python-stringly-baseline.json", '{"files": {}}\n')
        self.commit("red stringly")
        findings = check_gate_020(self.root)
        self.assertTrue(any("python-stringly-baseline.json" in f.message for f in findings), findings)

        self.write_and_add("lint", "basedpyright\nruff check .\nruff format --check .\npython ci/lint_stringly.py\n")
        self.commit("green stringly")
        self.assertEqual([], check_gate_020(self.root))


if __name__ == "__main__":
    unittest.main()
