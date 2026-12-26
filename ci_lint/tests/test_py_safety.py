# pyright: strict
"""PY-004 (subprocess timeout) + PY-005 (regex slice-in-loop O(N^2)) RED -> GREEN tests."""

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from ci_lint.finding import Status
from ci_lint.proc import run_captured
from ci_lint.py_lint import scan as py_lint_scan
from ci_lint.rules.py_safety import (
    RULE_REGEX_SLICE,
    RULE_TIMEOUT,
    LoopKind,
    RegexSliceSite,
    SubprocessTimeoutSite,
    check_py_004_timeout,
    check_py_005_regex_slice,
    evaluate_regex_slice_sites,
    evaluate_subprocess_timeout_sites,
    scan_regex_slice_sites,
    scan_subprocess_timeout_sites,
)


class PurePySafetyTests(unittest.TestCase):
    def test_pure_py004_decision_shadow_needs_review_and_allow(self) -> None:
        sites = (
            SubprocessTimeoutSite("ci/run.py", 12, "subprocess.run", is_test_file=False, allowed_exception=False),
            SubprocessTimeoutSite("tests/test_x.py", 8, "subprocess.run", is_test_file=True, allowed_exception=False),
            SubprocessTimeoutSite("ci/ok.py", 5, "subprocess.run", is_test_file=False, allowed_exception=True),
        )
        findings = evaluate_subprocess_timeout_sites(sites)
        self.assertEqual(1, len(findings))
        self.assertEqual(RULE_TIMEOUT, findings[0].rule)
        self.assertEqual(Status.NEEDS_REVIEW, findings[0].status)
        self.assertEqual("ci/run.py", findings[0].path)

    def test_pure_py005_decision_violation_and_allow(self) -> None:
        sites = (
            RegexSliceSite("ci/lexer.py", 42, "re.match", "text[i:]", LoopKind.WHILE, allowed_exception=False),
            RegexSliceSite("ci/ok.py", 10, "re.search", "s[k:]", LoopKind.FOR, allowed_exception=True),
        )
        findings = evaluate_regex_slice_sites(sites)
        self.assertEqual(1, len(findings))
        self.assertEqual(RULE_REGEX_SLICE, findings[0].rule)
        self.assertEqual(Status.VIOLATION, findings[0].status)
        self.assertIn("O(N^2)", findings[0].message)


class Py004AndPy005AstTests(unittest.TestCase):
    def test_py004_red_missing_timeout_vs_green_with_timeout_or_allow(self) -> None:
        red_src = (
            "import subprocess\n"
            "from subprocess import run\n"
            "subprocess.run(['git', 'status'], check=True)\n"
            "run(['echo', 'hi'])\n"
        )
        red_sites = scan_subprocess_timeout_sites("ci/tool.py", red_src)
        self.assertEqual(2, len(red_sites))

        green_src = (
            "import subprocess\n"
            "subprocess.run(['git', 'status'], timeout=30, check=True)\n"
            "subprocess.run(['cmd'], **opts)\n"
            "subprocess.run(['interactive'])  # ci-lint: allow PY-004 interactive user shell\n"
        )
        green_findings = evaluate_subprocess_timeout_sites(scan_subprocess_timeout_sites("ci/tool.py", green_src))
        self.assertEqual((), green_findings)

    def test_py005_red_reproduces_mask_comments_and_strings_on2_bug(self) -> None:
        red_src = (
            "import re\n"
            'PAT = re.compile(r\'"[^"]*"\')\n'
            "def mask_comments_and_strings(text: str) -> str:\n"
            "    i = 0\n"
            "    while i < len(text):\n"
            "        m1 = re.match(r'//[^\\n]*', text[i:])\n"
            "        m2 = PAT.match(text[i:])\n"
            "        m3 = re.search(r'foo', text[i:i + 10])\n"
            "        i += 1\n"
            "    return text\n"
        )
        sites = scan_regex_slice_sites("ci/lexer.py", red_src)
        self.assertEqual(3, len(sites), sites)
        findings = evaluate_regex_slice_sites(sites)
        self.assertEqual([Status.VIOLATION, Status.VIOLATION, Status.VIOLATION], [f.status for f in findings])

    def test_py005_green_compiled_pattern_pos_offset_and_outside_loop(self) -> None:
        green_src = (
            "import re\n"
            "PAT = re.compile(r'//[^\\n]*')\n"
            "m_outside = re.match(r'abc', header[1:])\n"
            "def fast_scan(text: str) -> None:\n"
            "    i = 0\n"
            "    while i < len(text):\n"
            "        m = PAT.match(text, i)\n"
            "        n = PAT.search(text, i, len(text))\n"
            "        p = re.match(r'x', text[i:])  # ci-lint: allow PY-005 bounded tiny slice\n"
            "        i += 1\n"
        )
        findings = evaluate_regex_slice_sites(scan_regex_slice_sites("ci/lexer.py", green_src))
        self.assertEqual((), findings)


class PySafetyRepoIntegrationTests(unittest.TestCase):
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

    def test_precheck_helpers_and_py_lint_cli_wiring(self) -> None:
        self.write_and_add("README.md", "base\n")
        self.git("commit", "-qm", "base")
        base_sha = self.git("rev-parse", "HEAD")
        self.git("update-ref", "refs/remotes/origin/main", base_sha)
        self.git("checkout", "-q", "-b", "topic")

        self.write_and_add(
            "ci/script.py",
            "import re, subprocess\n"
            "subprocess.run(['echo', 'hi'])\n"
            "for i in range(10):\n"
            "    re.search(r'x', data[i:])\n",
        )
        self.write_and_add(
            "tests/test_ignored_for_py004.py",
            "import subprocess\nsubprocess.run(['echo', 'test'])\n",
        )
        self.git("commit", "-qm", "add bad script")

        py004 = check_py_004_timeout(self.root)
        self.assertEqual(1, len(py004))
        self.assertEqual(Status.NEEDS_REVIEW, py004[0].status)
        self.assertEqual("ci/script.py", py004[0].path)

        py005 = check_py_005_regex_slice(self.root, env={})
        self.assertEqual(1, len(py005), py005)
        self.assertEqual(Status.VIOLATION, py005[0].status)
        self.assertEqual("ci/script.py", py005[0].path)

        cli_findings = py_lint_scan(
            self.root, ("PY-004", "PY-005"), ["ci/script.py", "tests/test_ignored_for_py004.py"]
        )
        self.assertEqual(["PY-004", "PY-005"], [f.rule for f in cli_findings])


if __name__ == "__main__":
    unittest.main()
