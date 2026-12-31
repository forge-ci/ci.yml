"""GEN-049: numbered codes and adjacent settings need a named type."""

from __future__ import annotations

import io
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path

from ci_lint.__main__ import main
from ci_lint.finding import Finding, Status
from ci_lint.proc import run_captured
from ci_lint.rules.int_groups import Shape, check_gen_049, scan_source
from ci_lint.rules.new_since_base import Base

# TechWatchProject/extension, extension/src/capture-outbox.js (extension#690).
OUTBOX_BEFORE = """\
const STORE = 'captures'
const DATABASE_VERSION = 3
const META_PREFIX = '__twp_capture_'
const CLAIM_MS = 45 * 1000
const TERMINAL_ATTEMPT_LIMIT = 8
const REQUEST_TIMEOUT_MS = 30 * 1000
"""
OUTBOX_ADDED = """\
// Being offline and transient
// server failures never count, so an outage cannot quarantine a good capture.
export const CAPTURE_ATTEMPT_LIMIT = 100
/* Quarantined rows keep their payload,
   so they are bounded. */
export const QUARANTINE_MAX_ROWS = 50
export const QUARANTINE_MAX_BYTES = 25 * 1024 * 1024
"""
OUTBOX_AFTER = OUTBOX_BEFORE.replace("const REQUEST", OUTBOX_ADDED + "const REQUEST")


class ScanTests(unittest.TestCase):
    def shapes(self, rel: str, text: str) -> list[Shape]:
        return [group.shape for group in scan_source(rel, text)]

    def test_reported_example(self) -> None:
        (group,) = scan_source("src/capture-outbox.js", OUTBOX_AFTER)
        self.assertEqual(Shape.SETTINGS, group.shape)
        self.assertEqual(
            [45_000, 8, 100, 50, 26_214_400, 30_000],
            [m.value for m in group.members],
        )
        self.assertEqual("CLAIM_MS", group.members[0].name)

    def test_codes(self) -> None:
        for rel, text in (
            ("a.py", "EXIT_OK = 0\nEXIT_HELD = 1\nEXIT_USAGE = 2\n"),
            ("a.py", "_FLAG_A: Final[int] = 1\n_FLAG_B: Final[int] = 1 << 1\n_FLAG_C: Final[int] = 1 << 2\n"),
            ("a.py", "ST_A, ST_B, ST_C = range(3)\n"),
            ("a.py", "ST_A, ST_B, ST_C = 0, 1, 2\n"),
            ("a.py", "class Color:\n    COLOR_RED = 1\n    COLOR_BLUE = 2\n    COLOR_TEAL = 3\n"),
            ("tests/test_a.py", "EXIT_OK = 0\nEXIT_HELD = 1\nEXIT_USAGE = 2\n"),
            ("a.ts", "export const ST_A: number = 0; // idle\nconst ST_B = 1;\n\nconst ST_C = 0x2;\n"),
        ):
            with self.subTest(text=text):
                self.assertEqual([Shape.CODES], self.shapes(rel, text))

    def test_codes_and_settings_in_one_run(self) -> None:
        text = "EXIT_OK = 0\nEXIT_HELD = 1\nEXIT_USAGE = 2\nPOLL_MS = 5\nMAX_ROWS = 6\nMAX_AGE_S = 7\n"
        self.assertEqual([Shape.CODES, Shape.SETTINGS], self.shapes("a.py", text))

    def test_consecutive_quantities_are_settings(self) -> None:
        text = "RETRY_MIN = 1\nRETRY_MAX = 2\nRETRY_CAP = 3\n"
        self.assertEqual([Shape.SETTINGS], self.shapes("a.py", text))

    def test_quiet(self) -> None:
        for rel, text in (
            ("a.py", "MAX_ROWS = 50\nMAX_BYTES = 9\n"),
            ("a.py", "MAX_ROWS = 50\nprint(MAX_ROWS)\nMAX_BYTES = 9\nPOLL_MS = 4\n"),
            ("a.py", "class Exit(IntEnum):\n    EXIT_OK = 0\n    EXIT_HELD = 1\n    EXIT_USAGE = 2\n"),
            ("a.py", "class Limits:\n    MAX_ROWS = 50\n    MAX_BYTES = 9\n    POLL_MS = 7\n"),
            ("a.py", "def f():\n    A_X = 0\n    A_Y = 1\n    A_Z = 2\n"),
            ("a.py", "A_X = True\nA_Y = 1.5\nA_Z = 'b'\n"),
            ("a.py", "MAX_ROWS = 50\nMAX_BYTES = (\n"),
            ("a.py", "HUGE = 2 ** 99999999\nMAX_ROWS = 5\nPOLL_MS = 7\n"),
            ("tests/test_a.py", "ROWS = 50\nWIDTH = 9\nAGE = 7\n"),
            ("src/a.test.js", "const ROWS = 50\nconst WIDTH = 9\nconst AGE = 7\n"),
            ("a.js", "const Q = Object.freeze({\n  MAX_ROWS: 50,\n  MAX_BYTES: 9,\n  POLL_MS: 7,\n})\n"),
            ("a.js", "/*\nconst ROWS = 50\nconst WIDTH = 9\nconst AGE = 7\n*/\n"),
            ("a.js", "const ROWS = 50\nconst WIDTH = load(9)\nconst AGE = 7\n"),
            ("a.rs", "const A: u8 = 0;\nconst B: u8 = 1;\nconst C: u8 = 2;\n"),
        ):
            with self.subTest(text=text):
                self.assertEqual([], self.shapes(rel, text))

    def test_allow_needs_a_reason(self) -> None:
        text = "MH_EXECUTE = 2{}\nMH_DYLIB = 6\nMH_MAGIC = 77\n"
        self.assertEqual([], self.shapes("a.py", text.format("  # ci-lint: allow GEN-049 Mach-O ABI")))
        self.assertEqual([Shape.SETTINGS], self.shapes("a.py", text.format("  # ci-lint: allow GEN-049")))


class RatchetTests(unittest.TestCase):
    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.source = self.root / "outbox.js"
        self.git("init", "-b", "main")

    def git(self, *args: str) -> None:
        identity = ("-c", "user.name=Test", "-c", "user.email=test@example.com", "-c", "commit.gpgsign=false")
        result = run_captured(["git", *identity, *args], cwd=self.root, timeout=15)
        self.assertTrue(result.ok, result.stderr)

    def commit(self, text: str) -> None:
        self.source.write_text(text, encoding="utf-8")
        self.git("add", ".")
        self.git("commit", "-m", "base")

    def check(self, base: Base | None = None) -> list[Finding]:
        return check_gen_049(self.root, base=base or Base(ref="main"), env={})

    def test_only_the_added_constants_fail(self) -> None:
        self.commit(OUTBOX_BEFORE)
        self.assertEqual([], self.check())
        self.source.write_text(OUTBOX_AFTER, encoding="utf-8")
        (finding,) = self.check()
        self.assertEqual(Status.VIOLATION, finding.status)
        self.assertEqual("outbox.js:8", finding.location())
        self.assertIn("adds CAPTURE_ATTEMPT_LIMIT, QUARANTINE_MAX_ROWS, QUARANTINE_MAX_BYTES", finding.message)

    def test_record_fixes_it(self) -> None:
        self.commit(OUTBOX_BEFORE)
        record = "export const QUARANTINE = Object.freeze({ maxRows: 50, maxBytes: 25 * 1024 * 1024 })\n"
        self.source.write_text(OUTBOX_BEFORE + record, encoding="utf-8")
        self.assertEqual([], self.check())

    def test_editing_renaming_or_joining_old_constants_is_quiet(self) -> None:
        self.commit("const A_MS = 5\nconst B_MS = 6\nrun()\nconst C_MS = 7\nconst D_MS = 8\n")
        self.git("mv", "outbox.js", "moved.js")
        moved = self.root / "moved.js"
        moved.write_text("const A_MS = 9\nconst B_MS = 6\nconst C_MS = 7\nconst D_MS = 8\n", encoding="utf-8")
        self.assertEqual([], self.check())

    def test_missing_base_asks_for_review(self) -> None:
        self.commit(OUTBOX_AFTER)
        (finding,) = self.check(Base(ref="missing"))
        self.assertEqual(Status.NEEDS_REVIEW, finding.status)

    def test_command(self) -> None:
        self.commit(OUTBOX_AFTER)
        output = io.StringIO()
        with redirect_stdout(output):
            self.assertEqual(0, main(["int-groups", "--repo", str(self.root), "--all"]))
        self.assertIn("6 adjacent integer settings", output.getvalue())
        (self.root / "new.py").write_text("EXIT_OK = 0\nEXIT_HELD = 1\nEXIT_USAGE = 2\n", encoding="utf-8")
        output = io.StringIO()
        with redirect_stdout(output):
            self.assertEqual(1, main(["int-groups", "--repo", str(self.root), "--base", "main"]))
        self.assertIn("new.py:1", output.getvalue())
        self.assertNotIn("outbox.js", output.getvalue())


if __name__ == "__main__":
    unittest.main()
