"""Non-regressing pyrighter check for production ci_lint modules (forge-ci/ci.yml#762)."""

from __future__ import annotations

import importlib.util
import sys
import unittest
from pathlib import Path

from ci_lint.proc import run_captured

REPO_ROOT = Path(__file__).resolve().parents[2]


class BasedpyrightSelfTest(unittest.TestCase):
    def test_pyrighter_passes_on_production_modules(self) -> None:
        # The local gate runs selftest with pyrighter installed (scripts/lint.py);
        # ci_lint itself stays standard-library-only, so elsewhere this skips.
        if importlib.util.find_spec("pyrighter") is None:
            self.skipTest("pyrighter is not installed in this interpreter")
        proc = run_captured(
            [sys.executable, "-m", "pyrighter", "--baselinemode", "lock"],
            cwd=REPO_ROOT,
            timeout=120,
        )
        self.assertEqual(0, proc.returncode, proc.stdout + proc.stderr)


if __name__ == "__main__":
    unittest.main()
