"""Fixture `expires` dates are read against the suite's clock, not the calendar."""

from __future__ import annotations

import datetime
import tomllib
import unittest
from pathlib import Path

from ci_lint import exceptions

_ROOT = Path(__file__).parents[2]
# The one fixture whose exception is meant to be expired.
_EXPIRED_ON_PURPOSE = _ROOT / "ci_lint" / "tests" / "fixtures" / "CT-005" / "red" / "ci.toml"


class SuiteClockTest(unittest.TestCase):
    def test_no_fixture_exception_expires_with_the_calendar(self) -> None:
        today = exceptions.clock()
        configs = [*(_ROOT / "ci_lint" / "tests" / "fixtures").rglob("ci.toml"), *(_ROOT / "examples").rglob("ci.toml")]
        checked = 0
        for path in configs:
            if path == _EXPIRED_ON_PURPOSE:
                continue
            with path.open("rb") as handle:
                document = tomllib.load(handle)
            for entry in document.get("exceptions", []):
                checked += 1
                with self.subTest(path=str(path.relative_to(_ROOT)), rule=entry["rule"]):
                    self.assertGreaterEqual(datetime.date.fromisoformat(entry["expires"]), today)
        self.assertGreater(checked, 5)


if __name__ == "__main__":
    _ = unittest.main()
