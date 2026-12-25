"""#503: a host without YAML tooling gets one instruction, not dozens of unrelated failures."""

from __future__ import annotations

import contextlib
import io
import unittest
from unittest import mock

from ci_lint import selftest


class SelftestPrerequisiteTest(unittest.TestCase):
    def test_missing_yaml_tooling_stops_before_any_test(self) -> None:
        err = io.StringIO()
        with (
            mock.patch.object(selftest, "yaml_tooling_available", return_value=False),
            mock.patch.object(selftest.unittest.TestLoader, "discover") as discover,
            contextlib.redirect_stderr(err),
        ):
            code = selftest.run_selftest()
        self.assertEqual(2, code)
        discover.assert_not_called()
        self.assertIn("PyYAML", err.getvalue())
        self.assertIn("uv run --no-project --with pyyaml", err.getvalue())
