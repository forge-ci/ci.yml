"""The parallel runner must preserve discovery, fixtures and failure status."""

from __future__ import annotations

import io
import sys
import types
import unittest
from contextlib import redirect_stderr
from unittest.mock import patch

from ci_lint import selftest


class ParallelSelftest(unittest.TestCase):
    def test_each_case_is_assigned_once_and_fixture_classes_stay_together(self) -> None:
        class Shared(unittest.TestCase):
            @staticmethod
            def setUpClass() -> None:
                raise unittest.SkipTest("missing class prerequisite")

            def test_a(self) -> None:
                pass

            def test_b(self) -> None:
                pass

        shared = unittest.TestLoader().loadTestsFromTestCase(Shared)
        plain = unittest.TestSuite([self, self])
        batches = selftest.batches(unittest.TestSuite([plain, shared]))
        self.assertEqual([b.countTestCases() for b in batches], [1, 1, 2])
        self.assertCountEqual([t for b in batches for t in b], [self, self, *shared])
        self.assertEqual(self._run(batches[-1]), 0)

    def test_module_skip_is_not_a_lost_test(self) -> None:
        module = types.ModuleType("_test_skip_fixture")

        def skip() -> None:
            raise unittest.SkipTest("missing module prerequisite")

        class First(unittest.TestCase):
            def runTest(self) -> None:
                self.fail("should have skipped")

        class Second(First):
            pass

        First.__module__ = Second.__module__ = module.__name__
        setattr(module, "setUpModule", skip)
        with patch.dict(sys.modules, {module.__name__: module}):
            groups = selftest.batches(unittest.TestSuite([First(), Second()]))
            self.assertEqual(len(groups), 1)
            self.assertEqual(self._run(groups[0]), 0)

    def _run(self, group: unittest.TestSuite) -> int:
        count = group.countTestCases()
        result = selftest.run_batch(group, 2)
        self.assertIn("skipped", result.details)
        with redirect_stderr(io.StringIO()):
            return selftest.summarize([result], expected=count, elapsed=0)

    def test_parallel_run_propagates_failures_and_reports_skips(self) -> None:
        cases = unittest.TestSuite([unittest.FunctionTestCase(fn) for fn in (_passing, _skipped, _failing)])
        results = [selftest.run_batch(group, 2) for group in selftest.batches(cases)]
        output = io.StringIO()
        with redirect_stderr(output):
            code = selftest.summarize(results, expected=3, elapsed=0)
        self.assertEqual(code, 1)
        self.assertIn("intentional assertion", results[-1].details)
        self.assertIn("Ran 3 tests", output.getvalue())
        self.assertIn("skipped=1", output.getvalue())

    def test_missing_batch_fails_even_if_other_tests_pass(self) -> None:
        result = selftest.run_batch(unittest.TestSuite([unittest.FunctionTestCase(_passing)]), 1)
        with redirect_stderr(io.StringIO()):
            self.assertEqual(selftest.summarize([result], expected=2, elapsed=0), 1)

    def test_expected_failures_are_not_printed_as_passing(self) -> None:
        class Expected(unittest.TestCase):
            @unittest.expectedFailure
            def runTest(self) -> None:
                self.fail("known")

        result = selftest.run_batch(unittest.TestSuite([Expected()]), 2)
        self.assertIn("expected failure", result.details)
        self.assertTrue(result.successful)

    def test_job_bounds(self) -> None:
        self.assertEqual(selftest.worker_count(1), 1)
        self.assertLessEqual(selftest.worker_count(1000), 61)
        with redirect_stderr(io.StringIO()):
            self.assertEqual(selftest.run_selftest(jobs=0), 2)


def _passing() -> None:
    pass


def _skipped() -> None:
    raise unittest.SkipTest("intentional skip")


def _failing() -> None:
    raise AssertionError("intentional assertion")
