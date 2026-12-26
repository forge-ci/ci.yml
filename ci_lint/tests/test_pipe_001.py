# pyright: strict
"""PIPE-001 (forge-ci/soldr#5413, #5415, #5468): RED -> GREEN tests for
Stop-the-Line pre-push pipeline circuit-breaker (`CB-1..CB-6`, `<= 6h` max soak)."""

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from ci_lint.finding import Status
from ci_lint.rules.pipeline_circuit_breaker import (
    MAX_SOAK_HOURS,
    RULE,
    CircuitBreakerId,
    CircuitBreakerSignal,
    CircuitBreakerState,
    PipelineVerdict,
    PushGuardSurface,
    check_pipe_001,
    evaluate_pipeline_signals,
    evaluate_push_guard_surface,
)


class PureCircuitBreakerTests(unittest.TestCase):
    def test_max_soak_hours_strictly_bounded(self) -> None:
        self.assertLessEqual(MAX_SOAK_HOURS, 6)

    def test_evaluate_pipeline_signals_all_verdicts(self) -> None:
        all_ok = tuple(
            CircuitBreakerSignal(breaker=b, state=CircuitBreakerState.OK, summary="ok") for b in CircuitBreakerId
        )
        self.assertEqual(PipelineVerdict.GREEN, evaluate_pipeline_signals(all_ok).verdict)

        degraded = (
            CircuitBreakerSignal(CircuitBreakerId.CB1_MAIN_CI, CircuitBreakerState.OK, "green"),
            CircuitBreakerSignal(CircuitBreakerId.CB5_SCHEDULED_SUITES, CircuitBreakerState.DEGRADED, "3x red streak"),
        )
        deg = evaluate_pipeline_signals(degraded)
        self.assertEqual(PipelineVerdict.DEGRADED, deg.verdict)
        self.assertEqual((CircuitBreakerId.CB5_SCHEDULED_SUITES,), deg.degraded_breakers)

        red = (
            CircuitBreakerSignal(
                CircuitBreakerId.CB3_AUTO_RELEASE,
                CircuitBreakerState.RED,
                "Auto Release failed",
                failing_url="https://github.com/forge-ci/soldr/actions/runs/999",
            ),
            CircuitBreakerSignal(CircuitBreakerId.CB5_SCHEDULED_SUITES, CircuitBreakerState.DEGRADED, "streak"),
        )
        blocked = evaluate_pipeline_signals(red)
        self.assertEqual(PipelineVerdict.RED_STOP_THE_LINE, blocked.verdict)
        self.assertEqual((CircuitBreakerId.CB3_AUTO_RELEASE,), blocked.blocking_breakers)
        self.assertEqual(("https://github.com/forge-ci/soldr/actions/runs/999",), blocked.failing_urls)

    def test_pure_push_guard_surface_red_and_green(self) -> None:
        red_missing = evaluate_push_guard_surface(
            PushGuardSurface(
                has_push_entrypoint=True,
                push_entrypoint_path="push",
                has_pipeline_guard_script=False,
                push_invokes_guard=False,
                covered_breakers=frozenset(),
                has_red_override_hatch=False,
                allowed_pipe_001=False,
            )
        )
        self.assertEqual(1, len(red_missing))
        self.assertEqual(RULE, red_missing[0].rule)
        self.assertEqual(Status.NEEDS_REVIEW, red_missing[0].status)

        green = evaluate_push_guard_surface(
            PushGuardSurface(
                has_push_entrypoint=True,
                push_entrypoint_path="push",
                has_pipeline_guard_script=True,
                push_invokes_guard=True,
                covered_breakers=frozenset(CircuitBreakerId),
                has_red_override_hatch=True,
                allowed_pipe_001=False,
            )
        )
        self.assertEqual((), green)


class Pipe001RepoTests(unittest.TestCase):
    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)

    def write(self, rel: str, content: str) -> None:
        path = self.root / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content, encoding="utf-8")

    def test_repo_without_push_or_local_gate_is_ignored(self) -> None:
        self.assertEqual([], check_pipe_001(self.root))

    def test_red_push_without_pipeline_guard_flags_needs_review(self) -> None:
        self.write("push", "#!/usr/bin/env python3\nprint('pushing')\n")
        findings = check_pipe_001(self.root)
        self.assertEqual(1, len(findings))
        self.assertEqual(RULE, findings[0].rule)
        self.assertEqual(Status.NEEDS_REVIEW, findings[0].status)

    def test_red_partial_breakers_and_missing_override_flagged(self) -> None:
        self.write("push", "#!/usr/bin/env python3\n# calls push_pipeline_guard.py\n")
        self.write("ci/push_pipeline_guard.py", "SIGNALS = ('CB-1', 'CB-2', 'CB-3')\n")
        findings = check_pipe_001(self.root)
        self.assertEqual(2, len(findings), findings)
        joined = " ".join(f.message for f in findings)
        self.assertIn("CB-4", joined)
        self.assertIn("CB-6", joined)
        self.assertIn("--pipeline-fix", joined)

    def test_green_full_cb1_through_cb6_with_override_passes(self) -> None:
        self.write("push", "#!/usr/bin/env python3\n# runs ci/push_pipeline_guard.py --pipeline-fix\n")
        self.write(
            "ci/push_pipeline_guard.py",
            "FLAGS = ('--pipeline-fix', 'fix/ci-')\n",
        )
        self.write(
            "ci/pipeline_health.py",
            "BREAKERS = ('CB-1', 'CB-2', 'CB-3', 'CB-4', 'CB-5', 'CB-6')\n",
        )
        self.assertEqual([], check_pipe_001(self.root))

    def test_allow_comment_suppresses_shadow_finding(self) -> None:
        self.write("push", "#!/usr/bin/env python3\n# ci-lint: allow PIPE-001 leaf repo\n")
        self.assertEqual([], check_pipe_001(self.root))


if __name__ == "__main__":
    unittest.main()
