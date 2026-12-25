"""forge-ci/ci.yml#707: every pool-select step of a job shares one wait budget
well below a two-minute job limit, and a cancelled step releases its reservation."""

from __future__ import annotations

import signal
import tempfile
import unittest
from unittest.mock import patch

from ci_lint.tests.test_pool_select import SCRIPT, TOKEN, sp


class WaitBudgetTest(unittest.TestCase):
    def test_the_budget_leaves_a_two_minute_job_room_for_set_up(self) -> None:
        self.assertLessEqual(sp.LEASE_WAIT_SECONDS, 75)

    def test_the_steps_of_one_job_share_the_budget(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            env = {"RUNNER_TEMP": tmp, "GITHUB_RUN_ID": "7", "GITHUB_RUN_ATTEMPT": "1", "GITHUB_JOB": "pool"}
            self.assertEqual(sp.wait_budget(env, now=1000.0), sp.LEASE_WAIT_SECONDS)
            self.assertEqual(sp.wait_budget(env, now=1050.0), sp.LEASE_WAIT_SECONDS - 50)
            # Spent: a later step still asks once, so an immediate grant is taken.
            self.assertEqual(sp.wait_budget(env, now=1500.0), sp.API_TIMEOUT)
            self.assertEqual(sp.wait_budget(env | {"GITHUB_JOB": "other"}, now=1500.0), sp.LEASE_WAIT_SECONDS)

    def test_without_a_runner_temp_a_step_has_the_whole_budget(self) -> None:
        self.assertEqual(sp.wait_budget({}, now=1.0), sp.LEASE_WAIT_SECONDS)

    def test_the_wait_stops_at_the_step_s_budget(self) -> None:
        now = [0.0]
        pending = {"target": "hosted", "reason": "runner_starting", "runs_on": ["ubuntu-latest"], "ttl_s": 0}
        with (
            patch.object(sp, "lease_post", return_value=pending),
            patch.object(sp.time, "monotonic", side_effect=lambda: now[0]),
            patch.object(sp.time, "sleep", side_effect=lambda s: now.__setitem__(0, now[0] + s)),
        ):
            decision = sp.wait_for_route("identity", {}, '"ubuntu-latest"', 12)
        self.assertEqual((decision.reason, now[0]), ("runner_start_timeout", 12))


class CancelTest(unittest.TestCase):
    def test_a_cancelled_wait_releases_the_pending_reservation(self) -> None:
        lease = "a" * 24
        calls = []

        def post(url, token, body, timeout):
            calls.append(url)
            if len(calls) == 1:
                return {
                    "target": "hosted",
                    "reason": "runner_starting",
                    "runs_on": ["ubuntu-latest"],
                    "lease_id": lease,
                    "ttl_s": 0,
                }
            if url == sp.ROUTE_URL:
                sp.cancelled(signal.SIGTERM, None)
            return {"released": True}

        with patch.object(sp, "lease_post", side_effect=post), patch.object(sp.time, "sleep"):
            with self.assertRaises(SystemExit):
                sp.wait_for_route(TOKEN, {}, '"ubuntu-latest"')
        self.assertEqual(calls[-1], f"{sp.LEDGER_URL}/{lease}/release")

    def test_the_action_hands_the_cancel_signal_to_the_selector(self) -> None:
        action = SCRIPT.with_name("action.yml").read_text(encoding="utf-8")
        self.assertIn('run: exec uv run --no-project --script "${GITHUB_ACTION_PATH}/select_pool.py"', action)
        self.assertIn("signal.signal(signal.SIGTERM, cancelled)", SCRIPT.read_text(encoding="utf-8"))


if __name__ == "__main__":
    unittest.main()
