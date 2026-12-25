"""One Signal reservation is one runner for one job: it is made only when the
step names that job (`lease-job`)."""

from __future__ import annotations

import contextlib
import io
import json
import unittest
from unittest.mock import patch

from ci_lint.tests.test_gen_040 import check, workflow
from ci_lint.tests.test_pool_select import TOKEN, FakeApi, group, settings, sp, status

LABELS = '["self-hosted","forge-pool","linux","x64"]'
NAMES = ["self-hosted", "forge-pool", "linux", "x64"]
OIDC = {"oidc_url": "https://pipelines.actions.githubusercontent.com/oidc", "oidc_token": TOKEN}


def select(config: sp.Settings, api: FakeApi) -> tuple[sp.Decision, str]:
    out = io.StringIO()
    with contextlib.redirect_stdout(out), patch.object(sp, "lease_post", side_effect=AssertionError("reserved")):
        decision = sp.select(config, api)
    return decision, out.getvalue()


def env_settings(**env: str) -> sp.Settings:
    base = {
        "POOL_LABELS": LABELS,
        "POOL_ONBOARDED_LABELS": LABELS,
        "GITHUB_REPOSITORY": "forge-ci/demo",
        "GITHUB_EVENT_NAME": "push",
        "GITHUB_JOB": "pool",
        "ACTIONS_ID_TOKEN_REQUEST_URL": OIDC["oidc_url"],
        "ACTIONS_ID_TOKEN_REQUEST_TOKEN": TOKEN,
    }
    return sp.settings_from_env(base | env)


def online(count: int, busy: int) -> FakeApi:
    return FakeApi(status(group(NAMES, count, busy), org="forge-ci"))


class UnreservedTest(unittest.TestCase):
    def test_without_lease_job_the_pool_labels_are_used_and_nothing_is_reserved(self) -> None:
        for source in ("", "route", "lease"):
            with self.subTest(source=source):
                decision, _out = select(env_settings(POOL_SOURCE=source), online(3, 1))
                self.assertEqual((json.loads(decision.runs_on), decision.pool), (NAMES, True), decision.reason)
                self.assertIn("without a reservation", decision.reason)
                self.assertEqual(decision.fault, "")

    def test_no_identity_is_needed_without_a_reservation(self) -> None:
        config = env_settings(ACTIONS_ID_TOKEN_REQUEST_URL="", ACTIONS_ID_TOKEN_REQUEST_TOKEN="")
        decision, _out = select(config, online(1, 0))
        self.assertTrue(decision.pool, decision.reason)

    def test_a_full_pool_is_still_hosted_for_a_public_repository(self) -> None:
        decision, _out = select(env_settings(), online(2, 2))
        self.assertEqual((decision.pool, decision.fault), (False, ""))
        self.assertIn("not enough pool capacity", decision.reason)

    def test_onboarding_still_applies(self) -> None:
        decision, _out = select(env_settings(POOL_ONBOARDED_LABELS=""), FakeApi())
        self.assertIn("not onboarded", decision.fault)

    def test_a_named_job_still_reserves(self) -> None:
        with self.assertRaises(AssertionError):
            select(env_settings(POOL_LEASE_JOB="build"), FakeApi({"value": "identity"}))

    def test_a_ci_full_selector_job_stays_hosted(self) -> None:
        decision, _out = select(env_settings(GITHUB_JOB="ci-full"), FakeApi())
        self.assertEqual(decision.reason, "hosted_lane")


class PrivateRepositoryTest(unittest.TestCase):
    def test_labels_no_reservation_class_matches_are_still_served(self) -> None:
        for reason in ("unsupported_labels", "ambiguous_lane"):
            with self.subTest(reason=reason):
                decision = sp.Decision('"ubuntu-latest"', False, reason)
                with contextlib.redirect_stdout(io.StringIO()):
                    final = sp.private_choice(settings(labels=LABELS), decision)
                self.assertEqual((json.loads(final.runs_on), final.refused), (NAMES, False))

    def test_an_unknown_lane_is_still_refused(self) -> None:
        config = settings(labels='["self-hosted","forge-pool","no-such-lane"]')
        with contextlib.redirect_stdout(io.StringIO()):
            final = sp.private_choice(config, sp.Decision('"ubuntu-latest"', False, "unsupported_labels"))
        self.assertTrue(final.refused)

    def test_no_line_claims_hosted_runners(self) -> None:
        cases = (
            (settings(source="github", token="", labels='["self-hosted","forge-quick"]'), FakeApi()),
            (settings(source="signal"), FakeApi(error=OSError())),
        )
        for config, api in cases:
            with self.subTest(source=config.source):
                _decision, out = select(sp.replace(config, private_repository=True), api)
                self.assertNotIn("using hosted", out)


def consumers(with_lease_job: bool, *jobs: str) -> str:
    inputs = f"labels: '{LABELS}'\nonboarded-labels: '{LABELS}'"
    if with_lease_job:
        inputs += "\nlease-job: build"
    text = workflow(inputs).replace("      - uses:", "      - id: select\n        uses:")
    text = text.replace("    steps:\n", "    outputs:\n      to: ${{ steps.select.outputs.runs-on }}\n    steps:\n", 1)
    for number, extra in enumerate(jobs):
        text += f"  job{number}:\n    needs: select\n    runs-on: ${{{{ fromJSON(needs.select.outputs.to) }}}}\n{extra}"
    return text


class SharedReservationLintTest(unittest.TestCase):
    def test_a_named_reservation_for_two_jobs_or_a_matrix_is_reported(self) -> None:
        for name, text in (
            ("two jobs", consumers(True, "", "")),
            ("matrix", consumers(True, "    strategy:\n      matrix:\n        leg: [a, b]\n")),
        ):
            with self.subTest(case=name):
                found = check(text)
                self.assertEqual(len(found), 1, found)
                self.assertIn("one reservation", found[0])

    def test_one_job_or_no_reservation_is_clean(self) -> None:
        self.assertEqual(check(consumers(True, "")), [])
        self.assertEqual(check(consumers(False, "", "")), [])
        single = "    strategy:\n      matrix:\n        os: [ubuntu-24.04]\n"
        self.assertEqual(check(consumers(True, single)), [])

    def test_a_matrix_that_picks_the_output_per_leg_is_one_job(self) -> None:
        text = consumers(True, "    strategy:\n      matrix:\n        suite: [darling, kvm]\n")
        picked = "fromJSON(matrix.suite == 'darling' && needs.select.outputs.to || '[1]')"
        self.assertEqual(check(text.replace("fromJSON(needs.select.outputs.to)", picked)), [])


if __name__ == "__main__":
    unittest.main()
