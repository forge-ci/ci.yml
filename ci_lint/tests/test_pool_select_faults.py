"""ci.yml#703: a pool-select configuration fault is visible, and a private
repository never gets a hosted runner."""

from __future__ import annotations

import contextlib
import io
import tempfile
import unittest
from pathlib import Path

from ci_lint.tests.test_pool_select import POOL, SCRIPT, TOKEN, FakeApi, settings, sp

ACTION = SCRIPT.with_name("action.yml").read_text(encoding="utf-8")
DARLING = '["forge-darling"]'
OIDC = {"oidc_url": "https://pipelines.actions.githubusercontent.com/oidc", "oidc_token": TOKEN, "lease_job": "build"}


def select(config: sp.Settings, api: object | None = None) -> tuple[sp.Decision, str]:
    out = io.StringIO()
    with contextlib.redirect_stdout(out):
        decision = sp.select(config, api or FakeApi(error=OSError("no network")))
    return decision, out.getvalue()


def publish(decision: sp.Decision) -> tuple[int, str, str]:
    with tempfile.TemporaryDirectory() as tmp:
        outputs = Path(tmp) / "out"
        console = io.StringIO()
        with contextlib.redirect_stdout(console):
            code = sp.publish(decision, {"GITHUB_OUTPUT": str(outputs)})
        return code, console.getvalue(), outputs.read_text(encoding="utf-8")


FAULTS: tuple[tuple[str, sp.Settings, str, str], ...] = (
    ("missing onboarded-labels", settings(onboarded_labels=""), "not onboarded", f"onboarded-labels: '{POOL}'"),
    (
        "unequal onboarded-labels",
        settings(labels='["self-hosted","forge-pool","x64"]', onboarded_labels=POOL),
        "not onboarded",
        """onboarded-labels: '["self-hosted","forge-pool","x64"]'""",
    ),
    ("tokenless signal", settings(source="signal", token=""), "eligibility cannot be checked", "id-token: write"),
    ("tokenless auto", settings(source="auto", token=""), "eligibility cannot be checked", "id-token: write"),
    ("tokenless github", settings(source="github", token=""), "no runner probe token", "id-token: write"),
    (
        "no OIDC on the default route",
        settings(source="", token="", lease_job="build"),
        "no GitHub OIDC identity",
        "id-token: write",
    ),
    (
        "no OIDC on a lease",
        settings(source="lease", lease_class="linux-x64-large", lease_job="build"),
        "no GitHub OIDC identity",
        "id-token: write",
    ),
    ("lease without a class", settings(source="lease", **OIDC), "no capacity class", "lease-class"),
)


class PublicRepositoryTest(unittest.TestCase):
    def test_a_configuration_fault_warns_with_the_line_to_add(self) -> None:
        for name, config, reason, line in FAULTS:
            with self.subTest(case=name):
                decision, out = select(config)
                self.assertEqual((decision.runs_on, decision.pool), ('"ubuntu-latest"', False))
                self.assertIn(reason, decision.fault)
                code, console, outputs = publish(decision)
                self.assertEqual(code, 0)
                self.assertIn("::warning::pool-select: configuration fault: ", console)
                self.assertIn(line, console)
                self.assertIn(f"reason={decision.reason}", outputs)
                self.assertIn(line, outputs)

    def test_lack_of_capacity_stays_quiet(self) -> None:
        busy = {"total_count": 0, "runners": []}
        decision, out = select(settings(), FakeApi(busy))
        self.assertIn("not enough pool capacity", decision.reason)
        self.assertEqual(decision.fault, "")
        _code, console, outputs = publish(decision)
        self.assertNotIn("configuration fault", out + console)
        self.assertNotIn("::warning::", out)
        self.assertNotIn("fault=", outputs)

    def test_a_fork_is_not_told_to_grant_itself_an_identity(self) -> None:
        decision, _out = select(settings(source="", token="", lease_job="build", event="pull_request"))
        self.assertEqual(decision.fault, "")


class PrivateRepositoryTest(unittest.TestCase):
    def private(self, **overrides: str) -> sp.Settings:
        return sp.replace(settings(**overrides), private_repository=True)

    def assert_refused(self, config: sp.Settings) -> None:
        decision, _out = select(config, FakeApi({"total_count": 0, "runners": []}))
        self.assertTrue(decision.refused, decision.reason)
        code, console, outputs = publish(decision)
        self.assertEqual(code, 1)
        self.assertIn("::error::pool-select: this private repository never runs on hosted runners", console)
        self.assertIn("refused=true", outputs)
        # Never empty: callers default an empty output to a hosted label.
        self.assertIn(f"runs-on={sp.REFUSED_RUNS_ON}", outputs)

    def test_a_configuration_fault_fails_the_job(self) -> None:
        for name, config, _reason, _line in FAULTS:
            with self.subTest(case=name):
                self.assert_refused(sp.replace(config, private_repository=True))

    def test_what_waiting_cannot_cure_or_would_be_unsafe_fails_the_job(self) -> None:
        cases = {
            "fork pull request": self.private(event="pull_request"),
            "no labels": self.private(labels=""),
            "hosted label only": self.private(labels='["ubuntu-latest"]'),
            "privileged lane, untrusted event": self.private(labels=DARLING, event="release", trusted_only="false"),
            "bypass": self.private(bypass_reason="drain", bypass_until="2099-01-01T00:00:00Z"),
        }
        for name, config in cases.items():
            with self.subTest(case=name):
                self.assert_refused(config)

    def test_lack_of_capacity_or_an_outage_queues_on_our_labels(self) -> None:
        for name, api in (("busy", FakeApi({"total_count": 0, "runners": []})), ("outage", FakeApi(error=OSError()))):
            with self.subTest(case=name):
                decision, out = select(self.private(), api)
                self.assertEqual((decision.runs_on, decision.pool, decision.refused), (POOL, True, False))
                self.assertIn("queued on our runners", decision.reason)
                self.assertIn("the job waits", out)

    def test_a_self_hosted_fallback_is_left_alone(self) -> None:
        config = self.private(fallback='["self-hosted","forge-quick"]', event="pull_request")
        decision, _out = select(config)
        self.assertEqual((decision.runs_on, decision.refused), ('["self-hosted","forge-quick"]', False))

    def test_visibility_comes_from_the_api_when_the_event_has_none(self) -> None:
        env = {"GITHUB_REPOSITORY": "forge-ci/demo", "POOL_REPOSITORY_TOKEN": TOKEN}
        self.assertFalse(sp.repository_is_private(env, FakeApi({"private": False})))
        self.assertTrue(sp.repository_is_private(env, FakeApi({"private": True})))
        self.assertTrue(sp.repository_is_private(env, FakeApi(error=OSError())))
        self.assertFalse(sp.repository_is_private({"POOL_PRIVATE_REPOSITORY": "false"}, FakeApi()))


class ActionWiringTest(unittest.TestCase):
    def test_a_refusal_fails_the_step_and_never_falls_back(self) -> None:
        self.assertIn("steps.select.outputs.refused != 'true'", ACTION)
        self.assertIn("if: steps.select.outputs.refused == 'true'", ACTION)
        self.assertIn("POOL_REPOSITORY_TOKEN: ${{ github.token }}", ACTION)
        self.assertIn("refusing a hosted runner", ACTION)
        self.assertIn(sp.REFUSED_RUNS_ON, ACTION)
        self.assertIn("value: ${{ steps.select.outputs.fault }}", ACTION)


if __name__ == "__main__":
    unittest.main()
