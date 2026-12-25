"""actions/pool-select/select_pool.py: route to the self-hosted pool only when
it is trusted and has idle capacity; every other state falls back to hosted."""

from __future__ import annotations

import contextlib
import importlib.util
import io
import json
import sys
import tempfile
import unittest
from dataclasses import replace
from datetime import datetime, timezone
from hashlib import sha256
from pathlib import Path
from unittest.mock import patch
from urllib.error import HTTPError, URLError

SCRIPT = Path(__file__).resolve().parents[2] / "actions" / "pool-select" / "select_pool.py"
_SPEC = importlib.util.spec_from_file_location("select_pool", SCRIPT)
assert _SPEC is not None and _SPEC.loader is not None
sp = importlib.util.module_from_spec(_SPEC)
sys.modules[_SPEC.name] = sp
_SPEC.loader.exec_module(sp)

POOL = '["self-hosted","forge-pool"]'
TOKEN = "ghs_secret_value"


def runner(runner_id: int, *, busy: bool = False, status: str = "online", labels: tuple[str, ...] = ()) -> dict:
    names = labels or ("self-hosted", "forge-pool", "dell-jw22zc3", "obs-ubuntu-2604")
    return {"id": runner_id, "status": status, "busy": busy, "labels": [{"name": n, "type": "custom"} for n in names]}


class FakeApi:
    """Serves pages in order; records each requested URL and token."""

    def __init__(self, *pages: object, error: Exception | None = None) -> None:
        self.pages = list(pages)
        self.error = error
        self.urls: list[str] = []
        self.tokens: list[str] = []

    def __call__(self, url: str, token: str) -> object:
        self.urls.append(url)
        self.tokens.append(token)
        if self.error is not None:
            raise self.error
        return self.pages.pop(0)


def page(*runners: dict, total: int | None = None) -> dict:
    return {"total_count": len(runners) if total is None else total, "runners": list(runners)}


def settings(**overrides: str) -> sp.Settings:
    base = sp.Settings(
        labels=POOL,
        fallback="ubuntu-latest",
        token=TOKEN,
        min_idle="1",
        mode="",
        trusted_only="true",
        event="push",
        event_path="",
        repository="FastLED/FastLED",
        owner="FastLED",
        api_url="https://api.github.com",
        source="auto",
    )
    overrides.setdefault("onboarded_labels", overrides.get("labels", POOL))
    return replace(base, **overrides)


class LeaseSelectionTest(unittest.TestCase):
    def reserve(self, responses: list[dict], step: float = 3) -> tuple[sp.Decision, list[str]]:
        lease = settings(
            source="lease",
            lease_class="linux-x64-large",
            lease_job="build",
            run_id="42",
            run_attempt="1",
            oidc_url="https://pipelines.actions.githubusercontent.com/oidc",
            oidc_token=TOKEN,
        )
        now = [0.0]
        urls = []

        def post(url, token, body, timeout):
            self.assertEqual(token, "signed-identity")
            self.assertGreater(timeout, 0)
            urls.append(url)
            if url == sp.LEDGER_URL:
                self.assertEqual(
                    body, {"class": "linux-x64-large", "job": "build", "run_id": 42, "run_attempt": 1, "labels": []}
                )
                return responses.pop(0)
            return {"released": True}

        fetch = FakeApi({"value": "signed-identity"})
        result = sp.reserve_runner(
            lease,
            fetch,
            '"ubuntu-latest"',
            post=post,
            clock=lambda: now[0],
            delay=lambda _: now.__setitem__(0, now[0] + step),
        )
        self.assertEqual(fetch.urls, [lease.oidc_url + "?audience=signal.forge-ci.com"])
        return result, urls

    def test_waits_for_online_runner_without_releasing_the_grant(self) -> None:
        lease_id = "a" * 24
        labels = ["self-hosted", "lease-" + lease_id]
        result, urls = self.reserve(
            [
                {"grant": False, "reason": "runner_starting", "lease_id": lease_id},
                {"grant": True, "runs_on": labels, "lease_id": lease_id, "ttl_s": 120},
            ],
            step=69,
        )
        self.assertTrue(result.pool)
        self.assertEqual(json.loads(result.runs_on), labels)
        self.assertEqual(urls, [sp.LEDGER_URL, sp.LEDGER_URL])

    def test_timeout_releases_the_reservation_and_uses_hosted(self) -> None:
        lease_id = "b" * 24
        result, urls = self.reserve(
            [{"grant": False, "reason": "runner_starting", "lease_id": lease_id}], step=sp.LEASE_WAIT_SECONDS
        )
        self.assertFalse(result.pool)
        self.assertEqual(json.loads(result.runs_on), "ubuntu-latest")
        self.assertEqual(urls, [sp.LEDGER_URL, f"{sp.LEDGER_URL}/{lease_id}/release"])

    def test_decline_includes_sanitized_ledger_reason(self) -> None:
        for reason in ("no_free_slot", "lease_ended", "pull_request_not_allowed", "quota_exhausted"):
            with self.subTest(reason=reason):
                result, urls = self.reserve([{"grant": False, "reason": reason}])
                self.assertFalse(result.pool)
                self.assertEqual(json.loads(result.runs_on), "ubuntu-latest")
                self.assertEqual(result.reason, f"ledger declined the reservation ({reason})")
                self.assertEqual(urls, [sp.LEDGER_URL])

    def test_decline_ignores_missing_or_unsanitized_reason(self) -> None:
        for raw in (None, "", "Bad Reason", "token=secret\nnext", "NO_FREE_SLOT", 42):
            with self.subTest(raw=raw):
                payload: dict[str, object] = {"grant": False}
                if raw is not None:
                    payload["reason"] = raw
                result, urls = self.reserve([payload])
                self.assertFalse(result.pool)
                self.assertEqual(json.loads(result.runs_on), "ubuntu-latest")
                self.assertEqual(result.reason, "ledger declined the reservation")
                self.assertEqual(urls, [sp.LEDGER_URL])


def run(cfg: sp.Settings, api: FakeApi) -> tuple[sp.Decision, str]:
    out = io.StringIO()
    with contextlib.redirect_stdout(out), patch.object(sp, "check_pool_eligibility"):
        decision = sp.select(cfg, api)
    return decision, out.getvalue()


class EventTrust(unittest.TestCase):
    def _pr_event(self, head: str | None, event: str = "pull_request", **extra: str) -> sp.Decision:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "event.json"
            repo = None if head is None else {"full_name": head}
            path.write_text(json.dumps({"pull_request": {"head": {"repo": repo}}}), encoding="utf-8")
            api = FakeApi(page(runner(1)))
            decision, _ = run(settings(event=event, event_path=str(path), **extra), api)
            self.api_calls = len(api.urls)
            return decision

    def test_same_repo_pull_request_uses_pool(self) -> None:
        decision = self._pr_event("fastled/fastled")
        self.assertTrue(decision.pool)
        self.assertEqual(decision.runs_on, POOL)

    def test_fork_pull_request_is_hosted_without_api(self) -> None:
        decision = self._pr_event("someone/FastLED")
        self.assertFalse(decision.pool)
        self.assertEqual(decision.runs_on, '"ubuntu-latest"')
        self.assertEqual(self.api_calls, 0)
        self.assertIn("fork", decision.reason)

    def test_deleted_fork_head_is_hosted(self) -> None:
        self.assertFalse(self._pr_event(None).pool)

    def test_unreadable_event_payload_is_hosted(self) -> None:
        decision, _ = run(
            settings(event="pull_request", event_path="/nonexistent/event.json"), FakeApi(page(runner(1)))
        )
        self.assertFalse(decision.pool)

    def test_pull_request_target_is_never_pooled(self) -> None:
        self.assertFalse(self._pr_event("FastLED/FastLED", event="pull_request_target").pool)
        self.assertEqual(self.api_calls, 0)

    def test_untrusted_events_are_hosted(self) -> None:
        for event in ("workflow_run", "issue_comment", "release", ""):
            with self.subTest(event=event):
                api = FakeApi(page(runner(1)))
                decision, _ = run(settings(event=event), api)
                self.assertFalse(decision.pool)
                self.assertEqual(api.urls, [])

    def test_trusted_events_use_pool(self) -> None:
        for event in ("push", "merge_group", "workflow_dispatch", "schedule"):
            with self.subTest(event=event):
                self.assertTrue(run(settings(event=event), FakeApi(page(runner(1))))[0].pool)

    def test_trusted_only_false_allows_non_pr_events(self) -> None:
        self.assertFalse(self._pr_event("someone/FastLED", trusted_only="false").pool)
        self.assertTrue(run(settings(event="workflow_run", trusted_only="False"), FakeApi(page(runner(1))))[0].pool)

    def test_unrecognized_trusted_only_keeps_the_check(self) -> None:
        self.assertFalse(self._pr_event("someone/FastLED", trusted_only="maybe").pool)


class TokenAndErrors(unittest.TestCase):
    def test_no_token_is_hosted_with_warning_and_no_api(self) -> None:
        api = FakeApi(page(runner(1)))
        decision, out = run(settings(token="", source="github"), api)
        self.assertFalse(decision.pool)
        self.assertEqual(api.urls, [])
        self.assertIn("::warning::", out)

    def test_api_errors_fall_back_with_fixed_diagnostics(self) -> None:
        errors = (
            HTTPError("https://api.github.com", 403, f"denied {TOKEN}", None, None),
            URLError(f"boom {TOKEN}"),
            TimeoutError(f"slow {TOKEN}"),
            ValueError(f"bad json {TOKEN}"),
        )
        for error in errors:
            with self.subTest(error=type(error).__name__):
                decision, out = run(settings(), FakeApi(error=error))
                self.assertFalse(decision.pool)
                self.assertEqual(decision.runs_on, '"ubuntu-latest"')
                self.assertIn("::warning::", out)
                self.assertNotIn(TOKEN, out + decision.reason)
                self.assertNotIn("denied", out)
        self.assertIn("403", run(settings(), FakeApi(error=errors[0]))[0].reason)

    def test_malformed_responses_fall_back(self) -> None:
        bad_pages = (
            [],
            {"runners": "x", "total_count": 1},
            {"runners": [], "total_count": "1"},
            page({"id": "1", "status": "online", "busy": False, "labels": []}),
            page({"id": 1, "status": "online", "busy": "no", "labels": []}),
            page({"id": 1, "status": "online", "busy": False, "labels": "self-hosted"}),
            page({"id": 1, "status": "online", "busy": False, "labels": [{"id": 3}]}),
            page("runner"),
        )
        for bad in bad_pages:
            with self.subTest(bad=bad):
                decision, out = run(settings(), FakeApi(bad))
                self.assertFalse(decision.pool)
                self.assertIn("::warning::", out)

    def test_invalid_config_falls_back_without_api(self) -> None:
        for override in (
            {"labels": "self-hosted"},
            {"labels": '["a", ""]'},
            {"labels": '{"a": 1}'},
            {"min_idle": "x"},
            {"min_idle": "0"},
            {"mode": "always"},
        ):
            with self.subTest(override=override):
                api = FakeApi(page(runner(1)))
                decision, out = run(settings(**override), api)
                self.assertFalse(decision.pool)
                self.assertEqual(api.urls, [])
                self.assertIn("::warning::", out)

    def test_empty_labels_mean_hosted_quietly(self) -> None:
        for labels in ("", "  ", "[]"):
            with self.subTest(labels=labels):
                api = FakeApi(page(runner(1)))
                decision, out = run(settings(labels=labels), api)
                self.assertFalse(decision.pool)
                self.assertEqual((api.urls, out), ([], ""))

    def test_queries_the_owner_org_with_the_token(self) -> None:
        api = FakeApi(page(runner(1)))
        run(settings(repository="talos-hq/clud", owner="talos-hq", api_url="https://ghe.example/api/v3/"), api)
        self.assertEqual(api.urls, ["https://ghe.example/api/v3/orgs/talos-hq/actions/runners?per_page=100&page=1"])
        self.assertEqual(api.tokens, [TOKEN])


class Capacity(unittest.TestCase):
    def test_idle_runner_selects_pool(self) -> None:
        decision, _ = run(settings(), FakeApi(page(runner(1, busy=True), runner(2))))
        self.assertTrue(decision.pool)
        self.assertIn("online=2, busy=1, idle=1, required=1", decision.reason)

    def test_all_busy_is_hosted(self) -> None:
        decision, _ = run(settings(), FakeApi(page(runner(1, busy=True), runner(2, busy=True))))
        self.assertFalse(decision.pool)
        self.assertIn("idle=0", decision.reason)

    def test_offline_and_nonmatching_runners_do_not_count(self) -> None:
        api = FakeApi(page(runner(1, status="offline"), runner(2, labels=("self-hosted", "other-pool"))))
        decision, _ = run(settings(), api)
        self.assertFalse(decision.pool)
        self.assertIn("online=0", decision.reason)

    def test_min_idle_threshold(self) -> None:
        pool = page(runner(1), runner(2), runner(3, busy=True))
        self.assertTrue(run(settings(min_idle="2"), FakeApi(pool))[0].pool)
        pool = page(runner(1), runner(2), runner(3, busy=True))
        self.assertFalse(run(settings(min_idle="3"), FakeApi(pool))[0].pool)

    def test_prefer_mode_accepts_busy_online_runner(self) -> None:
        self.assertTrue(run(settings(mode="prefer"), FakeApi(page(runner(1, busy=True))))[0].pool)
        self.assertFalse(run(settings(mode="prefer"), FakeApi(page(runner(1, status="offline"))))[0].pool)

    def test_label_matching_is_case_insensitive_subset(self) -> None:
        cfg = settings(labels='["Self-Hosted","FORGE-POOL","ubuntu-2404"]')
        api = FakeApi(page(runner(1, labels=("self-hosted", "forge-pool", "dell-fsx3mn2", "ubuntu-2404"))))
        decision, _ = run(cfg, api)
        self.assertTrue(decision.pool)
        self.assertEqual(decision.runs_on, '["Self-Hosted","FORGE-POOL","ubuntu-2404"]')

    def test_labels_must_all_be_on_one_runner(self) -> None:
        cfg = settings(labels='["self-hosted","forge-pool","ubuntu-2404"]')
        api = FakeApi(page(runner(1), runner(2, labels=("self-hosted", "ubuntu-2404"))))
        self.assertFalse(run(cfg, api)[0].pool)

    def test_pagination_counts_later_pages_and_dedupes(self) -> None:
        first = page(*(runner(i, busy=True) for i in range(100)), total=150)
        second = page(runner(99), runner(100), total=150)
        api = FakeApi(first, second)
        decision, _ = run(settings(), api)
        self.assertEqual(len(api.urls), 2)
        self.assertTrue(decision.pool)
        # Runner 99 was busy on page 1 and idle on page 2: counted once, as busy.
        self.assertIn("online=101, busy=100, idle=1", decision.reason)

    def test_pagination_is_bounded(self) -> None:
        full = [page(*(runner(p * 100 + i, busy=True) for i in range(100)), total=10_000) for p in range(10)]
        api = FakeApi(*full)
        decision, _ = run(settings(), api)
        self.assertEqual(len(api.urls), sp.MAX_PAGES)
        self.assertFalse(decision.pool)


class Fallback(unittest.TestCase):
    def test_fallback_forms(self) -> None:
        self.assertEqual(sp.fallback_json(""), '"ubuntu-latest"')
        self.assertEqual(sp.fallback_json("ubuntu-24.04"), '"ubuntu-24.04"')
        self.assertEqual(sp.fallback_json('["ubuntu-latest", "x64"]'), '["ubuntu-latest","x64"]')
        with contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(sp.fallback_json("[broken"), '"ubuntu-latest"')
            self.assertEqual(sp.fallback_json("[]"), '"ubuntu-latest"')

    def test_array_fallback_is_used_when_hosted(self) -> None:
        decision, _ = run(settings(fallback='["windows-latest"]', token=""), FakeApi())
        self.assertEqual(decision.runs_on, '["windows-latest"]')


class Publish(unittest.TestCase):
    def test_writes_outputs_and_summary_without_token(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            output, summary = Path(tmp) / "out", Path(tmp) / "summary"
            env = {"GITHUB_OUTPUT": str(output), "GITHUB_STEP_SUMMARY": str(summary), "POOL_TOKEN": TOKEN}
            decision = sp.Decision(POOL, True, "idle pool capacity (online=1, busy=0, idle=1, required=1)")
            with contextlib.redirect_stdout(io.StringIO()) as out:
                self.assertEqual(sp.publish(decision, env), 0)
            self.assertEqual(output.read_text(encoding="utf-8"), f"runs-on={POOL}\npool=true\n")
            text = summary.read_text(encoding="utf-8")
            self.assertIn("Selected **self-hosted pool**", text)
            self.assertNotIn(TOKEN, text + out.getvalue())

    def test_settings_from_env_derives_owner(self) -> None:
        cfg = sp.settings_from_env({"GITHUB_REPOSITORY": "forge-ci/soldr", "POOL_MODE": " Prefer "})
        self.assertEqual((cfg.owner, cfg.mode, cfg.trusted_only), ("forge-ci", "prefer", "true"))
        self.assertEqual(cfg.api_url, "https://api.github.com")


STATUS_URL = "https://signal.forge-ci.com/v1/pool"
DELL = ["Linux", "X64", "dell-jw22zc3", "forge-pool", "nixos-host", "self-hosted", "ubuntu-2404"]
DELL2 = ["Linux", "X64", "dell-fsx3mn2", "forge-pool", "nixos-host", "self-hosted", "ubuntu-2404"]
QUICK = ["Linux", "forge-quick", "self-hosted"]


def status(*groups: dict, org: str = "FastLED", state: str = "ok", age: object = 1.5, **top: object) -> dict:
    entry = {
        "state": state,
        "error": None,
        "fetched_at": "2026-11-21T08:29:57Z",
        "age_s": age,
        "runners": list(groups),
        "dispatcher": None,
    }
    doc = {
        "schema": "forge-ci.pool-status",
        "version": 1,
        "generated_at": "2026-11-21T08:29:58Z",
        "ttl_s": 10,
        "max_age_s": 30,
        "orgs": {org: entry},
    }
    doc.update(top)
    return doc


def group(labels: list[str], online: int, busy: int) -> dict:
    return {"labels": labels, "online": online, "busy": busy}


def signal(**overrides: str) -> sp.Settings:
    return settings(token="", **overrides)


class SignalSource(unittest.TestCase):
    """source 'signal': the tokenless pool status at signal.forge-ci.com."""

    def test_no_token_defaults_to_signal_and_sends_no_token(self) -> None:
        api = FakeApi(status(group(DELL, 2, 1)))
        decision, out = run(signal(), api)
        self.assertTrue(decision.pool)
        self.assertEqual(decision.runs_on, POOL)
        self.assertEqual(api.urls, [f"{STATUS_URL}?org=FastLED"])
        self.assertEqual(api.tokens, [""])
        self.assertIn("source=signal", decision.reason)
        self.assertNotIn("::warning::", out)

    def test_token_keeps_the_github_probe_by_default(self) -> None:
        api = FakeApi(page(runner(1)))
        decision, _ = run(settings(), api)
        self.assertTrue(decision.pool)
        self.assertTrue(api.urls[0].startswith("https://api.github.com/orgs/FastLED/actions/runners"))
        self.assertIn("source=github", decision.reason)

    def test_explicit_signal_ignores_the_token(self) -> None:
        api = FakeApi(status(group(DELL, 1, 0)))
        decision, _ = run(settings(source="signal"), api)
        self.assertTrue(decision.pool)
        self.assertEqual(api.tokens, [""])

    def test_status_url_override_and_owner_quoting(self) -> None:
        api = FakeApi(status(group(DELL, 1, 0), org="talos-hq"))
        run(signal(owner="talos-hq", status_url="https://example.test/v1/pool?x=1"), api)
        self.assertEqual(api.urls, ["https://example.test/v1/pool?x=1&org=talos-hq"])

    def test_non_https_status_url_is_hosted_without_a_request(self) -> None:
        api = FakeApi(status(group(DELL, 1, 0)))
        decision, out = run(signal(status_url="http://signal.forge-ci.com/v1/pool"), api)
        self.assertFalse(decision.pool)
        self.assertEqual(api.urls, [])
        self.assertIn("::warning::", out)

    def test_sums_every_matching_label_set(self) -> None:
        doc = status(group(DELL, 4, 4), group(DELL2, 4, 3), group(QUICK, 4, 0))
        decision, _ = run(signal(), FakeApi(doc))
        self.assertTrue(decision.pool)
        self.assertIn("online=8, busy=7, idle=1", decision.reason)

    def test_all_busy_is_hosted_and_prefer_accepts_busy(self) -> None:
        doc = status(group(DELL, 2, 2), group(QUICK, 4, 0))
        decision, out = run(signal(), FakeApi(doc))
        self.assertFalse(decision.pool)
        self.assertIn("not enough pool capacity", decision.reason)
        self.assertNotIn("::warning::", out)
        self.assertTrue(run(signal(mode="prefer"), FakeApi(doc))[0].pool)

    def test_min_idle_and_case_insensitive_subset(self) -> None:
        doc = status(group(DELL, 3, 1))
        self.assertTrue(run(signal(min_idle="2"), FakeApi(doc))[0].pool)
        self.assertFalse(run(signal(min_idle="3"), FakeApi(doc))[0].pool)
        self.assertTrue(run(signal(labels='["SELF-HOSTED","Forge-Pool","UBUNTU-2404"]'), FakeApi(doc))[0].pool)

    def test_unrecognized_label_is_hosted(self) -> None:
        doc = status(group(DELL, 4, 0), group(QUICK, 4, 0))
        decision, out = run(signal(labels='["self-hosted","forge-pool","no-such-lane"]'), FakeApi(doc))
        self.assertFalse(decision.pool)
        self.assertIn("online=0", decision.reason)

    def test_org_key_matches_owner_case_insensitively(self) -> None:
        self.assertTrue(run(signal(owner="fastled"), FakeApi(status(group(DELL, 1, 0))))[0].pool)

    def test_fork_pull_request_never_asks_the_signal(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "event.json"
            path.write_text(json.dumps({"pull_request": {"head": {"repo": {"full_name": "x/FastLED"}}}}))
            api = FakeApi(status(group(DELL, 1, 0)))
            decision, _ = run(signal(event="pull_request", event_path=str(path)), api)
        self.assertFalse(decision.pool)
        self.assertEqual(api.urls, [])

    def test_unknown_source_is_hosted(self) -> None:
        api = FakeApi(status(group(DELL, 1, 0)))
        decision, out = run(signal(source="ledger"), api)
        self.assertFalse(decision.pool)
        self.assertEqual(api.urls, [])
        self.assertIn("::warning::", out)

    def test_fail_closed_on_bad_or_stale_status(self) -> None:
        good = group(DELL, 4, 0)
        cases = {
            "wrong schema": status(good, schema="something-else"),
            "future version": status(good, version=2),
            "string version": status(good, version="1"),
            "org missing": status(good, org="obs-rust"),
            "org in error": status(good, state="error"),
            "stale": status(good, age=31),
            "stale by server max": status(good, age=12, max_age_s=10),
            "no age": status(good, age=None),
            "negative age": status(good, age=-1),
            "bool age": status(good, age=True),
            "runners not a list": {**status(), "orgs": {"FastLED": {"state": "ok", "age_s": 1, "runners": {}}}},
            "busy > online": status(group(DELL, 1, 2)),
            "negative count": status(group(DELL, -1, 0)),
            "labels not strings": status(group([1, 2], 1, 0)),  # type: ignore[list-item]
            "orgs not a map": status(good, orgs=[]),
            "not an object": [],
        }
        for name, doc in cases.items():
            with self.subTest(case=name):
                decision, out = run(signal(), FakeApi(doc))
                self.assertFalse(decision.pool)
                self.assertEqual(decision.runs_on, '"ubuntu-latest"')
                self.assertIn("::warning::", out)

    def test_http_errors_and_timeouts_are_hosted(self) -> None:
        for error in (
            HTTPError(STATUS_URL, 503, "unavailable", None, None),
            HTTPError(STATUS_URL, 502, "x", None, None),
            URLError("refused"),
            TimeoutError("slow"),
        ):
            with self.subTest(error=type(error).__name__):
                decision, out = run(signal(), FakeApi(error=error))
                self.assertFalse(decision.pool)
                self.assertIn("::warning::", out)
                self.assertNotIn("unavailable", out)

    def test_dispatcher_and_unknown_fields_are_ignored(self) -> None:
        doc = status(group(DELL, 1, 0), extra="new")
        doc["orgs"]["FastLED"]["dispatcher"] = {"hosts": [{"host": "dell-jw22zc3", "free_slots": 3}]}
        doc["orgs"]["FastLED"]["runners"][0]["new_field"] = 1
        self.assertTrue(run(signal(), FakeApi(doc))[0].pool)

    # -- dispatcher room (forge-ci/gh-runner#67)

    def _with_dispatcher(self, *hosts: dict, groups: tuple[dict, ...] = (), org: str = "obs-rust") -> dict:
        doc = status(*groups, org=org)
        doc["orgs"][org]["dispatcher"] = {"hosts": list(hosts), "demand": {"state": "ok", "queued": 0}}
        return doc

    @staticmethod
    def _lane(spare: int, labels: list[str] | None = None, age: object = 12.0, host: str = "dell-fsx3mn2") -> dict:
        names = (
            labels
            if labels is not None
            else ["self-hosted", "linux", "x64", "nixos-host", "forge-pool", "forge-dispatch", host, "obs-ubuntu-2604"]
        )
        return {
            "host": host,
            "age_s": age,
            "lane": "obs-rust",
            "labels": names,
            "idle": 0,
            "busy": 0,
            "starting": 0,
            "max": 10,
            "room": spare,
            "queued": 0,
            "spare": spare,
        }

    def test_floor_zero_lane_with_room_is_selectable(self) -> None:
        labels = '["self-hosted","forge-pool","obs-ubuntu-2604"]'
        doc = self._with_dispatcher(self._lane(3))
        decision, out = run(signal(owner="obs-rust", labels=labels), FakeApi(doc))
        self.assertTrue(decision.pool)
        self.assertIn("room=3", decision.reason)
        self.assertIn("a dispatcher starts the runner", decision.reason)
        self.assertNotIn("::warning::", out)

    def test_room_counts_only_matching_fresh_well_formed_lanes(self) -> None:
        labels = '["self-hosted","forge-pool","obs-ubuntu-2604"]'
        cases = {
            "no spare (cap 0, hold or claimed)": self._lane(0),
            "other lane's labels": self._lane(5, labels=["self-hosted", "forge-pool", "ubuntu-2404"]),
            "stale report": self._lane(5, age=181),
            "bool age": self._lane(5, age=True),
            "negative spare": self._lane(-1),
            "labels missing": {k: v for k, v in self._lane(5).items() if k != "labels"},
            "spare not an int": {**self._lane(5), "spare": "5"},
            "not an object": "dell-fsx3mn2",  # type: ignore[dict-item]
        }
        for name, host in cases.items():
            with self.subTest(case=name):
                decision, out = run(signal(owner="obs-rust", labels=labels), FakeApi(self._with_dispatcher(host)))
                self.assertFalse(decision.pool)
                self.assertIn("room=0", decision.reason)
                self.assertNotIn("::warning::", out, "a bad dispatcher entry is no room, not an error")

    def test_drain_overrides_positive_spare_and_retiring_idle(self) -> None:
        labels = '["self-hosted","forge-pool","obs-ubuntu-2604"]'
        for reason in ("drain", "draining", "drained"):
            lane = {**self._lane(4), "hold": {"reason": reason}}
            for count_room in ("true", "false"):
                with self.subTest(reason=reason, count_room=count_room):
                    idle = group([name.upper() for name in lane["labels"]], 1, 0)
                    doc = self._with_dispatcher(lane, groups=(idle,))
                    cfg = signal(owner="obs-rust", labels=labels, count_room=count_room)
                    self.assertFalse(run(cfg, FakeApi(doc))[0].pool)

    def test_drain_does_not_remove_peer_room_or_ambiguous_idle(self) -> None:
        labels = '["self-hosted","forge-pool","obs-ubuntu-2604"]'
        drained = {**self._lane(4), "hold": {"reason": "drain"}}
        peer = self._lane(1, host="dell-jw22zc3")
        groups = (group(peer["labels"], 1, 0), group(json.loads(labels), 1, 0))
        doc = self._with_dispatcher(drained, peer, groups=groups)
        for minimum, expected in ((3, True), (4, False)):
            cfg = signal(owner="obs-rust", labels=labels, min_idle=str(minimum))
            self.assertEqual(run(cfg, FakeApi(doc))[0].pool, expected)

    def test_drain_requires_unambiguous_fresh_match_to_ignore_idle(self) -> None:
        lane = self._lane(0)
        drained = {**lane, "hold": {"reason": "drain"}}
        idle = group(lane["labels"], 1, 0)
        cfg = signal(owner="obs-rust", labels='["self-hosted","forge-pool","obs-ubuntu-2604"]')
        for reports in ((drained, lane), ({**drained, "age_s": 181},), ({**drained, "host": None},)):
            doc = self._with_dispatcher(*reports, groups=(idle,))
            self.assertTrue(run(cfg, FakeApi(doc))[0].pool)

    def test_room_and_idle_add_up_for_min_idle(self) -> None:
        labels = '["self-hosted","forge-pool","obs-ubuntu-2604"]'
        idle = group(["self-hosted", "forge-pool", "dell-fsx3mn2", "obs-ubuntu-2604"], 1, 0)
        doc = self._with_dispatcher(self._lane(1), self._lane(1, host="dell-jw22zc3", age=500), groups=(idle,))
        self.assertTrue(run(signal(owner="obs-rust", labels=labels, min_idle="2"), FakeApi(doc))[0].pool)
        self.assertFalse(run(signal(owner="obs-rust", labels=labels, min_idle="3"), FakeApi(doc))[0].pool)

    def test_count_room_false_and_github_source_ignore_room(self) -> None:
        labels = '["self-hosted","forge-pool","obs-ubuntu-2604"]'
        doc = self._with_dispatcher(self._lane(4))
        self.assertFalse(run(signal(owner="obs-rust", labels=labels, count_room="false"), FakeApi(doc))[0].pool)
        cfg = sp.settings_from_env({"GITHUB_REPOSITORY": "obs-rust/obs-studio", "POOL_COUNT_ROOM": "false"})
        self.assertEqual(cfg.count_room, "false")
        self.assertEqual(sp.settings_from_env({"GITHUB_REPOSITORY": "a/b"}).count_room, "true")
        decision, _ = run(settings(owner="obs-rust", labels=labels), FakeApi(page()))
        self.assertFalse(decision.pool, "the github source has no dispatcher room")

    def test_null_dispatcher_is_no_room(self) -> None:
        decision, _ = run(signal(), FakeApi(status(group(DELL, 1, 1))))
        self.assertFalse(decision.pool)
        self.assertIn("room=0", decision.reason)

    def test_action_wires_count_room(self) -> None:
        action = (Path(__file__).resolve().parents[2] / "actions" / "pool-select" / "action.yml").read_text(
            encoding="utf-8"
        )
        self.assertIn("POOL_COUNT_ROOM: ${{ inputs.count-room }}", action)
        self.assertIn("count-room:", action)

    def test_settings_from_env_reads_source_and_url(self) -> None:
        cfg = sp.settings_from_env(
            {
                "GITHUB_REPOSITORY": "forge-ci/soldr",
                "POOL_SOURCE": "signal",
                "POOL_STATUS_URL": "https://x.test/v1/pool",
            }
        )
        self.assertEqual((cfg.source, cfg.status_url), ("signal", "https://x.test/v1/pool"))

    def test_github_fetch_sends_no_authorization_without_token(self) -> None:
        seen: list[dict[str, str]] = []

        class Resp(io.BytesIO):
            def __enter__(self) -> "Resp":
                return self

            def __exit__(self, *exc: object) -> None:
                return None

        def fake_urlopen(request: object, timeout: float) -> Resp:
            seen.append(dict(request.header_items()))  # type: ignore[attr-defined]
            return Resp(b"{}")

        original = sp.urlopen
        sp.urlopen = fake_urlopen  # type: ignore[assignment]
        try:
            sp.github_fetch(STATUS_URL, "")
            sp.github_fetch("https://api.github.com/x", TOKEN)
        finally:
            sp.urlopen = original
        self.assertNotIn("Authorization", seen[0])
        self.assertEqual(seen[1]["Authorization"], f"Bearer {TOKEN}")

    def test_action_wires_source_and_status_url(self) -> None:
        action = (Path(__file__).resolve().parents[2] / "actions" / "pool-select" / "action.yml").read_text(
            encoding="utf-8"
        )
        self.assertIn('default: "https://signal.forge-ci.com/v1/pool"', action)
        self.assertIn("POOL_SOURCE: ${{ inputs.source }}", action)
        self.assertIn("POOL_STATUS_URL: ${{ inputs.status-url }}", action)


if __name__ == "__main__":
    unittest.main()


# The uv release the forge-quick image seeds into its tool cache (forge-ci/soldrix
# image/quick/Dockerfile). An unpinned setup-uv resolves "latest", downloads it into the
# job's memory-backed tmpfs and peaked at 253 MiB on a real forge-quick job, where
# memguard kills it at 85% of 256 MiB; the selector then silently ran hosted every time.
FORGE_QUICK_SEEDED_UV = "0.13.7"


class ActionPinsSeededUvTest(unittest.TestCase):
    def test_setup_uv_step_pins_the_seeded_uv_version(self) -> None:
        action = (Path(__file__).resolve().parents[2] / "actions" / "pool-select" / "action.yml").read_text(
            encoding="utf-8"
        )
        step = action.split("uses: astral-sh/setup-uv@", 1)[1].split("\n    - ", 1)[0]
        self.assertIn(f'version: "{FORGE_QUICK_SEEDED_UV}"', step)


NOW = datetime(2026, 11, 28, 12, 0, tzinfo=timezone.utc)
REASON = "queue stall, forge-ci/ci.yml#534"
FUTURE = "2026-11-29T12:00:00Z"
PAST = "2026-11-27T12:00:00Z"


def run_at(cfg: sp.Settings, api: FakeApi) -> tuple[sp.Decision, str]:
    out = io.StringIO()
    with contextlib.redirect_stdout(out), patch.object(sp, "check_pool_eligibility"):
        decision = sp.select(cfg, api, now=lambda: NOW)
    return decision, out.getvalue()


class MinIdleBound(unittest.TestCase):
    """#575: an oversized min-idle fails the step loudly instead of silently routing to hosted."""

    def test_default_bound_is_four(self) -> None:
        self.assertEqual(sp.DEFAULT_MAX_MIN_IDLE, 4)

    def test_min_idle_99_is_rejected_not_hosted(self) -> None:
        api = FakeApi()
        with self.assertRaises(sp.ConfigError) as caught:
            run_at(settings(min_idle="99"), api)
        self.assertIn("99", str(caught.exception))
        self.assertEqual(api.urls, [])

    def test_min_idle_at_the_bound_is_allowed(self) -> None:
        pool = page(*(runner(i) for i in range(4)))
        self.assertTrue(run_at(settings(min_idle="4"), FakeApi(pool))[0].pool)

    def test_bound_is_an_input(self) -> None:
        pool = page(*(runner(i) for i in range(6)))
        self.assertTrue(run_at(settings(min_idle="6", max_min_idle="8"), FakeApi(pool))[0].pool)
        with self.assertRaises(sp.ConfigError):
            run_at(settings(min_idle="9", max_min_idle="8"), FakeApi())

    def test_malformed_bound_is_rejected(self) -> None:
        for bad in ("x", "0", "-1"):
            with self.subTest(bad=bad), self.assertRaises(sp.ConfigError):
                run_at(settings(max_min_idle=bad), FakeApi())

    def test_bound_applies_with_no_pool_labels(self) -> None:
        with self.assertRaises(sp.ConfigError):
            run_at(settings(labels="", min_idle="99"), FakeApi())


class Bypass(unittest.TestCase):
    """#575: an explicit bypass needs a reason and an RFC 3339 expiry, and stops after it."""

    def test_bypass_without_expiry_is_an_error(self) -> None:
        with self.assertRaises(sp.ConfigError) as caught:
            run_at(settings(bypass_reason=REASON), FakeApi())
        self.assertIn("bypass-until", str(caught.exception))

    def test_bypass_without_reason_is_an_error(self) -> None:
        with self.assertRaises(sp.ConfigError) as caught:
            run_at(settings(bypass_until=FUTURE), FakeApi())
        self.assertIn("bypass-reason", str(caught.exception))

    def test_blank_reason_is_an_error(self) -> None:
        with self.assertRaises(sp.ConfigError):
            run_at(settings(bypass_reason="  ", bypass_until=FUTURE), FakeApi())

    def test_malformed_or_naive_expiry_fails_closed(self) -> None:
        for bad in ("tomorrow", "2026-11-29", "2026-11-29T12:00:00"):
            with self.subTest(bad=bad), self.assertRaises(sp.ConfigError):
                run_at(settings(bypass_reason=REASON, bypass_until=bad), FakeApi())

    def test_active_bypass_runs_hosted_without_probing(self) -> None:
        api = FakeApi(page(runner(1)))
        decision, _ = run_at(settings(bypass_reason=REASON, bypass_until=FUTURE), api)
        self.assertFalse(decision.pool)
        self.assertEqual(decision.runs_on, '"ubuntu-latest"')
        self.assertIn(REASON, decision.reason)
        self.assertIn(FUTURE, decision.reason)
        self.assertEqual(api.urls, [])

    def test_offset_expiry_is_honoured(self) -> None:
        decision, _ = run_at(
            settings(bypass_reason=REASON, bypass_until="2026-11-28T13:00:00+02:00"), FakeApi(page(runner(1)))
        )
        self.assertTrue(decision.pool)  # 11:00Z is before NOW: expired

    def test_expired_bypass_is_ignored_and_reported(self) -> None:
        decision, out = run_at(settings(bypass_reason=REASON, bypass_until=PAST), FakeApi(page(runner(1))))
        self.assertTrue(decision.pool)
        self.assertIn("expired", decision.note)
        self.assertIn(PAST, decision.note)
        self.assertIn("expired", out)

    def test_bypass_is_validated_before_the_untrusted_event_shortcut(self) -> None:
        with self.assertRaises(sp.ConfigError):
            run_at(settings(event="pull_request_target", bypass_reason=REASON), FakeApi())


class ConfigErrorPublishing(unittest.TestCase):
    def test_publish_error_flags_output_and_summary(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            output, summary = Path(tmp) / "out", Path(tmp) / "summary"
            env = {"GITHUB_OUTPUT": str(output), "GITHUB_STEP_SUMMARY": str(summary)}
            with contextlib.redirect_stdout(io.StringIO()) as out:
                self.assertEqual(sp.publish_config_error(sp.ConfigError("min-idle 99 is above 4"), env), 1)
            self.assertIn("config-error=true", output.read_text(encoding="utf-8"))
            self.assertNotIn("runs-on=", output.read_text(encoding="utf-8"))
            self.assertIn("min-idle 99 is above 4", summary.read_text(encoding="utf-8"))
            self.assertIn("::error::", out.getvalue())

    def test_publish_shows_bypass_note_in_summary(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            output, summary = Path(tmp) / "out", Path(tmp) / "summary"
            env = {"GITHUB_OUTPUT": str(output), "GITHUB_STEP_SUMMARY": str(summary)}
            decision = sp.Decision('"ubuntu-latest"', False, "bypass active", f"Bypass: {REASON} until {FUTURE}")
            with contextlib.redirect_stdout(io.StringIO()):
                sp.publish(decision, env)
            text = summary.read_text(encoding="utf-8")
            self.assertIn(REASON, text)
            self.assertIn(FUTURE, text)

    def test_settings_from_env_reads_bound_and_bypass(self) -> None:
        cfg = sp.settings_from_env(
            {
                "GITHUB_REPOSITORY": "forge-ci/soldr",
                "POOL_MAX_MIN_IDLE": "6",
                "POOL_BYPASS_REASON": REASON,
                "POOL_BYPASS_UNTIL": FUTURE,
            }
        )
        self.assertEqual((cfg.max_min_idle, cfg.bypass_reason, cfg.bypass_until), ("6", REASON, FUTURE))


class ActionWiresPolicyInputs(unittest.TestCase):
    def test_config_error_fails_the_action_instead_of_falling_back(self) -> None:
        action = (Path(__file__).resolve().parents[2] / "actions" / "pool-select" / "action.yml").read_text(
            encoding="utf-8"
        )
        for name in ("max-min-idle", "bypass-reason", "bypass-until"):
            self.assertIn(f"\n  {name}:\n", action)
        self.assertIn("POOL_BYPASS_UNTIL: ${{ inputs.bypass-until }}", action)
        self.assertIn("steps.select.outputs.config-error == 'true'", action)
        self.assertIn("steps.select.outputs.config-error != 'true'", action)


class RouteSelection(unittest.TestCase):
    def route(self, case, response):
        env = {
            "POOL_SOURCE": "route",
            "POOL_LABELS": json.dumps(case["labels"]),
            "POOL_ONBOARDED_LABELS": json.dumps(case["labels"]),
            "POOL_MIN_IDLE": "99",
            "GITHUB_REPOSITORY": case["repo"],
            "GITHUB_REF": case["ref"],
            "GITHUB_EVENT_NAME": case["event"],
            "POOL_LEASE_JOB": case["job"],
            "GITHUB_RUN_ID": "12345",
            "ACTIONS_ID_TOKEN_REQUEST_URL": "https://runner.actions.githubusercontent.com/token?api-version=2",
            "ACTIONS_ID_TOKEN_REQUEST_TOKEN": "request-token",
        }
        oidc_response = io.BytesIO(b'{"value":"job-identity"}')
        with patch.object(sp, "urlopen", side_effect=[oidc_response, response]) as request:
            decision = sp.select(sp.settings_from_env(env), sp.github_fetch)

        oidc, route = request.call_args_list
        self.assertIn("audience=signal.forge-ci.com", oidc.args[0].full_url)
        self.assertEqual(oidc.args[0].get_header("Authorization"), "Bearer request-token")
        self.assertEqual(route.args[0].full_url, "https://signal.forge-ci.com/v2/route")
        self.assertEqual(route.args[0].get_method(), "POST")
        self.assertEqual(route.args[0].get_header("Authorization"), "Bearer job-identity")
        self.assertEqual(
            json.loads(route.args[0].data), {key: case[key] for key in ("repo", "ref", "event", "labels", "job")}
        )
        self.assertEqual(route.kwargs["timeout"], 3)
        return decision

    def test_shared_signal_routing_table(self):
        # Exact bytes from Signal ed51bdbe53ad38c8bbed27118db12dcc777886ee,
        # proto/fixtures/routing-decisions.json, also used by its ledger HTTP test.
        fixture = (Path(__file__).parent / "fixtures/pool_select/routing-decisions.json").read_bytes()
        self.assertEqual(
            sha256(fixture).hexdigest(), "2b785a89f680f4fd14c4f5e6d3229e9a3d6c5ca5b5275a8ac94294eaf476e363"
        )
        lease_id = "a" * 24
        for case in json.loads(fixture):
            with self.subTest(job=case["job"]):
                if case["event"] in sp.PR_EVENTS:
                    # These are checked locally before the Signal call.
                    continue
                dell = case["target"] == "dell"
                labels = ["self-hosted", f"lease-{lease_id}"] if dell else ["ubuntu-latest"]
                response = dict(
                    target=case["target"],
                    reason=case["reason"],
                    runs_on=labels,
                    policy_hash="fixture",
                    ttl_s=120 if dell else 0,
                )
                if dell:
                    response["lease_id"] = lease_id
                decision = self.route(case, io.BytesIO(json.dumps(response).encode()))
                self.assertEqual(json.loads(decision.runs_on), labels)
                self.assertEqual(decision.pool, dell)
                self.assertEqual(decision.reason, case["reason"])
                with tempfile.TemporaryDirectory() as directory:
                    summary = Path(directory) / "summary"
                    sp.publish(
                        decision,
                        {"GITHUB_STEP_SUMMARY": str(summary), "GITHUB_OUTPUT": str(Path(directory) / "output")},
                    )
                    self.assertIn(case["reason"], summary.read_text(encoding="utf-8"))
                    self.assertIn("https://signal.forge-ci.com/v2/decisions/12345", summary.read_text(encoding="utf-8"))

    def test_signal_timeout_falls_back_without_retry(self):
        case = dict(repo="owner/repo", ref="refs/heads/main", event="push", labels=["linux"], job="test")
        decision = self.route(case, TimeoutError())
        self.assertFalse(decision.pool)
        self.assertEqual(json.loads(decision.runs_on), "ubuntu-latest")
        self.assertEqual(decision.reason, "signal_timeout")


class DellFirstDefaults(unittest.TestCase):
    def route_settings(self, **overrides):
        config = settings(
            source="",
            owner="forge-ci",
            repository="forge-ci/example",
            labels='["linux-x64"]',
            git_ref="refs/heads/main",
            lease_job="test",
            oidc_token=TOKEN,
            oidc_url="https://runner.actions.githubusercontent.com/token",
        )
        return replace(config, **overrides)

    def test_house_defaults_to_dell_after_cold_start(self):
        lease_id = "a" * 24
        pending = {
            "target": "hosted",
            "reason": "runner_starting",
            "runs_on": ["ubuntu-latest"],
            "lease_id": lease_id,
            "ttl_s": 0,
        }
        grant = dict(pending, target="dell", reason="granted", ttl_s=120, runs_on=["self-hosted", f"lease-{lease_id}"])
        now = [0.0]

        def post(url, token, body, timeout):
            self.assertEqual(url, sp.ROUTE_URL)
            self.assertLessEqual(timeout, 3)
            if now[0] >= 105:
                return grant
            return pending if now[0] == 0 else {k: v for k, v in pending.items() if k != "lease_id"}

        with (
            patch.object(sp, "lease_post", side_effect=post),
            patch.object(sp.time, "monotonic", side_effect=lambda: now[0]),
            patch.object(sp.time, "sleep", side_effect=lambda seconds: now.__setitem__(0, now[0] + seconds)),
        ):
            decision = sp.select(self.route_settings(), FakeApi({"value": "signed-identity"}))
        self.assertTrue(decision.pool)
        self.assertEqual(json.loads(decision.runs_on), grant["runs_on"])
        self.assertEqual(now[0], 105)

    def test_fork_is_hosted_even_with_legacy_trust_override(self):
        with tempfile.TemporaryDirectory() as directory:
            event = Path(directory) / "event.json"
            event.write_text(
                json.dumps(
                    {
                        "pull_request": {
                            "head": {"repo": {"full_name": "contributor/example"}},
                        }
                    }
                ),
                encoding="utf-8",
            )
            config = self.route_settings(event="pull_request", event_path=str(event), trusted_only="false")
            for source in ("", "route", "github", "lease"):
                with self.subTest(source=source):
                    fetch = FakeApi()
                    decision = sp.select(replace(config, source=source), fetch)
                    self.assertFalse(decision.pool)
                    self.assertIn("fork", decision.reason)
                    self.assertEqual(fetch.urls, [])

    def test_unreachable_signal_uses_hosted_and_reports_timeout(self):
        config = self.route_settings(fallback="ubuntu-24.04")
        with patch.object(sp, "lease_post", side_effect=TimeoutError()) as post:
            decision = sp.select(config, FakeApi({"value": "signed-identity"}))
        post.assert_called_once()
        self.assertEqual(post.call_args.args[-1], 3)
        self.assertFalse(decision.pool)
        self.assertEqual(json.loads(decision.runs_on), "ubuntu-24.04")
        with tempfile.TemporaryDirectory() as directory:
            summary = Path(directory) / "summary"
            sp.publish(
                decision, {"GITHUB_STEP_SUMMARY": str(summary), "GITHUB_OUTPUT": str(Path(directory) / "output")}
            )
            self.assertIn("signal_timeout", summary.read_text(encoding="utf-8"))

    def test_cold_runner_timeout_releases_and_reports_the_reason(self):
        lease_id = "b" * 24
        now = [0.0]
        pending = {
            "target": "hosted",
            "reason": "runner_starting",
            "runs_on": ["ubuntu-latest"],
            "lease_id": lease_id,
            "ttl_s": 0,
        }

        def post(url, token, body, timeout):
            if url == sp.ROUTE_URL:
                self.assertLessEqual(now[0] + timeout, 114)
                return pending
            self.assertEqual(url, f"{sp.LEDGER_URL}/{lease_id}/release")
            now[0] += timeout
            return {}

        with (
            patch.object(sp, "lease_post", side_effect=post),
            patch.object(sp.time, "monotonic", side_effect=lambda: now[0]),
            patch.object(sp.time, "sleep", side_effect=lambda seconds: now.__setitem__(0, now[0] + seconds)),
        ):
            decision = sp.select(self.route_settings(), FakeApi({"value": "signed-identity"}))
        self.assertEqual(now[0], 117)
        self.assertFalse(decision.pool)
        with tempfile.TemporaryDirectory() as directory:
            summary = Path(directory) / "summary"
            sp.publish(
                decision, {"GITHUB_STEP_SUMMARY": str(summary), "GITHUB_OUTPUT": str(Path(directory) / "output")}
            )
            self.assertIn("runner_start_timeout", summary.read_text(encoding="utf-8"))

    def test_explicit_source_wins(self):
        decision = sp.select(self.route_settings(source="github"), FakeApi(page(runner(1, labels=("linux-x64",)))))
        self.assertTrue(decision.pool)
        self.assertEqual(json.loads(decision.runs_on), ["linux-x64"])

    def test_ci_full_and_macos_are_hosted_by_default(self):
        for config in (
            replace(self.route_settings(), lease_job="ci-full"),
            self.route_settings(fallback="macos-latest"),
        ):
            with self.subTest(config=config):
                fetch = FakeApi()
                self.assertFalse(sp.select(config, fetch).pool)
                self.assertEqual(fetch.urls, [])


class PoolEligibility(unittest.TestCase):
    def assert_hosted_summary(self, decision: sp.Decision, reason: str) -> None:
        self.assertFalse(decision.pool)
        self.assertEqual(decision.runs_on, '"ubuntu-latest"')
        with tempfile.TemporaryDirectory() as directory:
            summary = Path(directory) / "summary"
            sp.publish(
                decision, {"GITHUB_OUTPUT": str(Path(directory) / "output"), "GITHUB_STEP_SUMMARY": str(summary)}
            )
            self.assertIn(f'Selected **hosted** (`"ubuntu-latest"`): {reason}', summary.read_text(encoding="utf-8"))

    def test_fork_stays_hosted_even_with_eligible_labels(self):
        with tempfile.TemporaryDirectory() as directory:
            event = Path(directory) / "event.json"
            event.write_text('{"pull_request":{"head":{"repo":{"full_name":"fork/FastLED"}}}}', encoding="utf-8")
            fetch = FakeApi()
            config = settings(event="pull_request", event_path=str(event), trusted_only="false")
            self.assert_hosted_summary(sp.select(config, fetch), "pull request from a fork")
            self.assertEqual(fetch.urls, [])

    def test_repo_not_onboarded_skips_capacity_probe(self):
        for labels in ("", '["self-hosted","forge-pool","another-lane"]'):
            for source in ("signal", "github", "route", "lease"):
                with self.subTest(onboarded_labels=labels, source=source):
                    fetch = FakeApi()
                    config = settings(source=source, onboarded_labels=labels, oidc_token=TOKEN, lease_job="build")
                    self.assert_hosted_summary(sp.select(config, fetch), "repository is not onboarded")
                    self.assertEqual(fetch.urls, [])

    def test_signal_outage_and_unavailable_pool_have_distinct_reasons(self):
        config = settings(source="signal")
        for fetch, reason in (
            (FakeApi(error=TimeoutError()), "runner availability probe failed (TimeoutError)"),
            (
                FakeApi(error=HTTPError(STATUS_URL, 503, "unavailable", {}, None)),
                "runner availability probe failed (HTTPError 503)",
            ),
            (FakeApi(status()), "not enough pool capacity"),
        ):
            with self.subTest(reason=reason):
                self.assert_hosted_summary(sp.select(config, fetch), reason)

    def test_stale_or_missing_reservation_ttl_uses_hosted(self):
        lease = "a" * 24
        grant = {"target": "dell", "reason": "granted", "lease_id": lease, "runs_on": ["self-hosted", f"lease-{lease}"]}
        for response in (grant, dict(grant, ttl_s=0), dict(grant, ttl_s=1), dict(grant, ttl_s=True)):
            with (
                self.subTest(response=response),
                patch.object(sp, "lease_post", return_value=response),
                patch.object(sp.time, "monotonic", side_effect=[0, 0, 0, 1.1]),
            ):
                self.assert_hosted_summary(sp.wait_for_route("identity", {}, '"ubuntu-latest"'), "stale_reservation")

    def test_group_and_label_permissions_are_checked(self):
        pool = page(runner(1))
        eligible = {"id": 7, "restricted_to_workflows": False, "allows_public_repositories": True}
        for group, runners in (
            (dict(eligible, restricted_to_workflows=True), None),
            (dict(eligible, allows_public_repositories=False), None),
            (eligible, page(runner(2, labels=("self-hosted", "other-pool")))),
            (eligible, page(runner(2, busy=True))),
        ):
            with self.subTest(group=group, runners=runners):
                pages = [pool, {"runner_groups": [group]}]
                if runners is not None:
                    pages.append(runners)
                self.assert_hosted_summary(
                    sp.select(settings(), FakeApi(*pages)), "no eligible runner group has enough matching pool capacity"
                )

    def test_eligible_same_repo_pr_outputs_and_summary_remain_byte_identical(self):
        pool = page(runner(1))
        groups = {"runner_groups": [{"id": 7, "restricted_to_workflows": False, "allows_public_repositories": True}]}
        with tempfile.TemporaryDirectory() as directory:
            event, output, summary = (Path(directory) / name for name in ("event.json", "out", "summary"))
            event.write_text('{"pull_request":{"head":{"repo":{"full_name":"FastLED/FastLED"}}}}', encoding="utf-8")
            config = settings(event="pull_request", event_path=str(event))
            fetch = FakeApi(pool, groups, pool)
            decision = sp.select(config, fetch)
            sp.publish(decision, {"GITHUB_OUTPUT": str(output), "GITHUB_STEP_SUMMARY": str(summary)})
            self.assertEqual(output.read_bytes(), b'runs-on=["self-hosted","forge-pool"]\npool=true\n')
            self.assertEqual(
                summary.read_bytes(),
                b'### Runner pool selection\n\nSelected **self-hosted pool** (`["self-hosted","forge-pool"]`): '
                b"idle pool capacity (source=github, online=1, busy=0, idle=1, required=1, room=0).\n",
            )
            self.assertIn("/actions/runner-groups?visible_to_repository=FastLED&", fetch.urls[1])
            self.assertIn("/actions/runner-groups/7/runners?", fetch.urls[2])


class MergeQueuePriority(unittest.TestCase):
    labels = '["self-hosted","forge-pool"]'

    def test_priority_routing_and_summary(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "event.json"
            summary = Path(directory) / "summary"
            for event, ref, head, auto_merge, priority_reason in (
                ("merge_group", "refs/heads/gh-readonly-queue/main/pr-1", "", None, "merge group"),
                ("push", "refs/heads/main", "", None, "main push"),
                ("push", "refs/heads/feature", "", None, ""),
                ("pull_request", "refs/pull/1/merge", "forge-ci/example", {"merge_method": "squash"}, "auto-merge PR"),
                ("pull_request", "refs/pull/1/merge", "forge-ci/example", None, ""),
                ("pull_request", "refs/pull/1/merge", "fork/example", {"merge_method": "squash"}, ""),
            ):
                with self.subTest(event=event, ref=ref, head=head, auto_merge=auto_merge):
                    path.write_text(
                        json.dumps(
                            {
                                "pull_request": {
                                    "head": {"repo": {"full_name": head}},
                                    "auto_merge": auto_merge,
                                }
                            }
                        ),
                        encoding="utf-8",
                    )
                    config = settings(
                        source="merge-queue",
                        event=event,
                        git_ref=ref,
                        event_path=str(path),
                        owner="forge-ci",
                        repository="forge-ci/example",
                        labels=self.labels,
                        fallback=self.labels,
                    )
                    fetch = FakeApi(self.pool_status())
                    decision = sp.select(config, fetch)
                    if priority_reason:
                        self.assertTrue(decision.pool)
                        self.assertEqual(json.loads(decision.runs_on), ["self-hosted", "forge-pool-mq"])
                        self.assertIn(priority_reason, decision.reason)
                        sp.publish(
                            decision,
                            {"GITHUB_STEP_SUMMARY": str(summary), "GITHUB_OUTPUT": str(Path(directory) / "output")},
                        )
                        self.assertIn(priority_reason, summary.read_text(encoding="utf-8"))
                    else:
                        expected = '"ubuntu-latest"' if head == "fork/example" else self.labels
                        self.assertEqual(decision.runs_on, expected)
                        self.assertEqual(fetch.urls, [])

    @staticmethod
    def pool_status():
        return {
            "schema": "forge-ci.pool-status",
            "version": 1,
            "max_age_s": 30,
            "orgs": {
                "forge-ci": {
                    "state": "ok",
                    "age_s": 1,
                    "dispatcher": {
                        "state": "ok",
                        "hosts": [
                            {
                                "lane": "forge-ci",
                                "age_s": 1,
                                "max": 8,
                                "spare": 0,
                                "merge_queue_labels": ["forge-pool-mq"],
                            },
                        ],
                    },
                }
            },
        }

    def test_stale_runner_sample_keeps_priority(self):
        """Signal composes fresh dispatcher reports onto a cached runner sample (#660)."""
        config = settings(
            source="merge-queue",
            event="merge_group",
            owner="forge-ci",
            repository="forge-ci/example",
            labels=self.labels,
            fallback=self.labels,
        )
        status = self.pool_status()
        status["orgs"]["forge-ci"].update(stale=True, age_s=45)
        decision = sp.select(config, FakeApi(status))
        self.assertTrue(decision.pool)
        self.assertEqual(json.loads(decision.runs_on), ["self-hosted", "forge-pool-mq"])

    def test_stale_dispatcher_report_or_org_error_keeps_fallback(self):
        config = settings(
            source="merge-queue",
            event="merge_group",
            owner="forge-ci",
            repository="forge-ci/example",
            labels=self.labels,
            fallback=self.labels,
        )
        stale_host = self.pool_status()
        stale_host["orgs"]["forge-ci"]["dispatcher"]["hosts"][0]["age_s"] = sp.DISPATCHER_MAX_AGE_S + 1
        errored = self.pool_status()
        errored["orgs"]["forge-ci"]["state"] = "error"
        for status in (stale_host, errored):
            decision = sp.select(config, FakeApi(status))
            self.assertFalse(decision.pool)
            self.assertEqual(decision.runs_on, self.labels)

    def test_signal_outage_keeps_existing_fallback(self):
        config = settings(
            source="merge-queue",
            event="merge_group",
            owner="forge-ci",
            repository="forge-ci/example",
            labels=self.labels,
            fallback="ubuntu-24.04",
        )
        decision = sp.select(config, FakeApi(error=TimeoutError()))
        self.assertFalse(decision.pool)
        self.assertEqual(decision.runs_on, '"ubuntu-24.04"')
        self.assertIn("TimeoutError", decision.reason)

    def test_action_accepts_onboarded_labels_from_the_calling_workflow(self):
        action = SCRIPT.with_name("action.yml").read_text(encoding="utf-8")
        self.assertIn("  onboarded-labels:", action)
        self.assertIn("POOL_ONBOARDED_LABELS: ${{ inputs.onboarded-labels }}", action)
        self.assertNotIn("${{ vars.", action)


class PrivilegedDarlingAndKvmLanes(unittest.TestCase):
    def _cfg(self, labels: str, **overrides: str) -> sp.Settings:
        base = settings(
            source="",
            owner="talos-hq",
            repository="talos-hq/clud",
            labels=labels,
            onboarded_labels=labels,
            fallback="ubuntu-latest",
            event="push",
            git_ref="refs/heads/main",
            lease_job="macos-unit",
            oidc_token=TOKEN,
            oidc_url="https://runner.actions.githubusercontent.com/token",
        )
        return replace(base, **overrides)

    def test_trusted_events_route_darling_and_kvm_to_dell(self) -> None:
        lease_id = "c" * 24
        grant = {
            "target": "dell",
            "reason": "granted",
            "lease_id": lease_id,
            "runs_on": ["self-hosted", f"lease-{lease_id}"],
            "ttl_s": 120,
        }
        for labels, expected_wire in (
            ('["forge-darling"]', ["forge-darling"]),
            ('["self-hosted","forge-darling"]', ["forge-darling"]),
            ('["forge-macos-darling"]', ["forge-macos-darling"]),
            ('["forge-kvm"]', ["forge-kvm"]),
            ('["self-hosted","forge-kvm"]', ["forge-kvm"]),
        ):
            for event in ("push", "merge_group", "workflow_dispatch", "schedule"):
                with self.subTest(labels=labels, event=event):
                    sent: list[dict[str, object]] = []

                    def post(url, token, body, timeout):
                        self.assertEqual(url, sp.ROUTE_URL)
                        sent.append(body)
                        return grant

                    with patch.object(sp, "lease_post", side_effect=post):
                        decision = sp.select(self._cfg(labels, event=event), FakeApi({"value": "signed-identity"}))
                    self.assertTrue(decision.pool)
                    self.assertEqual(json.loads(decision.runs_on), ["self-hosted", f"lease-{lease_id}"])
                    self.assertEqual(sent[0]["labels"], expected_wire)

    def test_untrusted_and_pr_events_fail_open_to_ubuntu_2404_without_calling_signal(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            same_repo_event = Path(directory) / "same.json"
            same_repo_event.write_text(
                json.dumps({"pull_request": {"head": {"repo": {"full_name": "talos-hq/clud"}}}}),
                encoding="utf-8",
            )
            fork_event = Path(directory) / "fork.json"
            fork_event.write_text(
                json.dumps({"pull_request": {"head": {"repo": {"full_name": "external/clud"}}}}),
                encoding="utf-8",
            )
            cases = (
                ("pull_request", str(fork_event), "true"),
                ("pull_request", str(same_repo_event), "true"),
                ("pull_request", str(same_repo_event), "false"),
                ("pull_request_target", str(same_repo_event), "false"),
                ("workflow_run", "", "false"),
                ("issue_comment", "", "true"),
            )
            for labels in ('["forge-darling"]', '["self-hosted","forge-kvm"]'):
                for event, event_path, trusted_only in cases:
                    with self.subTest(labels=labels, event=event, event_path=event_path, trusted_only=trusted_only):
                        fetch = FakeApi()
                        cfg = self._cfg(labels, event=event, event_path=event_path, trusted_only=trusted_only)
                        decision = sp.select(cfg, fetch)
                        self.assertFalse(decision.pool)
                        self.assertEqual(json.loads(decision.runs_on), "ubuntu-24.04")
                        self.assertEqual(fetch.urls, [])

    def test_signal_unavailable_or_no_capacity_fails_open_to_ubuntu_2404(self) -> None:
        for labels in ('["forge-darling"]', '["forge-kvm"]'):
            for response in (
                TimeoutError(),
                {"target": "hosted", "reason": "no_free_slot", "runs_on": ["ubuntu-24.04"], "ttl_s": 0},
                {"target": "hosted", "reason": "unsupported_labels", "runs_on": ["ubuntu-latest"], "ttl_s": 0},
            ):
                with self.subTest(labels=labels, response=response):
                    side_effect = response if isinstance(response, Exception) else [response]
                    with patch.object(sp, "lease_post", side_effect=side_effect):
                        decision = sp.select(self._cfg(labels, fallback="ubuntu-latest"), FakeApi({"value": "id"}))
                    self.assertFalse(decision.pool)
                    self.assertEqual(json.loads(decision.runs_on), "ubuntu-24.04")

    def test_signal_probe_mode_supports_darling_and_kvm_with_ubuntu_2404_fallback(self) -> None:
        pool_doc = {
            "schema": "forge-ci.pool-status",
            "version": 1,
            "max_age_s": 30,
            "orgs": {
                "talos-hq": {
                    "state": "ok",
                    "age_s": 1,
                    "runners": [],
                    "dispatcher": {
                        "state": "ok",
                        "hosts": [
                            {
                                "host": "dell-fsx3mn2",
                                "age_s": 1,
                                "labels": ["self-hosted", "nixos-host", "dell-fsx3mn2", "forge-darling"],
                                "spare": 2,
                            },
                        ],
                    },
                }
            },
        }
        darling_ok = sp.select(self._cfg('["self-hosted","forge-darling"]', source="signal"), FakeApi(pool_doc))
        self.assertTrue(darling_ok.pool)
        self.assertEqual(json.loads(darling_ok.runs_on), ["self-hosted", "forge-darling"])

        kvm_empty = sp.select(self._cfg('["self-hosted","forge-kvm"]', source="signal"), FakeApi(pool_doc))
        self.assertFalse(kvm_empty.pool)
        self.assertEqual(json.loads(kvm_empty.runs_on), "ubuntu-24.04")

        not_onboarded = sp.select(
            self._cfg('["self-hosted","forge-darling"]', source="signal", onboarded_labels=""),
            FakeApi(pool_doc),
        )
        self.assertFalse(not_onboarded.pool)
        self.assertEqual(json.loads(not_onboarded.runs_on), "ubuntu-24.04")
