#!/usr/bin/env -S uv run --script
# /// script
# requires-python = ">=3.11"
# dependencies = []
# ///
"""Route a job to the shared self-hosted pool when it has idle capacity.

Ported and generalized from obs-rust/obs-studio `ci/select_mq_runner.py`.
Signal routing uses the job's GitHub OIDC identity and defaults to Dell-first for house organizations.
A reservation is one runner for one job, so it is made only when the step names that job
(`lease-job`); without it the pool's own labels are selected and nothing is reserved.
The legacy capacity probes remain available for consumers on older wiring:

- `signal` (the default with no token): the tokenless read-only pool status
  `GET https://signal.forge-ci.com/v1/pool?org=<owner>` (schema
  `forge-ci.pool-status` version 1, forge-ci/signal.forge-ci.com
  docs/droplet.md), which lists each org's online runners as label sets
  and, in `dispatcher`, the Dell dispatchers' room to start runners
  (forge-ci/gh-runner#67);
- `github` (the default when a token is given): `GET /orgs/{owner}/actions/runners`
  with that token.

Capacity is idle matching runners plus, with the signal source and
`count-room` on (the default), the dispatchers' `spare` room for lanes whose
labels carry every wanted label: a job routed there queues, signal sees it,
and the host's dispatcher starts a runner for it (a lane at floor 0 has no
idle runner but is still selectable). A dispatcher entry older than 180 s or
malformed counts as no room.

Two inputs are policy, not probes, and fail the step loudly instead of
falling back (forge-ci/ci.yml#575): a `min-idle` above `max-min-idle`
(default 4), and a malformed bypass. `bypass-reason` and `bypass-until`
(RFC 3339 with an offset) together select hosted runners until the expiry;
either one alone, or an unparsable expiry, is an error, and an expired bypass
is ignored and reported.

Every other unknown state selects the hosted fallback: a missing token, an
untrusted event, a fork pull request, an API or status error or timeout,
malformed or stale data, or too little idle capacity. A pool outage never
blocks a public repository's CI.

A configuration fault (missing or unequal `onboarded-labels`, `forge-pool`
probed with no token, no OIDC identity for `route`/`lease`) writes a
`::warning::` naming the line to add, and sets the `fault` output
(forge-ci/ci.yml#703).

A private repository never runs on a hosted runner. Where the choice would be
hosted and waiting can cure it (capacity, outage, stale data, a declined
reservation), the job queues on the caller's self-hosted `labels`. Where
waiting cannot cure it, or queueing would be unsafe (a configuration fault, a
fork or untrusted event, a bypass, no self-hosted labels, a lane nothing
serves), the step fails.

Only fixed diagnostics and counts are printed, never API text, exception
messages or tokens. Standard library only.
"""

from __future__ import annotations

import json
import re
import signal
import sys
import time
from collections.abc import Callable, Mapping
from dataclasses import dataclass, replace
from datetime import datetime, timezone
from pathlib import Path
from typing import TypeAlias, cast
from urllib.error import HTTPError, URLError
from urllib.parse import quote, urlsplit
from urllib.request import Request, urlopen

_REPO_ROOT = str(Path(__file__).resolve().parents[2])
if _REPO_ROOT not in sys.path:
    sys.path.insert(0, _REPO_ROOT)

from ci_lint import _env  # noqa: E402
from ci_lint._env import EnvKey  # noqa: E402

JsonValue: TypeAlias = "None | bool | int | float | str | list[JsonValue] | dict[str, JsonValue]"

MAX_PAGES = 5
PER_PAGE = 100
API_TIMEOUT = 3
DEFAULT_FALLBACK = "ubuntu-latest"
# Largest min-idle accepted unless the max-min-idle input raises it (fleet policy, #575).
DEFAULT_MAX_MIN_IDLE = 4
# Events whose code is the repository's own. A pull_request qualifies only
# when its head repository is the base repository (not a fork).
TRUSTED_EVENTS = frozenset({"push", "merge_group", "workflow_dispatch", "schedule"})
PR_EVENTS = frozenset({"pull_request", "pull_request_target"})
MODES = frozenset({"", "idle", "prefer"})
SOURCES = frozenset({"", "auto", "signal", "github"})
FORGE_POOL_LABELS = frozenset({"self-hosted", "forge-pool"})
FORGE_DARLING_LABELS = frozenset({"forge-darling", "forge-macos-darling"})
FORGE_KVM_LABELS = frozenset({"forge-kvm"})
PRIVILEGED_LANE_LABELS = FORGE_DARLING_LABELS | FORGE_KVM_LABELS
PRIVILEGED_FALLBACK = "ubuntu-24.04"
FORGE_MQ_LABEL = "forge-pool-mq"
DEFAULT_STATUS_URL = "https://signal.forge-ci.com/v1/pool"
# Hosted reasons that waiting in a queue cannot cure.
# Plain pool labels: the Dells serve them even when no reservation class matches.
STANDARD_POOL_LABELS = frozenset({"self-hosted", "forge-pool", "linux", "x64"})
# `runs-on` of a refused selection. Callers write `outputs.runs-on || 'ubuntu-...'`,
# so an empty output would let a job that ignores the failure run hosted. No
# runner carries this label: such a job queues instead.
REFUSED_RUNS_ON = '["self-hosted","pool-select-refused"]'
SIGNAL_ORIGIN = "https://signal.forge-ci.com"
LEDGER_URL = f"{SIGNAL_ORIGIN}/v1/lease"
ROUTE_URL = f"{SIGNAL_ORIGIN}/v2/route"
LEDGER_AUDIENCE = "signal.forge-ci.com"
# The wait for a starting runner, shared by every pool-select step of one job.
# Selector jobs commonly allow two minutes, set-up included (forge-ci/ci.yml#707).
LEASE_WAIT_SECONDS = 75
HOUSE_OWNERS = frozenset({"fastled", "forge-ci", "obs-rust", "talos-hq"})
LEASE_ID = re.compile(r"[0-9a-f]{24}")
STATUS_SCHEMA = "forge-ci.pool-status"
STATUS_VERSION = 1
# Oldest status data the selector accepts, whatever the server's max_age_s says.
STATUS_MAX_AGE_S = 30
# Oldest dispatcher report whose room counts (signal drops older ones too).
DISPATCHER_MAX_AGE_S = 180

# fetch(url, token) -> parsed JSON page. Injected so tests never touch the network.
Fetch: TypeAlias = Callable[[str, str], "JsonValue"]


class ProbeError(Exception):
    """A fixed, credential-free reason for falling back to hosted runners."""


class ConfigError(Exception):
    """An invalid policy input: the step fails loudly and never falls back to hosted."""


@dataclass(frozen=True)
class Settings:
    labels: str
    fallback: str
    token: str
    min_idle: str
    mode: str
    trusted_only: str
    event: str
    event_path: str
    repository: str
    owner: str
    api_url: str
    source: str = ""
    status_url: str = ""
    count_room: str = "true"
    lease_class: str = ""
    lease_job: str = ""  # the one job a reservation is for; "" reserves nothing
    job_id: str = ""
    wait_s: float = LEASE_WAIT_SECONDS
    run_id: str = ""
    run_attempt: str = ""
    oidc_url: str = ""
    oidc_token: str = ""
    max_min_idle: str = ""
    bypass_reason: str = ""
    bypass_until: str = ""
    git_ref: str = ""
    onboarded_labels: str = ""
    private_repository: bool = False


@dataclass(frozen=True)
class Decision:
    runs_on: str  # compact JSON value for fromJSON()
    pool: bool
    reason: str
    note: str = ""  # bypass context shown on the run page (reason and expiry)
    record_url: str = ""
    fault: str = ""  # configuration fault and the line that fixes it
    refused: bool = False  # a private repository would have run hosted: fail


@dataclass(frozen=True)
class RunnerState:
    runner_id: int
    busy: bool


@dataclass(frozen=True)
class RunnersPage:
    runners: list[JsonValue]
    total: int


@dataclass(frozen=True)
class StatusGroup:
    """One label set from the pool status: how many such runners are online and busy."""

    labels: frozenset[str]
    online: int
    busy: int


@dataclass(frozen=True)
class Capacity:
    online: int
    busy: int
    room: int = 0  # runners the dispatchers would start (signal `dispatcher` spare)

    @property
    def idle(self) -> int:
        return self.online - self.busy


def warning(message: str) -> None:
    print(f"::warning::pool-select: {message}")


def compact(value: JsonValue) -> str:
    return json.dumps(value, separators=(",", ":"))


def parse_labels(raw: str) -> list[str]:
    """An empty input (or `[]`) means hosted; anything else must be a string array."""
    if not raw.strip():
        return []
    try:
        value = json.loads(raw)
    except ValueError as error:
        raise ProbeError("labels input is not valid JSON") from error
    if not isinstance(value, list) or any(not isinstance(item, str) or not item.strip() for item in value):
        raise ProbeError("labels input must be a JSON array of nonempty strings")
    return [item.strip() for item in value]


def fallback_json(raw: str) -> str:
    """The fallback as JSON: a nonempty string array, or a single label string."""
    text = raw.strip() or DEFAULT_FALLBACK
    if not text.startswith("["):
        return compact(text)
    try:
        value = json.loads(text)
    except ValueError:
        value = None
    if isinstance(value, list) and value and all(isinstance(item, str) and item.strip() for item in value):
        return compact(value)
    warning(f"fallback input is not a nonempty JSON string array; using {DEFAULT_FALLBACK}")
    return compact(DEFAULT_FALLBACK)


def required_idle(min_idle: str, mode: str) -> int:
    """Idle runners required; prefer mode needs any one matching online runner."""
    if mode not in MODES:
        raise ProbeError("unknown mode (expected empty, 'idle' or 'prefer')")
    if mode == "prefer":
        return 1
    try:
        minimum = int(min_idle.strip() or "1")
    except ValueError as error:
        raise ProbeError("min-idle is not an integer") from error
    if minimum < 1:
        raise ProbeError("min-idle must be at least 1")
    return minimum


def check_min_idle_bound(settings: Settings) -> None:
    """Reject a min-idle above the bound. A value that is not an integer stays a hosted fallback."""
    raw_bound = settings.max_min_idle.strip() or str(DEFAULT_MAX_MIN_IDLE)
    try:
        bound = int(raw_bound)
    except ValueError:
        bound = 0
    if bound < 1:
        raise ConfigError("max-min-idle must be an integer of at least 1")
    try:
        minimum = int(settings.min_idle.strip() or "1")
    except ValueError:
        return
    if minimum > bound:
        raise ConfigError(
            f"min-idle {minimum} is above the allowed maximum {bound}: a value that high routes every job "
            "to hosted runners; lower it, or use bypass-reason and bypass-until for a deliberate bypass"
        )


def parse_bypass(settings: Settings) -> tuple[str, datetime] | None:
    """(reason, expiry) of a complete bypass, None when unset; anything else is a ConfigError."""
    reason, until = " ".join(settings.bypass_reason.split()), settings.bypass_until.strip()
    if not reason and not until:
        return None
    if not reason:
        raise ConfigError("bypass-until is set without bypass-reason")
    if not until:
        raise ConfigError("bypass-reason is set without bypass-until (an RFC 3339 expiry)")
    try:
        expiry = datetime.fromisoformat(until)
    except ValueError as error:
        raise ConfigError("bypass-until is not an RFC 3339 timestamp") from error
    if expiry.tzinfo is None or "T" not in until.upper():
        raise ConfigError("bypass-until must be an RFC 3339 timestamp with a UTC offset, e.g. 2026-12-01T00:00:00Z")
    return reason, expiry


def utc_now() -> datetime:
    return datetime.now(timezone.utc)


def is_trusted_only(raw: str) -> bool:
    """Only an explicit false disables the trust check; anything else keeps it."""
    return raw.strip().casefold() not in {"false", "0", "no", "off"}


def head_repository(event_path: str) -> str:
    """The pull request's head repository, or "" when unknown (a deleted fork)."""
    try:
        with Path(event_path).open(encoding="utf-8") as handle:
            payload = json.load(handle)
        name = payload["pull_request"]["head"]["repo"]["full_name"]
    except (OSError, ValueError, KeyError, TypeError):
        return ""
    return name if isinstance(name, str) else ""


def untrusted_reason(settings: Settings) -> str:
    """Why this event may not use the pool, or "" when it may."""
    if settings.event == "pull_request":
        head = head_repository(settings.event_path)
        if head and head.casefold() == settings.repository.casefold():
            return ""
        return "pull request from a fork (or an unknown head repository)"
    if settings.event in PR_EVENTS:
        return f"{settings.event} is never routed to the pool"
    if is_trusted_only(settings.trusted_only) and settings.event not in TRUSTED_EVENTS:
        return "event is not a trusted pool event"
    return ""


def runner_labels(runner: dict[str, JsonValue]) -> set[str]:
    labels = runner.get("labels")
    if not isinstance(labels, list):
        raise ProbeError("malformed runner data")
    names = set()
    for label in labels:
        name = label.get("name") if isinstance(label, dict) else None
        if not isinstance(name, str):
            raise ProbeError("malformed runner data")
        names.add(name.casefold())
    return names


def matching_runner(runner: JsonValue, wanted: set[str]) -> RunnerState | None:
    """The state of an online runner carrying every wanted label, else None."""
    if not isinstance(runner, dict):
        raise ProbeError("malformed runner data")
    runner_id, busy, status = runner.get("id"), runner.get("busy"), runner.get("status")
    if type(runner_id) is not int or type(busy) is not bool or not isinstance(status, str):
        raise ProbeError("malformed runner data")
    if status != "online" or not wanted.issubset(runner_labels(runner)):
        return None
    return RunnerState(runner_id, busy)


def page_runners(page: JsonValue) -> RunnersPage:
    if not isinstance(page, dict):
        raise ProbeError("malformed runners response")
    runners, total = page.get("runners"), page.get("total_count")
    if not isinstance(runners, list) or type(total) is not int:
        raise ProbeError("malformed runners response")
    return RunnersPage(runners, total)


def count_capacity(fetch: Fetch, settings: Settings, wanted: set[str]) -> Capacity:
    """Count matching online runners and how many are busy, over bounded pages."""
    base = f"{settings.api_url.rstrip('/')}/orgs/{settings.owner}/actions/runners?per_page={PER_PAGE}"
    return count_matching_runners(fetch, base, settings.token, wanted)


def count_matching_runners(fetch: Fetch, base: str, token: str, wanted: set[str]) -> Capacity:
    matched: dict[int, bool] = {}
    for number in range(1, MAX_PAGES + 1):
        page = page_runners(fetch(f"{base}&page={number}", token))
        for runner in page.runners:
            found = matching_runner(runner, wanted)
            if found is not None:
                # A runner seen twice (pages shifting) is busy if either view says so.
                matched[found.runner_id] = matched.get(found.runner_id, False) or found.busy
        if len(page.runners) < PER_PAGE or number * PER_PAGE >= page.total:
            break
    return Capacity(online=len(matched), busy=sum(matched.values()))


def resolve_source(settings: Settings) -> str:
    """`signal` or `github`. Empty/`auto` means github with a token, signal without."""
    source = settings.source.strip().casefold()
    if source not in SOURCES:
        raise ProbeError("unknown source (expected empty, 'auto', 'signal' or 'github')")
    if source in {"", "auto"}:
        return "github" if settings.token.strip() else "signal"
    return source


def status_url(settings: Settings) -> str:
    base = settings.status_url.strip() or DEFAULT_STATUS_URL
    if not base.startswith("https://"):
        raise ProbeError("status-url must be an https URL")
    return f"{base}{'&' if '?' in base else '?'}org={quote(settings.owner, safe='')}"


def _count(value: JsonValue) -> int:
    if type(value) is not int or value < 0:
        raise ProbeError("malformed pool status")
    return value


def status_group(value: JsonValue) -> StatusGroup:
    if not isinstance(value, dict):
        raise ProbeError("malformed pool status")
    labels, online, busy = value.get("labels"), _count(value.get("online")), _count(value.get("busy"))
    if not isinstance(labels, list) or any(not isinstance(label, str) for label in labels) or busy > online:
        raise ProbeError("malformed pool status")
    return StatusGroup(frozenset(str(label).casefold() for label in labels), online, busy)


def org_entry(document: JsonValue, owner: str, *, runner_sample: bool = True) -> dict[str, JsonValue]:
    """The owner's fresh `ok` entry of a v1 pool status, or a fixed reason to run hosted.

    ``runner_sample=False`` is for a caller that reads only ``dispatcher``: its host reports carry their own
    ``age_s`` and are composed on every response, so a cached runner list does not age them (#660).
    """
    if not isinstance(document, dict) or document.get("schema") != STATUS_SCHEMA:
        raise ProbeError("pool status has an unknown schema")
    if document.get("version") != STATUS_VERSION:
        raise ProbeError("pool status has an unsupported version")
    orgs = document.get("orgs")
    if not isinstance(orgs, dict):
        raise ProbeError("malformed pool status")
    entry = next((v for k, v in orgs.items() if k.casefold() == owner.casefold()), None)
    if not isinstance(entry, dict):
        raise ProbeError("pool status has no entry for this organization")
    if entry.get("state") != "ok":
        raise ProbeError("pool status reports an error for this organization")
    if not runner_sample:
        return entry
    age, server_max = entry.get("age_s"), document.get("max_age_s")
    limit = min(STATUS_MAX_AGE_S, server_max) if type(server_max) is int else STATUS_MAX_AGE_S
    if (
        entry.get("stale") is True
        or not isinstance(age, (int, float))
        or isinstance(age, bool)
        or not 0 <= age <= limit
    ):
        raise ProbeError("pool status is stale")
    return entry


def org_status(document: JsonValue, owner: str) -> list[StatusGroup]:
    """The owner's runner groups from a v1 pool status, or a fixed reason to run hosted."""
    groups = org_entry(document, owner).get("runners")
    if not isinstance(groups, list):
        raise ProbeError("malformed pool status")
    return [status_group(group) for group in groups]


def is_drained(host: dict[str, JsonValue]) -> bool:
    hold = host.get("hold")
    return isinstance(hold, dict) and hold.get("reason") in ("drain", "drained", "draining")


@dataclass(frozen=True)
class DispatcherLane:
    host: str
    labels: frozenset[str]
    spare: int
    drained: bool


def dispatcher_lanes(entry: dict[str, JsonValue]) -> list[DispatcherLane]:
    """Ignore missing, malformed or stale reports without failing the probe."""
    disp = entry.get("dispatcher")
    hosts = disp.get("hosts") if isinstance(disp, dict) else None
    if not isinstance(hosts, list):
        return []
    lanes: list[DispatcherLane] = []
    for host in hosts:
        if not isinstance(host, dict):
            continue
        labels, spare, age = host.get("labels"), host.get("spare"), host.get("age_s")
        if not isinstance(labels, list) or not all(isinstance(label, str) for label in labels):
            continue
        if type(spare) is not int or spare < 0:
            continue
        if not isinstance(age, (int, float)) or isinstance(age, bool) or not 0 <= age <= DISPATCHER_MAX_AGE_S:
            continue
        name = host.get("host")
        lanes.append(
            DispatcherLane(
                name.casefold() if isinstance(name, str) else "",
                frozenset(str(label).casefold() for label in labels),
                spare,
                is_drained(host),
            )
        )
    return lanes


def retiring(group: StatusGroup, lanes: list[DispatcherLane]) -> bool:
    # Runner counts are grouped by labels, not linked to a dispatcher. Require
    # the host label and full lane signature; never veto a shared eligible match.
    matches = [lane for lane in lanes if lane.host and lane.host in group.labels and lane.labels <= group.labels]
    return bool(matches) and all(lane.drained for lane in matches)


def counts_room(raw: str) -> bool:
    """Only an explicit false turns the dispatcher room off."""
    return raw.strip().casefold() not in {"false", "0", "no", "off"}


def signal_capacity(fetch: Fetch, settings: Settings, wanted: set[str]) -> Capacity:
    """Sum the online and busy counts of every label set carrying all wanted
    labels, plus the dispatchers' spare room for them. No token is sent."""
    entry = org_entry(fetch(status_url(settings), ""), settings.owner)
    groups = entry.get("runners")
    if not isinstance(groups, list):
        raise ProbeError("malformed pool status")
    lanes = [lane for lane in dispatcher_lanes(entry) if wanted <= lane.labels]
    matched = [
        g for g in (status_group(group) for group in groups) if wanted.issubset(g.labels) and not retiring(g, lanes)
    ]
    room = 0
    if counts_room(settings.count_room):
        room = sum(lane.spare for lane in lanes if not lane.drained)
    return Capacity(online=sum(g.online for g in matched), busy=sum(g.busy for g in matched), room=room)


def eligible_pool_groups(fetch: Fetch, settings: Settings) -> list[int]:
    """IDs of runner groups GitHub exposes to this repository without workflow restrictions."""
    owner, _, repo = settings.repository.partition("/")
    if not repo or owner.casefold() != settings.owner.casefold() or not settings.token.strip():
        raise ProbeError("runner-group eligibility could not be verified")
    base = f"{settings.api_url.rstrip('/')}/orgs/{quote(owner, safe='')}/actions/runner-groups"
    document = fetch(f"{base}?visible_to_repository={quote(repo, safe='')}&per_page={PER_PAGE}", settings.token)
    groups = document.get("runner_groups") if isinstance(document, dict) else None
    if not isinstance(groups, list):
        raise ProbeError("malformed runner-group eligibility response")
    return [
        cast("int", group["id"])
        for group in groups
        if isinstance(group, dict)
        and type(group.get("id")) is int
        and group.get("restricted_to_workflows") is False
        and (settings.private_repository or group.get("allows_public_repositories") is True)
    ]


def check_pool_eligibility(fetch: Fetch, settings: Settings, wanted: set[str], required: int) -> None:
    """Confirm the configured pool labels have capacity in groups available to this repo."""
    groups = eligible_pool_groups(fetch, settings)
    base = f"{settings.api_url.rstrip('/')}/orgs/{quote(settings.owner, safe='')}/actions/runner-groups"
    available = 0
    for group in groups[:MAX_PAGES]:
        capacity = count_matching_runners(fetch, f"{base}/{group}/runners?per_page={PER_PAGE}", settings.token, wanted)
        available += capacity.online if settings.mode == "prefer" else capacity.idle
        if available >= required:
            return
    raise ProbeError("no eligible runner group has enough matching pool capacity")


def describe_error(error: Exception) -> str:
    """Error class and HTTP status only: messages may carry server text or secrets."""
    if isinstance(error, ProbeError):
        return str(error)
    status = f" {error.code}" if isinstance(error, HTTPError) else ""
    return f"runner availability probe failed ({type(error).__name__}{status})"


def probe(fetch: Fetch, settings: Settings, labels: list[str], fallback: str) -> Decision:
    required = required_idle(settings.min_idle, settings.mode)
    source = resolve_source(settings)
    if source == "github" and not settings.token.strip():
        warning(f"no token{hosted_note(settings)}")
        return Decision(fallback, False, "no runner probe token")
    if not settings.owner:
        raise ProbeError("repository owner is unknown")
    wanted = {label.casefold() for label in labels}
    if source == "signal":
        capacity = signal_capacity(fetch, settings, wanted)
    else:
        capacity = count_capacity(fetch, settings, wanted)
    available = (capacity.online if settings.mode == "prefer" else capacity.idle) + capacity.room
    counts = (
        f"source={source}, online={capacity.online}, busy={capacity.busy}, idle={capacity.idle}, "
        f"required={required}, room={capacity.room}"
    )
    if available >= required:
        if "forge-pool" in wanted:
            check_pool_eligibility(fetch, settings, wanted, required)
        if settings.mode == "prefer":
            what = "matching online runner (prefer mode)"
        elif capacity.idle >= required:
            what = "idle pool capacity"
        else:
            what = "pool capacity (a dispatcher starts the runner)"
        return Decision(compact([*labels]), True, f"{what} ({counts})")
    return Decision(fallback, False, f"not enough pool capacity ({counts})")


def privileged_lane_requested(settings: Settings) -> bool:
    """True when the request targets a privileged Darling or KVM capability lane."""
    if settings.lease_class.strip().casefold() in PRIVILEGED_LANE_LABELS:
        return True
    try:
        wanted = {label.casefold() for label in parse_labels(settings.labels)}
    except ProbeError:
        return False
    return bool(wanted & PRIVILEGED_LANE_LABELS)


def privileged_fallback_json(settings: Settings, fallback: str) -> str:
    """Privileged Darling/KVM lanes default to hosted ubuntu-24.04 on fail-open."""
    if not privileged_lane_requested(settings):
        return fallback
    raw = settings.fallback.strip()
    if raw in {"", DEFAULT_FALLBACK} or "self-hosted" in fallback.casefold():
        return compact(PRIVILEGED_FALLBACK)
    return fallback


def self_hosted(labels: list[str]) -> bool:
    return any(
        label.casefold() == "self-hosted" or label.casefold().startswith(("forge-", "dell-")) for label in labels
    )


def hosted_choice(runs_on: str) -> bool:
    """Anything that is not recognisably one of our runners counts as hosted."""
    try:
        value: JsonValue = json.loads(runs_on)
    except ValueError:
        return True
    items = value if isinstance(value, list) else [value]
    return not self_hosted([item for item in items if isinstance(item, str)])


def listed_onboarded(settings: Settings, wanted: set[str]) -> bool:
    try:
        return onboarded(settings, wanted)
    except ProbeError:
        return False


def configuration_fault(settings: Settings) -> str:
    """Why this workflow can never select the pool it asks for, and what to add; "" if it can."""
    add = "add to this step or job: "
    try:
        labels = parse_labels(settings.labels)
    except ProbeError as error:
        return f"""{error}; {add}labels: '["self-hosted","forge-pool"]'"""
    # A fork never gets an identity or a token: that is not the workflow's fault.
    if not labels or untrusted_reason(settings):
        return ""
    wanted = {label.casefold() for label in labels}
    source = settings.source.strip().casefold()
    route = source == "route" or (not source and settings.owner.casefold() in HOUSE_OWNERS)
    reserves = bool(settings.lease_job)
    merge_queue = source == "merge-queue"
    if merge_queue and not (settings.owner.casefold() == "forge-ci" and merge_queue_reason(settings)):
        return ""
    gated = merge_queue or route or source == "lease" or "forge-pool" in wanted or wanted & PRIVILEGED_LANE_LABELS
    if gated and not listed_onboarded(settings, wanted):
        line = f"onboarded-labels: '{compact([*labels])}'"
        return f"repository is not onboarded for the requested pool labels; {add}{line}"
    if merge_queue or (not reserves and (route or source == "lease")):
        return ""
    return identity_fault(settings, wanted, route, add)


def identity_fault(settings: Settings, wanted: set[str], route: bool, add: str) -> str:
    """The missing identity or capacity class that keeps this selection off the pool."""
    source = settings.source.strip().casefold()
    identity = "permissions:\n  id-token: write"
    if source == "lease" and not settings.lease_class:
        return f"a lease names no capacity class; {add}lease-class: <ledger capacity class>"
    if (source == "lease" or route) and not settings.oidc_token:
        return f"no GitHub OIDC identity; {add}{identity}"
    if not route and source != "lease" and "forge-pool" in wanted and not settings.token.strip():
        why = "no runner probe token" if source == "github" else "runner-group eligibility cannot be checked"
        return f"{why}; remove `source:`, and {add}{identity} (or pass `token:`)"
    return ""


def select(settings: Settings, fetch: Fetch, now: Callable[[], datetime] = utc_now) -> Decision:
    """The runs-on decision, with any configuration fault named and the
    private-repository rule applied. Only an invalid policy input raises (ConfigError)."""
    decision = choose(settings, fetch, now)
    if decision.pool:
        return decision
    decision = replace(decision, fault=configuration_fault(settings))
    if not settings.private_repository or not hosted_choice(decision.runs_on):
        return decision
    return private_choice(settings, decision)


def unserved(reason: str, labels: list[str]) -> bool:
    """A hosted reason that waiting in a queue cannot cure."""
    if reason == "unsupported_labels":
        return not {label.casefold() for label in labels} <= STANDARD_POOL_LABELS
    return reason == "hosted_lane"


def private_choice(settings: Settings, decision: Decision) -> Decision:
    """Queue on our own labels when waiting can cure it; otherwise refuse."""
    try:
        labels = parse_labels(settings.labels)
    except ProbeError:
        labels = []
    unsafe = bool(untrusted_reason(settings)) or (
        privileged_lane_requested(settings) and settings.event not in TRUSTED_EVENTS
    )
    bypassed = decision.reason.startswith("bypass active")
    if decision.fault or unsafe or bypassed or not self_hosted(labels) or unserved(decision.reason, labels):
        return replace(decision, refused=True)
    warning(f"{decision.reason}; private repository, so the job waits for {compact([*labels])}")
    return replace(decision, runs_on=compact([*labels]), pool=True, reason=f"queued on our runners ({decision.reason})")


def choose(settings: Settings, fetch: Fetch, now: Callable[[], datetime]) -> Decision:
    privileged = privileged_lane_requested(settings)
    fallback = privileged_fallback_json(settings, fallback_json(settings.fallback))
    source = settings.source.strip().casefold()
    house_default = not source and settings.owner.casefold() in HOUSE_OWNERS
    route = source == "route" or house_default
    if not route:
        check_min_idle_bound(settings)
    bypass = parse_bypass(settings)
    note = ""
    if bypass is not None:
        reason, expiry = bypass
        shown = f"{reason} (until {settings.bypass_until.strip()})"
        if now() < expiry:
            note = f"Bypass: {shown}"
            return Decision(fallback, False, f"bypass active: {shown}", note)
        note = f"Bypass expired and ignored: {shown}"
        warning(f"bypass expired, ignoring it: {shown}")
    if privileged and settings.event not in TRUSTED_EVENTS:
        return Decision(fallback, False, "privileged lane requires a trusted ref event", note)
    reason = untrusted_reason(settings)
    if reason:
        if source == "merge-queue" and "self-hosted" in fallback.casefold():
            fallback = compact(DEFAULT_FALLBACK)
        return Decision(fallback, False, reason, note)
    if source == "merge-queue":
        return replace(select_merge_queue(settings, fetch, fallback), note=note)
    job = settings.lease_job or settings.job_id
    if house_default and (job.casefold() == "ci-full" or "macos" in fallback.casefold()):
        return Decision(fallback, False, "hosted_lane", note)
    decision = select_runner(settings, fetch, fallback, route)
    return replace(decision, note=note)


def unreserved(settings: Settings, fetch: Fetch, fallback: str) -> Decision:
    """No job is named, so the output may feed several: select the pool's own
    labels, which any number of jobs can queue on."""
    try:
        labels = parse_labels(settings.labels)
        if not labels:
            return Decision(fallback, False, "no pool labels configured")
        wanted = {label.casefold() for label in labels}
        if not onboarded(settings, wanted):
            return Decision(fallback, False, "repository is not onboarded for the requested pool labels")
        if wanted & PRIVILEGED_LANE_LABELS:
            return Decision(fallback, False, "a privileged lane needs a reservation: name the job in lease-job")
        capacity = signal_capacity(fetch, settings, wanted)
        counts = f"online={capacity.online}, busy={capacity.busy}, room={capacity.room}"
        if capacity.idle + capacity.room < 1:
            return Decision(fallback, False, f"not enough pool capacity ({counts})")
        return Decision(compact([*labels]), True, f"pool labels without a reservation: no lease-job ({counts})")
    except Exception as error:  # noqa: BLE001 -- every failure falls back
        reason = describe_error(error)
        warning(f"{reason}{hosted_note(settings)}")
        return Decision(fallback, False, reason)


def hosted_note(settings: Settings) -> str:
    """A private repository never runs hosted, so it is never told it will."""
    return "" if settings.private_repository else "; using hosted runners"


def select_runner(settings: Settings, fetch: Fetch, fallback: str, route: bool) -> Decision:
    """Reserve only for a named job; every other selection is label based."""
    if (route or settings.source.strip().casefold() == "lease") and not settings.lease_job:
        return unreserved(settings, fetch, fallback)
    return route_runner(settings, fetch, fallback) if route else probe_decision(settings, fetch, fallback)


def merge_queue_reason(settings: Settings) -> str:
    """Classify trusted events that need the priority runner."""
    if settings.event == "merge_group":
        return "merge group"
    if settings.event == "push" and settings.git_ref == "refs/heads/main":
        return "main push"
    if settings.event == "pull_request":
        try:
            with Path(settings.event_path).open(encoding="utf-8") as handle:
                auto_merge = json.load(handle)["pull_request"].get("auto_merge")
        except (OSError, ValueError, KeyError, TypeError, AttributeError):
            return ""
        if isinstance(auto_merge, dict):
            return "auto-merge PR"
    return ""


def merge_queue_host(host: JsonValue) -> bool:
    if not isinstance(host, dict) or host.get("lane") != "forge-ci":
        return False
    age, maximum = host.get("age_s"), host.get("max")
    if not isinstance(age, (int, float)) or isinstance(age, bool) or not 0 <= age <= DISPATCHER_MAX_AGE_S:
        return False
    if type(maximum) is not int or maximum <= 0:
        return False
    labels = host.get("merge_queue_labels")
    if is_drained(host):
        return False
    return isinstance(labels, list) and FORGE_MQ_LABEL in labels


def select_merge_queue(settings: Settings, fetch: Fetch, fallback: str) -> Decision:
    if settings.owner.casefold() != "forge-ci":
        return Decision(fallback, False, "priority lane is only enabled for forge-ci")
    reason = merge_queue_reason(settings)
    if not reason:
        return Decision(fallback, False, "event uses normal routing")
    try:
        wanted = {label.casefold() for label in parse_labels(settings.labels)}
        if wanted != FORGE_POOL_LABELS or not onboarded(settings, wanted):
            return Decision(fallback, False, "repository is not onboarded for the priority pool")
        entry = org_entry(fetch(status_url(settings), ""), settings.owner, runner_sample=False)
        dispatcher = entry.get("dispatcher")
        if isinstance(dispatcher, dict) and dispatcher.get("state") == "ok":
            hosts = dispatcher.get("hosts")
            if isinstance(hosts, list) and any(merge_queue_host(host) for host in hosts):
                return Decision(compact(["self-hosted", FORGE_MQ_LABEL]), True, f"{reason} uses the priority lane")
        return Decision(fallback, False, "Signal has no healthy dispatcher advertising the priority lane")
    except (OSError, ValueError, ProbeError) as error:
        reason = describe_error(error)
        warning(f"{reason}; using the configured fallback")
        return Decision(fallback, False, reason)


def onboarded(settings: Settings, wanted: set[str]) -> bool:
    return wanted == {label.casefold() for label in parse_labels(settings.onboarded_labels)}


def probe_decision(settings: Settings, fetch: Fetch, fallback: str) -> Decision:
    try:
        labels = parse_labels(settings.labels)
        if not labels:
            return Decision(fallback, False, "no pool labels configured")
        lease = settings.source.strip().casefold() == "lease"
        wanted = {label.casefold() for label in labels}
        if (lease or "forge-pool" in wanted or bool(wanted & PRIVILEGED_LANE_LABELS)) and not onboarded(
            settings, wanted
        ):
            return Decision(fallback, False, "repository is not onboarded for the requested pool labels")
        if lease:
            return reserve_runner(settings, fetch, fallback)
        return probe(fetch, settings, labels, fallback)
    except Exception as error:  # noqa: BLE001 -- every failure falls back to hosted
        reason = describe_error(error)
        warning(f"{reason}{hosted_note(settings)}")
        return Decision(fallback, False, reason)


def github_fetch(url: str, token: str) -> JsonValue:
    """GET JSON. The pool status is read with no token: no Authorization header at all."""
    headers = {
        "Accept": "application/vnd.github+json",
        "X-GitHub-Api-Version": "2022-11-28",
        "User-Agent": "forge-ci-pool-select",
    }
    if token:
        headers["Authorization"] = f"Bearer {token}"
    request = Request(url, headers=headers)
    with urlopen(request, timeout=API_TIMEOUT) as response:  # noqa: S310 -- https only (status_url checks)
        return json.load(response)


def lease_post(url: str, token: str, body: dict[str, JsonValue], timeout: float) -> JsonValue:
    request = Request(
        url,
        data=compact(body).encode(),
        headers={
            "Authorization": f"Bearer {token}",
            "Content-Type": "application/json",
            "User-Agent": "forge-ci-pool-select",
        },
        method="POST",
    )
    with urlopen(request, timeout=timeout) as response:  # noqa: S310 -- constant ledger origin
        return json.loads(response.read(65_536))


def lease_identity(settings: Settings, fetch: Fetch) -> str:
    oidc = urlsplit(settings.oidc_url)
    if (
        oidc.scheme != "https"
        or not (oidc.hostname or "").endswith(".actions.githubusercontent.com")
        or oidc.username is not None
        or oidc.password is not None
    ):
        raise ProbeError("invalid GitHub OIDC endpoint")
    identity = fetch(
        settings.oidc_url + ("&" if oidc.query else "?") + f"audience={LEDGER_AUDIENCE}", settings.oidc_token
    )
    token = identity.get("value") if isinstance(identity, dict) else None
    if not isinstance(token, str) or not token:
        raise ProbeError("GitHub OIDC response did not contain an identity")
    return token


def route_runner(settings: Settings, fetch: Fetch, fallback: str) -> Decision:
    """Wait for a pending Dell reservation within the selector budget."""
    if not settings.oidc_token or not settings.lease_job:
        return Decision(fallback, False, "route_identity_missing")
    try:
        labels = parse_labels(settings.labels)
        if not labels:
            return Decision(fallback, False, "no pool labels configured")
        wanted = {label.casefold() for label in labels}
        if not onboarded(settings, wanted):
            return Decision(fallback, False, "repository is not onboarded for the requested pool labels")
        privileged = bool(wanted & PRIVILEGED_LANE_LABELS)
        wire_labels = (
            [label for label in labels if label.casefold() != "self-hosted"] or labels if privileged else labels
        )
        body: dict[str, JsonValue] = {
            "repo": settings.repository,
            "ref": settings.git_ref,
            "event": settings.event,
            "labels": [*wire_labels],
            "job": settings.lease_job,
        }
        token = lease_identity(settings, fetch)
        decision = wait_for_route(token, body, fallback, settings.wait_s)
        if privileged and not decision.pool:
            decision = replace(decision, runs_on=fallback)
    except (OSError, ValueError, ProbeError) as error:
        timeout = isinstance(error, TimeoutError) or (
            isinstance(error, URLError) and isinstance(error.reason, TimeoutError)
        )
        warning(f"{describe_error(error)}{hosted_note(settings)}")
        return Decision(fallback, False, "signal_timeout" if timeout else "signal_route_failed")
    if re.fullmatch(r"[0-9]+", settings.run_id):
        decision = replace(decision, record_url=f"{SIGNAL_ORIGIN}/v2/decisions/{settings.run_id}")
    return decision


def wait_for_route(
    token: str, body: dict[str, JsonValue], fallback: str, wait_s: float = LEASE_WAIT_SECONDS
) -> Decision:
    expires = time.monotonic() + wait_s
    pending = None
    try:
        while (remaining := expires - time.monotonic()) > 0:
            started = time.monotonic()
            response = lease_post(ROUTE_URL, token, body, min(API_TIMEOUT, remaining))
            decision = route_response(response)
            lease_id = response.get("lease_id") if isinstance(response, dict) else None
            if decision.pool:
                if not reservation_is_fresh(response, time.monotonic() - started):
                    pending = lease_id if isinstance(lease_id, str) else pending
                    return Decision(fallback, False, "stale_reservation")
                pending = None
                return decision
            if decision.reason != "runner_starting":
                return decision
            # Signal includes the ID on initial dispatch and may omit it on a repeat.
            if lease_id is not None:
                if not isinstance(lease_id, str) or not LEASE_ID.fullmatch(lease_id):
                    raise ProbeError("invalid pending Signal reservation")
                pending = lease_id
            time.sleep(min(3, max(0, expires - time.monotonic())))
        return Decision(fallback, False, "runner_start_timeout")
    finally:
        release_pending(pending, token, lease_post)


def release_pending(
    pending: str | None,
    token: str,
    post: Callable[[str, str, dict[str, JsonValue], float], JsonValue],
) -> None:
    if pending is not None:
        try:
            post(f"{LEDGER_URL}/{pending}/release", token, {}, API_TIMEOUT)
        except (OSError, ValueError):
            warning("could not release pending reservation")


def route_response(response: JsonValue) -> Decision:
    if not isinstance(response, dict):
        raise ProbeError("invalid Signal route response")
    target, reason, labels = response.get("target"), response.get("reason"), response.get("runs_on")
    if target not in ("dell", "hosted") or not isinstance(reason, str) or not re.fullmatch(r"[a-z0-9_]+", reason):
        raise ProbeError("invalid Signal target or reason")
    if not isinstance(labels, list) or not labels or not all(isinstance(label, str) and label for label in labels):
        raise ProbeError("invalid Signal runner labels")
    if target == "dell":
        lease = response.get("lease_id")
        if not isinstance(lease, str) or not LEASE_ID.fullmatch(lease) or labels != ["self-hosted", f"lease-{lease}"]:
            raise ProbeError("invalid Signal reservation")
    return Decision(compact(labels), target == "dell", reason)


def reservation_is_fresh(response: JsonValue, elapsed: float) -> bool:
    ttl = response.get("ttl_s") if isinstance(response, dict) else None
    return type(ttl) is int and ttl > elapsed


def _lease_decline_reason(reason: object) -> str:
    if isinstance(reason, str) and re.fullmatch(r"[a-z0-9_]+", reason):
        return f"ledger declined the reservation ({reason})"
    return "ledger declined the reservation"


def reserve_runner(
    settings: Settings,
    fetch: Fetch,
    fallback: str,
    post: Callable[[str, str, dict[str, JsonValue], float], JsonValue] = lease_post,
    clock: Callable[[], float] = time.monotonic,
    delay: Callable[[float], None] = time.sleep,
) -> Decision:
    if not settings.lease_class or not settings.lease_job or not settings.oidc_token:
        return Decision(fallback, False, "lease inputs or GitHub OIDC permission missing")
    body: dict[str, JsonValue] = {
        "class": settings.lease_class,
        "job": settings.lease_job,
        "run_id": int(settings.run_id),
        "run_attempt": int(settings.run_attempt),
        "labels": [
            label.casefold()
            for label in parse_labels(settings.labels)
            if label.casefold() not in {"self-hosted", "forge-pool"}
        ],
    }
    token = lease_identity(settings, fetch)
    expires = clock() + settings.wait_s
    pending = None
    try:
        while (remaining := expires - clock()) > 0:
            started = clock()
            response = post(LEDGER_URL, token, body, min(API_TIMEOUT, remaining))
            if not isinstance(response, dict):
                raise ProbeError("invalid lease response")
            lease_id = response.get("lease_id")
            if isinstance(lease_id, str) and LEASE_ID.fullmatch(lease_id):
                pending = lease_id
            if response.get("grant") is True:
                labels = response.get("runs_on")
                if not pending or labels != ["self-hosted", f"lease-{pending}"]:
                    raise ProbeError("invalid reserved runner labels")
                if not reservation_is_fresh(response, clock() - started):
                    return Decision(fallback, False, "stale_reservation")
                pending = None
                return Decision(compact(labels), True, "reserved runner is online")
            reason = response.get("reason")
            if reason != "runner_starting":
                return Decision(fallback, False, _lease_decline_reason(reason))
            delay(min(3, max(0, expires - clock())))
        return Decision(fallback, False, "reserved runner did not come online in time")
    finally:
        release_pending(pending, token, post)


def wait_budget(env: Mapping[str, str], now: float) -> float:
    """What is left of the job's wait budget: the first step records its start in
    RUNNER_TEMP, which the runner empties for each job."""
    directory = env.get("RUNNER_TEMP", "")
    if not directory:
        return LEASE_WAIT_SECONDS
    key = "-".join(env.get(name, "") for name in ("GITHUB_RUN_ID", "GITHUB_RUN_ATTEMPT", "GITHUB_JOB"))
    mark = Path(directory) / f"pool-select-started-{re.sub(r'[^A-Za-z0-9_-]', '_', key)}"
    try:
        started = float(mark.read_text(encoding="ascii"))
    except (OSError, ValueError):
        append(str(mark), str(now))
        return LEASE_WAIT_SECONDS
    # A spent budget still allows one request, so an immediate grant is taken.
    return max(API_TIMEOUT, min(LEASE_WAIT_SECONDS, LEASE_WAIT_SECONDS - (now - started)))


def cancelled(signum: int, _frame: object) -> None:
    """Unwind on cancellation, so a pending reservation is released."""
    raise SystemExit(128 + signum)


def settings_from_env(env: Mapping[str, str]) -> Settings:
    repository = _env.get_str_or(EnvKey.GITHUB_REPOSITORY, env=env)
    return Settings(
        labels=_env.get_str_or(EnvKey.POOL_LABELS, env=env),
        onboarded_labels=_env.get_str_or(EnvKey.POOL_ONBOARDED_LABELS, env=env),
        private_repository=_env.flag(EnvKey.POOL_PRIVATE_REPOSITORY, env=env),
        fallback=_env.get_str_or(EnvKey.POOL_FALLBACK, env=env),
        token=_env.get_str_or(EnvKey.POOL_TOKEN, env=env),
        min_idle=_env.get_str_or(EnvKey.POOL_MIN_IDLE, env=env),
        mode=_env.get_str_or(EnvKey.POOL_MODE, env=env).strip().casefold(),
        trusted_only=_env.get_str_or(EnvKey.POOL_TRUSTED_ONLY, "true", env=env),
        event=_env.get_str_or(EnvKey.GITHUB_EVENT_NAME, env=env),
        event_path=_env.get_str_or(EnvKey.GITHUB_EVENT_PATH, env=env),
        repository=repository,
        owner=_env.get_str_or(EnvKey.GITHUB_REPOSITORY_OWNER, env=env) or repository.partition("/")[0],
        api_url=_env.get_str_or(EnvKey.GITHUB_API_URL, env=env) or "https://api.github.com",
        max_min_idle=_env.get_str_or(EnvKey.POOL_MAX_MIN_IDLE, env=env),
        bypass_reason=_env.get_str_or(EnvKey.POOL_BYPASS_REASON, env=env),
        bypass_until=_env.get_str_or(EnvKey.POOL_BYPASS_UNTIL, env=env),
        source=_env.get_str_or(EnvKey.POOL_SOURCE, env=env),
        status_url=_env.get_str_or(EnvKey.POOL_STATUS_URL, env=env),
        count_room=_env.get_str_or(EnvKey.POOL_COUNT_ROOM, "true", env=env),
        lease_class=_env.get_str_or(EnvKey.POOL_LEASE_CLASS, env=env).strip(),
        lease_job=_env.get_str_or(EnvKey.POOL_LEASE_JOB, env=env).strip(),
        job_id=_env.get_str_or(EnvKey.GITHUB_JOB, env=env),
        run_id=_env.get_str_or(EnvKey.GITHUB_RUN_ID, env=env),
        run_attempt=_env.get_str_or(EnvKey.GITHUB_RUN_ATTEMPT, env=env),
        git_ref=_env.get_str_or(EnvKey.GITHUB_REF, env=env),
        oidc_url=_env.get_str_or(EnvKey.ACTIONS_ID_TOKEN_REQUEST_URL, env=env),
        oidc_token=_env.get_str_or(EnvKey.ACTIONS_ID_TOKEN_REQUEST_TOKEN, env=env),
    )


def append(path: str, text: str) -> bool:
    if not path:
        return False
    try:
        with Path(path).open("a", encoding="utf-8") as handle:
            handle.write(text)
    except OSError:
        return False
    return True


def publish(decision: Decision, env: Mapping[str, str]) -> int:
    if decision.refused:
        return publish_refusal(decision, env)
    selected = "self-hosted pool" if decision.pool else "hosted"
    print(f"pool-select: {selected}: {decision.reason}")
    output = f"runs-on={decision.runs_on}\npool={'true' if decision.pool else 'false'}\n"
    if decision.fault:
        fault = decision.fault.replace("\n", " ")
        warning(f"configuration fault: {fault}")
        output += f"reason={decision.reason}\nfault={fault}\n"
    if not append(env.get("GITHUB_OUTPUT", ""), output):
        warning("could not write step outputs")
        return 1
    summary = f"### Runner pool selection\n\nSelected **{selected}** (`{decision.runs_on}`): {decision.reason}.\n"
    if decision.record_url:
        summary += f"\n[Signal decision record]({decision.record_url}) (operator access).\n"
    if decision.note:
        summary += f"\n{decision.note}\n"
    if decision.fault:
        summary += f"\n**Configuration fault.** {decision.fault}\n"
    if not append(env.get("GITHUB_STEP_SUMMARY", ""), summary):
        warning("could not write the step summary")
    return 0


def publish_refusal(decision: Decision, env: Mapping[str, str]) -> int:
    """Fail the step, leaving a `runs-on` that nothing hosted can satisfy."""
    add = f" Configuration fault: {decision.fault}".replace("\n", " ") if decision.fault else ""
    print(f"::error::pool-select: this private repository never runs on hosted runners: {decision.reason}.{add}")
    fault = decision.fault.replace("\n", " ")
    output = f"runs-on={REFUSED_RUNS_ON}\npool=false\nrefused=true\nreason={decision.reason}\nfault={fault}\n"
    append(env.get("GITHUB_OUTPUT", ""), output)
    summary = f"### Runner pool selection\n\n**Refused** a hosted runner for a private repository: {decision.reason}.\n"
    if decision.fault:
        summary += f"\n{decision.fault}\n"
    append(env.get("GITHUB_STEP_SUMMARY", ""), summary)
    return 1


def repository_is_private(env: Mapping[str, str], fetch: Fetch) -> bool:
    """`schedule` events carry no repository payload: ask the API, and treat a
    failed answer as private. Without a token we are not inside the action."""
    value = _env.get_str_or(EnvKey.POOL_PRIVATE_REPOSITORY, env=env)
    token = _env.get_str_or(EnvKey.POOL_REPOSITORY_TOKEN, env=env)
    if value or not token:
        return _env.parse_bool(value)
    api = _env.get_str_or(EnvKey.GITHUB_API_URL, env=env) or "https://api.github.com"
    try:
        document = fetch(f"{api.rstrip('/')}/repos/{_env.get_str_or(EnvKey.GITHUB_REPOSITORY, env=env)}", token)
    except (OSError, ValueError):
        return True
    return not (isinstance(document, dict) and document.get("private") is False)


def publish_config_error(error: ConfigError, env: Mapping[str, str]) -> int:
    """Fail the step on an invalid policy input; the action then neither falls back nor selects the pool."""
    print(f"::error::pool-select: {error}")
    append(_env.get_str_or(EnvKey.GITHUB_OUTPUT, env=env), "config-error=true\n")
    append(
        _env.get_str_or(EnvKey.GITHUB_STEP_SUMMARY, env=env),
        f"### Runner pool selection\n\n**Invalid configuration**: {error}.\n",
    )
    return 1


def main() -> int:
    env = _env.snapshot()
    signal.signal(signal.SIGTERM, cancelled)
    budget = wait_budget(env, time.time())
    try:
        private = repository_is_private(env, github_fetch)
        settings = replace(settings_from_env(env), private_repository=private, wait_s=budget)
        decision = select(settings, github_fetch)
    except ConfigError as error:
        return publish_config_error(error, env)
    return publish(decision, env)


if __name__ == "__main__":
    raise SystemExit(main())
