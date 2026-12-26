# pyright: strict
"""PIPE-001 (forge-ci/soldr#5413, #5415, #5468): Stop-the-Line pre-push pipeline
circuit-breaker contract (`CB-1..CB-6`).

Promoted directly with static type proofs (`# pyright: strict`, exhaustive
`CircuitBreakerId` / `CircuitBreakerState` / `PipelineVerdict` enums, frozen
dataclass contracts, and deterministic RED -> GREEN fixture proofs) — NO 14-day
soak; at most a `<= 6h` shadow verification window (`POL-TYPE-PROOF-MAX-SOAK`).

Checks repositories that ship a `./push` entrypoint or `local-gate.toml` for
Stop-the-Line circuit-breaker support covering all six signals (`CB-1..CB-6`):
  - `CB-1`: latest completed `main` CI run health
  - `CB-2`: merge-queue runs and 24-hour ejection rate
  - `CB-3`: latest completed non-dry-run `Auto Release` run health
  - `CB-4`: open PRs carrying 0-line `CANCELLED` check runs
  - `CB-5`: scheduled workflow consecutive failure streaks
  - `CB-6`: release blackout window or active emergency fleet-patch lease (>48h)

Shadow mode (`Status.NEEDS_REVIEW`) for initial fleet rollout (`<= 6h` max soak).
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from enum import Enum
from pathlib import Path
from typing import assert_never

from ci_lint.finding import Finding, Status
from ci_lint.rules.test_invocations import allowed

RULE = "PIPE-001"
POLICY = "docs/policy-general.md#stop-the-line-pipeline-circuit-breaker-pipe-001"
MAX_SOAK_HOURS = 6

_GUARD_CANDIDATE_FILES: tuple[str, ...] = (
    "ci/push_pipeline_guard.py",
    "ci/pipeline_health.py",
    "ci/pipeline_guard.py",
    ".github/scripts/pipeline_health.py",
)
_GUARD_INVOCATION_RE = re.compile(r"\b(?:push_pipeline_guard|pipeline_health|pipeline_guard|ci[-_]lint\s+pipeline)\b")
_OVERRIDE_HATCH_RE = re.compile(r"--pipeline-fix|ALLOW_RED_MAIN|fix/ci-|fix/pipeline-|fix/release-")


class CircuitBreakerId(Enum):
    """Exhaustive Stop-the-Line circuit-breaker signal identifiers (`CB-1..CB-6`)."""

    CB1_MAIN_CI = "CB-1"
    CB2_MERGE_QUEUE = "CB-2"
    CB3_AUTO_RELEASE = "CB-3"
    CB4_CANCELLED_CHECKS = "CB-4"
    CB5_SCHEDULED_SUITES = "CB-5"
    CB6_RELEASE_BLACKOUT_OR_PATCH_LEASE = "CB-6"


class CircuitBreakerState(Enum):
    """Health state for one circuit-breaker signal."""

    OK = "OK"
    DEGRADED = "DEGRADED"
    RED = "RED"


class PipelineVerdict(Enum):
    """Aggregate pipeline verdict computed from `CB-1..CB-6` signals."""

    GREEN = "GREEN"
    DEGRADED = "DEGRADED"
    RED_STOP_THE_LINE = "RED_STOP_THE_LINE"


@dataclass(frozen=True)
class CircuitBreakerSignal:
    """One measured circuit-breaker signal."""

    breaker: CircuitBreakerId
    state: CircuitBreakerState
    summary: str
    failing_url: str = ""


@dataclass(frozen=True)
class PipelineAssessment:
    """Typed aggregate verdict over `CB-1..CB-6` signals."""

    verdict: PipelineVerdict
    blocking_breakers: tuple[CircuitBreakerId, ...]
    degraded_breakers: tuple[CircuitBreakerId, ...]
    failing_urls: tuple[str, ...]
    summary: str


@dataclass(frozen=True)
class PushGuardSurface:
    """Eagerly parsed repository surface for PIPE-001 evaluation."""

    has_push_entrypoint: bool
    push_entrypoint_path: str
    has_pipeline_guard_script: bool
    push_invokes_guard: bool
    covered_breakers: frozenset[CircuitBreakerId]
    has_red_override_hatch: bool
    allowed_pipe_001: bool


def evaluate_pipeline_signals(signals: tuple[CircuitBreakerSignal, ...]) -> PipelineAssessment:
    """Pure, exhaustively typed verdict aggregator over `CB-1..CB-6` signals."""

    blocking: list[CircuitBreakerId] = []
    degraded: list[CircuitBreakerId] = []
    failing_urls: list[str] = []
    notes: list[str] = []

    for sig in signals:
        match sig.state:
            case CircuitBreakerState.RED:
                blocking.append(sig.breaker)
                if sig.failing_url:
                    failing_urls.append(sig.failing_url)
                notes.append(f"{sig.breaker.value}: {sig.summary}")
            case CircuitBreakerState.DEGRADED:
                degraded.append(sig.breaker)
                if sig.failing_url:
                    failing_urls.append(sig.failing_url)
                notes.append(f"{sig.breaker.value}: {sig.summary}")
            case CircuitBreakerState.OK:
                pass
            case _:
                assert_never(sig.state)

    if blocking:
        return PipelineAssessment(
            verdict=PipelineVerdict.RED_STOP_THE_LINE,
            blocking_breakers=tuple(blocking),
            degraded_breakers=tuple(degraded),
            failing_urls=tuple(failing_urls),
            summary="; ".join(notes),
        )
    if degraded:
        return PipelineAssessment(
            verdict=PipelineVerdict.DEGRADED,
            blocking_breakers=(),
            degraded_breakers=tuple(degraded),
            failing_urls=tuple(failing_urls),
            summary="; ".join(notes),
        )
    return PipelineAssessment(
        verdict=PipelineVerdict.GREEN,
        blocking_breakers=(),
        degraded_breakers=(),
        failing_urls=(),
        summary="all circuit-breaker signals green",
    )


def _read_text(path: Path) -> str:
    try:
        return path.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError):
        return ""


def _covered_breakers_in_text(text: str) -> frozenset[CircuitBreakerId]:
    found: set[CircuitBreakerId] = set()
    for breaker in CircuitBreakerId:
        if re.search(rf"\b{re.escape(breaker.value)}\b", text):
            found.add(breaker)
    return frozenset(found)


def scan_push_guard_surface(repo_root: Path) -> PushGuardSurface:
    """Eagerly inspect `./push`, `local-gate.toml`, and pipeline guard scripts."""

    push_path = repo_root / "push"
    local_gate_path = repo_root / "local-gate.toml"
    has_push = push_path.is_file()
    has_local_gate = local_gate_path.is_file()
    if not has_push and not has_local_gate:
        return PushGuardSurface(
            has_push_entrypoint=False,
            push_entrypoint_path="",
            has_pipeline_guard_script=False,
            push_invokes_guard=False,
            covered_breakers=frozenset(),
            has_red_override_hatch=False,
            allowed_pipe_001=False,
        )

    entrypoint_rel = "push" if has_push else "local-gate.toml"
    push_text = _read_text(push_path) if has_push else ""
    gate_text = _read_text(local_gate_path) if has_local_gate else ""
    is_allowed = any(allowed(line, RULE) for line in (push_text + "\n" + gate_text).splitlines())

    guard_texts: list[str] = []
    for rel in _GUARD_CANDIDATE_FILES:
        candidate = repo_root / rel
        if candidate.is_file():
            guard_texts.append(_read_text(candidate))

    combined_guard_text = "\n".join([push_text, *guard_texts])
    has_guard_script = bool(guard_texts) or _GUARD_INVOCATION_RE.search(push_text) is not None
    push_invokes = (not has_push) or _GUARD_INVOCATION_RE.search(push_text) is not None
    covered = _covered_breakers_in_text(combined_guard_text)
    has_override = _OVERRIDE_HATCH_RE.search(combined_guard_text) is not None

    return PushGuardSurface(
        has_push_entrypoint=True,
        push_entrypoint_path=entrypoint_rel,
        has_pipeline_guard_script=has_guard_script,
        push_invokes_guard=push_invokes,
        covered_breakers=covered,
        has_red_override_hatch=has_override,
        allowed_pipe_001=is_allowed,
    )


def evaluate_push_guard_surface(surface: PushGuardSurface) -> tuple[Finding, ...]:
    """Pure decision logic for PIPE-001 over parsed `PushGuardSurface`."""

    if not surface.has_push_entrypoint or surface.allowed_pipe_001:
        return ()

    if not surface.has_pipeline_guard_script:
        return (
            Finding(
                rule=RULE,
                path=surface.push_entrypoint_path,
                status=Status.NEEDS_REVIEW,
                message=(
                    f"repository declares `{surface.push_entrypoint_path}` without a Stop-the-Line "
                    "pre-push pipeline circuit-breaker (`ci/push_pipeline_guard.py` / `CB-1..CB-6`)"
                ),
                fix=(
                    "add a fail-open bounded pre-push Stop-the-Line guard (`ci/push_pipeline_guard.py` "
                    "+ `ci/pipeline_health.py` covering CB-1..CB-6 with `--pipeline-fix` override) and "
                    f"invoke it from `./push`, or excuse with `# ci-lint: allow {RULE} <reason>` ({POLICY})"
                ),
            ),
        )

    findings: list[Finding] = []
    if not surface.push_invokes_guard:
        findings.append(
            Finding(
                rule=RULE,
                path=surface.push_entrypoint_path,
                status=Status.NEEDS_REVIEW,
                message=(
                    f"pipeline health guard exists in `ci/`, but `{surface.push_entrypoint_path}` does "
                    "not invoke it before offloading or pushing"
                ),
                fix=(
                    "invoke `ci/push_pipeline_guard.py` from `./push` (skipping under `--dry-run` / "
                    "`--prove-only` / remote-gate recursion) so feature pushes halt when main CI or "
                    f"Auto Release is red ({POLICY})"
                ),
            )
        )

    missing = tuple(b.value for b in CircuitBreakerId if b not in surface.covered_breakers)
    if missing:
        findings.append(
            Finding(
                rule=RULE,
                path=surface.push_entrypoint_path,
                status=Status.NEEDS_REVIEW,
                message=(
                    "Stop-the-Line pipeline circuit-breaker omits signal(s): "
                    f"{', '.join(missing)} (expected full CB-1..CB-6 coverage)"
                ),
                fix=(
                    f"implement {', '.join(missing)} in `ci/pipeline_health.py` so main CI, merge queue, "
                    "Auto Release, cancelled PR checks, scheduled streaks, and release-blackout/patch-lease "
                    f"alarms are all evaluated ({POLICY})"
                ),
            )
        )

    if not surface.has_red_override_hatch:
        findings.append(
            Finding(
                rule=RULE,
                path=surface.push_entrypoint_path,
                status=Status.NEEDS_REVIEW,
                message=(
                    "Stop-the-Line pre-push guard lacks an explicit pipeline-fix override hatch "
                    "(`--pipeline-fix`, `fix/ci-*`/`fix/pipeline-*`/`fix/release-*`, or `*_ALLOW_RED_MAIN`)"
                ),
                fix=(
                    "add `--pipeline-fix` / `fix/ci-*` override handling so pipeline-unblocker PRs can "
                    f"still push when main CI or Auto Release is red ({POLICY})"
                ),
            )
        )

    return tuple(findings)


def check_pipe_001(repo_root: Path) -> list[Finding]:
    """PIPE-001: check `./push` / `local-gate.toml` repos for Stop-the-Line `CB-1..CB-6` support."""

    return list(evaluate_push_guard_surface(scan_push_guard_surface(repo_root)))
