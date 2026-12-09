"""REL-012: trusted Forge CI release build caching policy (report-only).

Controlled Forge CI runners (Signal-leased Dell fleet with `FORGE_TRUST=trusted`
and node-local persistent caches under `CACHE-042`) are trusted for release
build compilation and SDK caches. Release build jobs routed onto Forge CI
should enable persistent node-local caching (e.g. `forge_env.py probe` +
`setup-soldr` `cache: ${{ env.FORGE_COOK == 'on' }}` + `forge_env.py select` /
`release`, or `cache: true`) rather than unconditionally hardcoding
`cache: false` on `setup-soldr`.

Interaction with `REL-007` and `soldr#2451`:
- `REL-007` still applies in full: release workflows ignore client CI
  attestations and recompute validation gates from scratch. Reusing
  compilation/SDK caches on controlled Forge CI runners accelerates builds
  without skipping any release gate.
- `soldr#2451` still applies: restoring a prebuilt `soldr` binary
  (`soldr-mini-cache: false`) remains banned everywhere and is never flagged by
  this rule.
- Hosted-fallback-only jobs (literal `ubuntu-24.04`, `macos-15`, `windows-2025`,
  etc. without Forge pool routing) are out of scope and are not flagged.

Report-only (`Status.NEEDS_REVIEW`, matching `RUN-007` and `RUST-036`) so
repositories can adopt incrementally. A same-line
`# ci-lint: allow REL-012 <reason>` on the job header, `uses:`, or `cache:`
line excuses a deliberate exception.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from pathlib import Path

from ci_lint.finding import Finding, Status
from ci_lint.rules.forge_first import _runs_on_texts
from ci_lint.rules.forge_quick import _job_lines
from ci_lint.rules.release_channels import _release_scope
from ci_lint.rules.release_recompute import reachable_from_release
from ci_lint.rules.test_invocations import allowed, raw_lines_of
from ci_lint.workflow_scan import ParsedYamlFile, as_dict, jobs_of, load_workflows, steps_of
from ci_lint.yaml_io import LoadStatus, YamlValue

RULE = "REL-012"
POLICY = "docs/policy-general.md#trusted-forge-ci-release-build-caching-rel-012"

_SETUP_SOLDR_RE = re.compile(r"^(?:forge-ci|zackees)/setup-soldr(?:@|$)", re.IGNORECASE)
_SETUP_SOLDR_COOK_RE = re.compile(r"^(?:forge-ci|zackees)/setup-soldr/cook(?:@|$)", re.IGNORECASE)
_FORGE_ENV_CACHE_RE = re.compile(r"\bforge_env\.py\s+(?:select|scope-version)\b")
_FORGE_ROUTED_RE = re.compile(
    r"needs\.[A-Za-z0-9_-]+\.outputs\.[A-Za-z0-9_-]*runs[-_]?on\b"
    r"|vars\.FORGE_POOL_LABELS\b"
    r"|(?<![A-Za-z0-9_-])(?:forge-pool|forge-ci)(?![A-Za-z0-9_-])",
    re.IGNORECASE,
)


def is_forge_routed(runs_on: YamlValue) -> bool:
    """True when `runs-on` can route onto controlled Forge CI runners."""

    return any(_FORGE_ROUTED_RE.search(text) for text in _runs_on_texts(runs_on))


def _is_hardcoded_false(value: YamlValue) -> bool:
    if value is False:
        return True
    if isinstance(value, str):
        return value.strip().lower() == "false"
    return False


@dataclass(frozen=True)
class _CacheLineInfo:
    line: int | None
    is_allowed: bool


def _step_cache_line_and_allowed(lines: list[str], job_start: int | None, uses_val: str) -> _CacheLineInfo:
    """Return line number and allow-comment status for the matching `setup-soldr` step."""

    if job_start is None:
        return _CacheLineInfo(None, False)
    in_step = False
    for idx in range(job_start, len(lines)):
        line = lines[idx]
        if idx > job_start and re.match(r"^\s{2}[A-Za-z0-9_-]+\s*:", line):
            break
        if uses_val in line and "uses:" in line:
            if allowed(line, RULE):
                return _CacheLineInfo(idx + 1, True)
            in_step = True
            continue
        if in_step:
            if re.match(r"^\s{6}-\s", line):
                break
            if re.match(r"^\s+cache\s*:", line):
                return _CacheLineInfo(idx + 1, allowed(line, RULE))
    return _CacheLineInfo(None, False)


def _job_enables_forge_cache_elsewhere(job: dict[str, YamlValue]) -> bool:
    """True when another step in the job enables Forge node-local caching
    (e.g. deferred `setup-soldr/cook` or `forge_env.py select`/`scope-version`),
    making an earlier toolchain-only `setup-soldr` `cache: false` deliberate."""

    for step in steps_of(job):
        uses = step.get("uses")
        if isinstance(uses, str) and _SETUP_SOLDR_COOK_RE.match(uses.strip()):
            with_map = step.get("with")
            if not isinstance(with_map, dict) or not _is_hardcoded_false(with_map.get("cache")):
                return True
        run_text = step.get("run")
        if isinstance(run_text, str) and _FORGE_ENV_CACHE_RE.search(run_text):
            return True
    return False


def _check_job(
    wf: ParsedYamlFile,
    text: str,
    raw_lines: list[str],
    job_id: str,
    job: dict[str, YamlValue],
) -> list[Finding]:
    if not reachable_from_release(job.get("if")) or not is_forge_routed(job.get("runs-on")):
        return []
    if _job_enables_forge_cache_elsewhere(job):
        return []
    loc = _job_lines(text, job_id)
    if allowed(loc.header_raw, RULE):
        return []
    findings: list[Finding] = []
    for step_idx, step in enumerate(steps_of(job)):
        if not reachable_from_release(step.get("if")):
            continue
        uses = step.get("uses")
        if not isinstance(uses, str) or not _SETUP_SOLDR_RE.match(uses.strip()):
            continue
        with_map = step.get("with")
        if not isinstance(with_map, dict) or not _is_hardcoded_false(with_map.get("cache")):
            continue
        cache_info = _step_cache_line_and_allowed(raw_lines, loc.header_line, uses.strip())
        if cache_info.is_allowed:
            continue
        findings.append(
            Finding(
                rule=RULE,
                path=wf.path,
                line=cache_info.line or loc.header_line,
                status=Status.NEEDS_REVIEW,
                message=(
                    f"Forge-routed release job '{job_id}' (steps[{step_idx}]) unconditionally "
                    "hardcodes `cache: false` on `setup-soldr`, bypassing controlled Forge CI "
                    "node-local persistent caching (CACHE-042); controlled Forge runners are "
                    "trusted for release build caches while REL-007 still recomputes release gates"
                ),
                fix=(
                    "probe the Forge runtime (`forge_env.py probe`/`select`/`release`) and enable "
                    "node-local caching with `cache: ${{ env.FORGE_COOK == 'on' }}` (or `cache: true` "
                    "on dedicated Forge runners), keeping `soldr-mini-cache: false` where required; "
                    f"or excuse with `# ci-lint: allow {RULE} <reason>` ({POLICY})"
                ),
            )
        )
    return findings


def check_rel_012(repo_root: Path) -> list[Finding]:
    """REL-012: Forge-routed release jobs should enable trusted Forge CI caching (report-only)."""

    workflows = [wf for wf in load_workflows(repo_root) if wf.status == LoadStatus.OK]
    findings: list[Finding] = []
    for wf in _release_scope(workflows):
        raw_lines = raw_lines_of(repo_root / wf.path)
        text = "\n".join(raw_lines)
        for job_id, job in jobs_of(as_dict(wf.document)).items():
            findings.extend(_check_job(wf, text, raw_lines, job_id, job))
    return findings
