# pyright: strict
"""WF-CONC-001 (forge-ci/soldr#5391, #5468): static cross-workflow
`concurrency.group` collision detector across `.github/workflows/*.yml`.

GitHub Actions enforces concurrency groups **repository-wide** and keeps at
most one pending run per group. Sharing a concurrency group across distinct
workflows — especially when one sets `cancel-in-progress: true` or mixes
cancel semantics — silently cancels live runs with 0-line check runs (the exact
`soldr#5391` incident that cancelled 23 jobs across `ci-pre.yml` and
`cache-budget.yml`). Likewise, a `workflow_call` reusable workflow whose
concurrency group relies on `${{ github.workflow }}` inherits the caller's
workflow name and collides with the caller's own concurrency group.

Eagerly parses workflow YAML into frozen `ConcurrencyEntry` records, then runs
pure, unit-tested collision evaluation over those typed records.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from enum import Enum
from pathlib import Path

from ci_lint.finding import Finding, Status
from ci_lint.rules.test_invocations import allowed
from ci_lint.workflow_scan import ParsedYamlFile, as_dict, get_on_section, jobs_of, load_workflows
from ci_lint.yaml_io import LoadStatus, YamlValue

RULE = "WF-CONC-001"
POLICY = "docs/policy-general.md#cross-workflow-concurrency-group-collisions-wf-conc-001"

_EXPR_RE = re.compile(r"\$\{\{.*?\}\}", re.DOTALL)
_GITHUB_WORKFLOW_RE = re.compile(r"\bgithub\.workflow\b", re.IGNORECASE)
_CONCURRENCY_KEY_RE = re.compile(r"^\s*concurrency\s*:")
_GROUP_KEY_RE = re.compile(r"^\s*group\s*:")


class ConcurrencyScope(Enum):
    """Whether a concurrency block sits at workflow or job level."""

    WORKFLOW = "workflow"
    JOB = "job"


class CancelMode(Enum):
    """Parsed `cancel-in-progress` mode for a concurrency block."""

    TRUE = "true"
    FALSE = "false"
    EXPRESSION = "expression"
    UNSET = "unset"


class CollisionKind(Enum):
    """Classification of a WF-CONC-001 concurrency hazard."""

    CANCEL_CONFLICT = "cancel-conflict"
    MISMATCHED_SEMANTICS = "mismatched-semantics"
    SHARED_STATIC_GROUP = "shared-static-group"
    WORKFLOW_CALL_INHERITED_NAME = "workflow-call-inherited-name"


@dataclass(frozen=True)
class ConcurrencyEntry:
    """Eagerly parsed concurrency declaration from one workflow or job."""

    workflow_path: str
    scope: ConcurrencyScope
    job_id: str | None
    raw_group: str
    normalized_group: str
    is_static_group: bool
    cancel_mode: CancelMode
    raw_cancel: str
    has_workflow_call: bool
    uses_github_workflow_var: bool
    line: int | None
    allowed_exception: bool

    @property
    def label(self) -> str:
        if self.scope is ConcurrencyScope.JOB and self.job_id is not None:
            return f"{self.workflow_path} (job '{self.job_id}')"
        return self.workflow_path


def _normalize_group(raw: str) -> str:
    return " ".join(raw.strip().split())


def _parse_cancel_mode(value: YamlValue) -> CancelMode:
    if value is None:
        return CancelMode.UNSET
    if isinstance(value, bool):
        return CancelMode.TRUE if value else CancelMode.FALSE
    if isinstance(value, str):
        low = value.strip().lower()
        if low == "true":
            return CancelMode.TRUE
        if low == "false":
            return CancelMode.FALSE
        if "${{" in value:
            return CancelMode.EXPRESSION
    return CancelMode.EXPRESSION


def _has_workflow_call_trigger(doc: dict[str, YamlValue]) -> bool:
    return "workflow_call" in get_on_section(doc)


def _line_indent(line: str) -> int:
    return len(line) - len(line.lstrip())


@dataclass(frozen=True)
class _LineMatch:
    line: int | None
    allowed_exception: bool


def _find_top_level_concurrency(lines: list[str]) -> _LineMatch:
    for idx, raw in enumerate(lines):
        if _line_indent(raw) == 0 and _CONCURRENCY_KEY_RE.match(raw):
            is_allowed = allowed(raw, RULE)
            for sub_idx in range(idx + 1, len(lines)):
                sub = lines[sub_idx]
                stripped = sub.lstrip()
                if not stripped or stripped.startswith("#"):
                    continue
                if _line_indent(sub) == 0:
                    break
                if _GROUP_KEY_RE.match(sub):
                    return _LineMatch(line=sub_idx + 1, allowed_exception=is_allowed or allowed(sub, RULE))
            return _LineMatch(line=idx + 1, allowed_exception=is_allowed)
    return _LineMatch(line=None, allowed_exception=False)


def _find_job_concurrency(lines: list[str], job_id: str) -> _LineMatch:
    job_pattern = re.compile(rf"^(?P<q>['\"]?){re.escape(job_id)}(?P=q)\s*:")
    in_jobs = False
    job_indent: int | None = None
    for idx, raw in enumerate(lines):
        stripped = raw.lstrip()
        if not stripped or stripped.startswith("#"):
            continue
        indent = _line_indent(raw)
        if indent == 0:
            in_jobs = re.match(r"^jobs\s*:", stripped) is not None
            job_indent = None
            continue
        if not in_jobs:
            continue
        if job_indent is None:
            job_indent = indent
        if indent == job_indent and job_pattern.match(stripped):
            return _scan_job_block_concurrency(lines, idx, job_indent, allowed(raw, RULE))
    return _LineMatch(line=None, allowed_exception=False)


def _scan_job_block_concurrency(lines: list[str], start_idx: int, job_indent: int, header_allowed: bool) -> _LineMatch:
    for idx in range(start_idx + 1, len(lines)):
        raw = lines[idx]
        stripped = raw.lstrip()
        if not stripped or stripped.startswith("#"):
            continue
        indent = _line_indent(raw)
        if indent <= job_indent:
            break
        if _CONCURRENCY_KEY_RE.match(raw):
            block_allowed = header_allowed or allowed(raw, RULE)
            for sub_idx in range(idx + 1, len(lines)):
                sub = lines[sub_idx]
                sub_stripped = sub.lstrip()
                if not sub_stripped or sub_stripped.startswith("#"):
                    continue
                if _line_indent(sub) <= indent:
                    break
                if _GROUP_KEY_RE.match(sub):
                    return _LineMatch(line=sub_idx + 1, allowed_exception=block_allowed or allowed(sub, RULE))
            return _LineMatch(line=idx + 1, allowed_exception=block_allowed)
    return _LineMatch(line=None, allowed_exception=header_allowed)


def _build_entry(
    wf_path: str,
    scope: ConcurrencyScope,
    job_id: str | None,
    raw_conc: YamlValue,
    has_workflow_call: bool,
    loc: _LineMatch,
) -> ConcurrencyEntry | None:
    if isinstance(raw_conc, str):
        raw_group = raw_conc.strip()
        cancel_mode = CancelMode.UNSET
        raw_cancel = ""
    elif isinstance(raw_conc, dict):
        group_val = raw_conc.get("group")
        if not isinstance(group_val, str) or not group_val.strip():
            return None
        raw_group = group_val.strip()
        cancel_val = raw_conc.get("cancel-in-progress")
        cancel_mode = _parse_cancel_mode(cancel_val)
        raw_cancel = "" if cancel_val is None else str(cancel_val)
    else:
        return None
    if not raw_group:
        return None
    normalized = _normalize_group(raw_group)
    is_static = _EXPR_RE.search(normalized) is None
    uses_wf_var = _GITHUB_WORKFLOW_RE.search(normalized) is not None
    return ConcurrencyEntry(
        workflow_path=wf_path,
        scope=scope,
        job_id=job_id,
        raw_group=raw_group,
        normalized_group=normalized,
        is_static_group=is_static,
        cancel_mode=cancel_mode,
        raw_cancel=raw_cancel,
        has_workflow_call=has_workflow_call,
        uses_github_workflow_var=uses_wf_var,
        line=loc.line,
        allowed_exception=loc.allowed_exception,
    )


def parse_workflow_concurrency(wf: ParsedYamlFile, text: str) -> tuple[ConcurrencyEntry, ...]:
    """Eagerly parse top-level and job-level concurrency blocks from one workflow."""

    if wf.status != LoadStatus.OK or wf.document is None:
        return ()
    doc = as_dict(wf.document)
    lines = text.splitlines()
    has_wf_call = _has_workflow_call_trigger(doc)
    entries: list[ConcurrencyEntry] = []

    top_conc = doc.get("concurrency")
    if top_conc is not None:
        entry = _build_entry(
            wf.path,
            ConcurrencyScope.WORKFLOW,
            None,
            top_conc,
            has_wf_call,
            _find_top_level_concurrency(lines),
        )
        if entry is not None:
            entries.append(entry)

    for job_id, job in jobs_of(doc).items():
        job_conc = job.get("concurrency")
        if job_conc is None:
            continue
        entry = _build_entry(
            wf.path,
            ConcurrencyScope.JOB,
            job_id,
            job_conc,
            has_wf_call,
            _find_job_concurrency(lines, job_id),
        )
        if entry is not None:
            entries.append(entry)

    return tuple(entries)


def _can_cancel(mode: CancelMode) -> bool:
    return mode in (CancelMode.TRUE, CancelMode.EXPRESSION)


def _has_literal_prefix_before_workflow_var(normalized_group: str) -> bool:
    """True when a literal non-empty workflow prefix precedes `${{ github.workflow }}`."""

    match = _EXPR_RE.search(normalized_group)
    if match is None:
        return True
    prefix = normalized_group[: match.start()].strip(" -_:/")
    return bool(prefix)


def _evaluate_workflow_call_inheritance(entries: tuple[ConcurrencyEntry, ...]) -> list[Finding]:
    findings: list[Finding] = []
    for entry in entries:
        if entry.allowed_exception or not entry.has_workflow_call or not entry.uses_github_workflow_var:
            continue
        if _has_literal_prefix_before_workflow_var(entry.normalized_group):
            continue
        status = Status.VIOLATION if _can_cancel(entry.cancel_mode) else Status.NEEDS_REVIEW
        findings.append(
            Finding(
                rule=RULE,
                path=entry.workflow_path,
                line=entry.line,
                status=status,
                message=(
                    f"{CollisionKind.WORKFLOW_CALL_INHERITED_NAME.value}: reusable workflow "
                    f"'{entry.label}' uses `github.workflow` in `concurrency.group: {entry.raw_group!r}` "
                    "without a callee-specific literal prefix; `workflow_call` inherits the caller's "
                    "`github.workflow` name and collides with the caller's concurrency group"
                ),
                fix=(
                    "prefix the reusable workflow's `concurrency.group` with a unique literal workflow "
                    "slug (for example `reusable-name-${{ github.ref }}`) instead of `${{ github.workflow }}`, "
                    f"or excuse with `# ci-lint: allow {RULE} <reason>` ({POLICY})"
                ),
            )
        )
    return findings


def _classify_group_collision(group_entries: list[ConcurrencyEntry]) -> CollisionKind:
    modes = {e.cancel_mode for e in group_entries}
    if any(_can_cancel(mode) for mode in modes):
        if len(modes) > 1:
            return CollisionKind.MISMATCHED_SEMANTICS
        return CollisionKind.CANCEL_CONFLICT
    if len(modes) > 1:
        return CollisionKind.MISMATCHED_SEMANTICS
    return CollisionKind.SHARED_STATIC_GROUP


def evaluate_concurrency_collisions(entries: tuple[ConcurrencyEntry, ...]) -> tuple[Finding, ...]:
    """Pure decision logic over parsed `ConcurrencyEntry` records."""

    findings: list[Finding] = _evaluate_workflow_call_inheritance(entries)
    by_group: dict[str, list[ConcurrencyEntry]] = {}
    for entry in entries:
        if entry.allowed_exception:
            continue
        # Only cross-workflow identical groups collide; `${{ github.workflow }}`
        # resolves per-workflow for non-workflow_call callers.
        if entry.uses_github_workflow_var and not entry.has_workflow_call:
            continue
        by_group.setdefault(entry.normalized_group, []).append(entry)

    for group_name, group_entries in sorted(by_group.items()):
        distinct_workflows = sorted({e.workflow_path for e in group_entries})
        if len(distinct_workflows) < 2:
            continue
        kind = _classify_group_collision(group_entries)
        status = Status.NEEDS_REVIEW if kind is CollisionKind.SHARED_STATIC_GROUP else Status.VIOLATION
        first = group_entries[0]
        peers = ", ".join(f"{e.label} [cancel-in-progress={e.cancel_mode.value}]" for e in group_entries)
        for offender in group_entries[1:]:
            findings.append(
                Finding(
                    rule=RULE,
                    path=offender.workflow_path,
                    line=offender.line,
                    status=status,
                    message=(
                        f"{kind.value}: workflow '{offender.label}' shares `concurrency.group: {group_name!r}` "
                        f"with '{first.label}' across {len(distinct_workflows)} workflows ({peers}); "
                        "GitHub Actions enforces concurrency groups repository-wide and silently cancels "
                        "overlapping runs with 0-line check runs (forge-ci/soldr#5391)"
                    ),
                    fix=(
                        "give each independent workflow its own unique `concurrency.group` prefix, or "
                        "consolidate shared janitor ownership into one workflow; if sharing a non-cancelling "
                        f"group is intentional, add `# ci-lint: allow {RULE} <reason>` ({POLICY})"
                    ),
                )
            )
    return tuple(findings)


def check_wf_conc_001(repo_root: Path) -> list[Finding]:
    """WF-CONC-001: detect cross-workflow `concurrency.group` collisions statically."""

    entries: list[ConcurrencyEntry] = []
    for wf in load_workflows(repo_root):
        if wf.status != LoadStatus.OK or wf.document is None:
            continue
        try:
            text = (repo_root / wf.path).read_text(encoding="utf-8")
        except OSError:
            text = ""
        entries.extend(parse_workflow_concurrency(wf, text))
    return list(evaluate_concurrency_collisions(tuple(entries)))
