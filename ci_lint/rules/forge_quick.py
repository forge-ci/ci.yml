# pyright: strict
"""RUN-004 and RUN-006: the `forge-quick` runner class policy.

RUN-004: a job that can run on the `forge-quick` runner class is small,
pinned, container-free and behind the kill switch.

RUN-006: the converse of RUN-004 — any workflow job that acts as a
pool-routing or fast merge-queue administrative decision-maker (invoking
`forge-ci/ci.yml/actions/pool-select`, probing `fleet_route.py` or
`signal.forge-ci.com/v1/pool`, or running `cancel_superseded`) MUST route
through the `vars.FORGE_QUICK_LABELS` kill switch rather than hardcoding
hosted `ubuntu-*` runners or burning heavy `FORGE_POOL_LABELS` Dell slots.

`forge-quick` is a dense pool of ephemeral self-hosted Linux runners for
short administrative jobs (pool-select routing, lease calls,
cancel-superseded, labelers, status probes), so they never wait in an
organization's hosted-runner queue. The image (forge-ci/soldrix
`image/quick/`) enforces a wall-clock budget, a memory budget and a
pre-seeded action cache at run time; this rule is the static half.

A job "can resolve to forge-quick" when its `runs-on` names the label
`forge-quick` (literal, list, `labels:` of a group mapping, or a matrix value
it reads) or reads `vars.FORGE_QUICK_LABELS`. Such a job is a violation
unless all of these hold:

1. `timeout-minutes` is a literal number <= 5;
2. every step `uses:` is in the shared allowlist at exactly its pinned sha
   (`ci_lint/data/forge_quick_allowlist.toml`, a byte-identical copy of
   soldrix `image/quick/allowlist.toml`, which seeds the runner's action
   cache from the same list);
3. no `container:` and no `services:`;
4. `runs-on` goes through the kill switch: one expression that tests
   `vars.FORGE_QUICK_LABELS != ''`, selects `fromJSON(vars.FORGE_QUICK_LABELS)`
   and falls back to a GitHub-hosted Ubuntu label, e.g.
   `${{ vars.FORGE_QUICK_LABELS != '' && fromJSON(vars.FORGE_QUICK_LABELS) || 'ubuntu-latest' }}`.
   Unsetting the variable sends every such job back to hosted runners.

A job whose `runs-on` reads another job's outputs (`needs.<j>.outputs.*`)
while that job computes them from the forge-quick label or variable is
`needs_review`: the selected labels are not statically known, so the kill
switch cannot be verified.
"""

from __future__ import annotations

import json
import re
import tomllib
from dataclasses import dataclass
from functools import cache
from pathlib import Path

from ci_lint.finding import Finding, Status
from ci_lint.rules.test_invocations import allowed
from ci_lint.toml_cursor import TomlValue
from ci_lint.workflow_scan import as_dict, jobs_of, load_workflows, steps_of
from ci_lint.yaml_io import LoadStatus, YamlValue

RULE = "RUN-004"
RULE_006 = "RUN-006"
LABEL = "forge-quick"
VAR = "FORGE_QUICK_LABELS"
# The image's own wall clock (soldrix image/quick, FORGE_QUICK_BUDGET_S=300). Raise both together (#686).
MAX_TIMEOUT_MINUTES = 5
ALLOWLIST_PATH = Path(__file__).resolve().parent.parent / "data" / "forge_quick_allowlist.toml"

_SHA_RE = re.compile(r"^[0-9a-f]{40}$")
_NEEDS_RE = re.compile(r"needs\.([A-Za-z0-9_-]+)\.outputs")
_HOSTED_FALLBACK_RE = re.compile(r"\|\|\s*'(ubuntu-[A-Za-z0-9.-]+)'\s*\}\}\s*$")
_VAR_SET_RE = re.compile(r"vars\.FORGE_QUICK_LABELS\s*!=\s*''", re.IGNORECASE)
_VAR_FROMJSON_RE = re.compile(r"fromJSON\(\s*vars\.FORGE_QUICK_LABELS\s*\)", re.IGNORECASE)
_KILL_SWITCH_EXAMPLE = "${{ vars.FORGE_QUICK_LABELS != '' && fromJSON(vars.FORGE_QUICK_LABELS) || 'ubuntu-latest' }}"
_RUN_006_KILL_SWITCH = (
    "${{ vars.FORGE_QUICK_LABELS != '' && "
    "((!github.base_ref && !github.event.pull_request) || "
    "github.event.pull_request.head.repo.full_name == github.repository) "
    "&& fromJSON(vars.FORGE_QUICK_LABELS) || 'ubuntu-24.04' }}"
)
_POOL_SELECT_ACTION = "forge-ci/ci.yml/actions/pool-select"
_SIGNAL_PROBE_RE = re.compile(r"\bfleet_route\.py\b|signal\.forge-ci\.com/v1/pool", re.IGNORECASE)
_CANCEL_SUPERSEDED_RE = re.compile(r"cancel_superseded", re.IGNORECASE)
_SUMMARY_SCRIPT_RE = re.compile(
    r"\b(?:ci_summary\.py|ci_full_coverage\.py|ci_mode\.py|ci_plan\.py|"
    r"cache_budget_plan\.py|release_plan\.py|release_detect\.py|"
    r"release_full_ci_gate\.py|release_promotion_gate\.py|release_completeness\.py)\b"
    r"|\bci[-_]lint\s+(?:gate|local-gate\s+verify)\b"
    r"|\bgh\s+run\s+cancel\b",
    re.IGNORECASE,
)
_NEEDS_AGGREGATE_RE = re.compile(r"\btoJSON\(\s*needs\s*\)|needs\.\*\.result", re.IGNORECASE)
_SUMMARY_JOB_HINT_RE = re.compile(
    r"(?:^|[-_ ])(?:ci[-_ ]?summary|ci[-_ ]?ok|ci[-_ ]?gate|full[-_ ]?coverage|summary|"
    r"full[-_ ]?ci[-_ ]?gate|pre[-_ ]?(?:smoke|publish)[-_ ]?gate|"
    r"post[-_ ]?(?:github|verify|pypi|publish)[-_ ]?gate|release[-_ ]?completeness)(?:$|[-_ ])",
    re.IGNORECASE,
)
_HEAVY_WORK_RE = re.compile(
    r"\b(?:cargo\s+(?:build|test|check|clippy|nextest|doc|bench|install)|"
    r"soldr\s+(?:build|test|ci-test|lint|cook|wheel|cargo)|"
    r"rustc\b|pytest\b|maturin\b|docker\b|podman\b|cmake\b|ninja\b|make\b|"
    r"npm\s+(?:publish|pack|test|run\s+build)|twine\b|gh\s+release\s+(?:create|upload))\b",
    re.IGNORECASE,
)
_HEAVY_ACTION_PREFIXES: tuple[str, ...] = (
    "zackees/setup-soldr",
    "forge-ci/setup-soldr",
    "forge-ci/ci.yml/actions/npm-publish",
    "actions/upload-artifact",
    "actions/download-artifact",
    "actions/cache",
    "dtolnay/rust-toolchain",
    "pypa/gh-action-pypi-publish",
)
_QUICK_OUTPUT_KEYS: frozenset[str] = frozenset(
    {
        "quick-runs-on",
        "quick_runs_on",
        "forge-quick",
        "forge_quick",
        "quick-labels",
        "quick_labels",
        "forge-quick-labels",
        "forge_quick_labels",
    }
)
_NEEDS_OUTPUT_KEY_RE = re.compile(r"needs\.([A-Za-z0-9_-]+)\.outputs\.([A-Za-z0-9_-]+)")
_POOL_OUTPUT_OR_VAR_RE = re.compile(
    r"vars\.FORGE_POOL_LABELS|needs\.[A-Za-z0-9_-]+\.outputs\.runs[-_]on\b|\bforge-pool\b",
    re.IGNORECASE,
)
_SHELL_COMMENT_RE = re.compile(r"(^|\s)#.*$")


@dataclass(frozen=True)
class AllowedAction:
    repo: str
    path: str
    sha: str
    version: str

    @property
    def uses(self) -> str:
        sub = f"/{self.path}" if self.path else ""
        return f"{self.repo}{sub}@{self.sha}"


@dataclass(frozen=True)
class Allowlist:
    actions: tuple[AllowedAction, ...]

    def allows(self, uses: str) -> bool:
        name, _, ref = uses.strip().partition("@")
        return any(name.lower() == a.uses.partition("@")[0].lower() and ref == a.sha for a in self.actions)

    def pinned_for(self, uses: str) -> str | None:
        """The pin to suggest: the last entry for this action (newer pins are appended)."""
        name = uses.strip().partition("@")[0].lower()
        for action in reversed(self.actions):
            if action.uses.partition("@")[0].lower() == name:
                return action.uses
        return None


def parse_allowlist(text: str) -> Allowlist:
    """Parse allowlist TOML (schema 1); raise ValueError on any malformed entry."""

    doc: dict[str, TomlValue] = tomllib.loads(text)
    if doc.get("schema") != 1:
        raise ValueError("forge-quick allowlist: schema must be 1")
    entries = doc.get("action")
    if not isinstance(entries, list) or not entries:
        raise ValueError("forge-quick allowlist: no [[action]] entries")
    actions: list[AllowedAction] = []
    for raw in entries:
        if not isinstance(raw, dict):
            raise ValueError("forge-quick allowlist: [[action]] must be a table")
        action = AllowedAction(
            repo=str(raw.get("repo", "")),
            path=str(raw.get("path", "")).strip("/"),
            sha=str(raw.get("sha", "")),
            version=str(raw.get("version", "")),
        )
        if action.repo.count("/") != 1 or not _SHA_RE.match(action.sha):
            raise ValueError(f"forge-quick allowlist: bad entry {action.repo!r} @ {action.sha!r}")
        actions.append(action)
    return Allowlist(tuple(actions))


@cache
def load_allowlist(path: Path = ALLOWLIST_PATH) -> Allowlist:
    return parse_allowlist(path.read_text(encoding="utf-8"))


@dataclass(frozen=True)
class Reach:
    direct: bool
    why: str
    via_needs: tuple[str, ...]


def _flat(value: YamlValue) -> str:
    return value if isinstance(value, str) else json.dumps(value, sort_keys=True)


def _names_quick(text: str) -> bool:
    low = text.lower()
    return LABEL in low or VAR.lower() in low


def _reach(job: dict[str, YamlValue], quick_producers: frozenset[str]) -> Reach:
    runs_on = job.get("runs-on")
    if runs_on is None:
        return Reach(False, "", ())
    text = _flat(runs_on)
    if VAR.lower() in text.lower():
        return Reach(True, f"runs-on reads vars.{VAR}", ())
    if LABEL in text.lower():
        return Reach(True, f"runs-on names '{LABEL}'", ())
    if "matrix." in text and _names_quick(_flat(as_dict(job.get("strategy")).get("matrix"))):
        return Reach(True, f"runs-on reads a matrix value that names '{LABEL}'", ())
    return Reach(False, "", tuple(dep for dep in _NEEDS_RE.findall(text) if dep in quick_producers))


def _quick_producers(doc: YamlValue) -> frozenset[str]:
    """Jobs whose body, apart from their own runs-on, names the forge-quick
    label or variable: their outputs may carry forge-quick labels."""

    out: set[str] = set()
    for job_id, job in jobs_of(as_dict(doc)).items():
        if _names_quick(_flat({k: v for k, v in job.items() if k != "runs-on"})):
            out.add(job_id)
    return frozenset(out)


def _private_route_ok(runs_on: YamlValue) -> bool:
    """RUN-008: a private repository has no hosted fallback to switch to, so
    a self-hosted forge-quick route (literal or through the variable) passes."""

    text = _flat(runs_on)
    return _names_quick(text) and not _HOSTED_FALLBACK_RE.search(text) and "ubuntu-latest" not in text.lower()


def _kill_switch_ok(runs_on: YamlValue, private: bool = False) -> bool:
    if private:
        return _private_route_ok(runs_on)
    if not isinstance(runs_on, str):
        return False
    expr = runs_on.strip()
    if not (expr.startswith("${{") and expr.endswith("}}")):
        return False
    if not (_VAR_SET_RE.search(expr) and _VAR_FROMJSON_RE.search(expr) and _HOSTED_FALLBACK_RE.search(expr)):
        return False
    # No hard-wired forge-quick or self-hosted label beside the variable:
    # unsetting it must leave only the hosted fallback. Other literals (event
    # names in a trusted-event guard, '') are fine.
    literals = [lit.lower() for lit in re.findall(r"'([^']*)'", expr)]
    return not any(LABEL in lit or lit == "self-hosted" for lit in literals)


def _timeout_ok(value: YamlValue) -> bool:
    return isinstance(value, (int, float)) and not isinstance(value, bool) and 0 < value <= MAX_TIMEOUT_MINUTES


def _job_line(text: str, job_id: str) -> int | None:
    match = re.search(rf"^\s+{re.escape(job_id)}\s*:", text, re.MULTILINE)
    return text.count("\n", 0, match.start()) + 1 if match else None


@dataclass(frozen=True)
class JobContext:
    path: str
    job_id: str
    line: int | None
    why: str


def _finding(ctx: JobContext, problem: str, fix: str) -> Finding:
    return Finding(
        rule=RULE,
        path=ctx.path,
        line=ctx.line,
        message=f"job '{ctx.job_id}' can run on forge-quick ({ctx.why}) but {problem}",
        fix=fix,
    )


def _uses_findings(ctx: JobContext, job: dict[str, YamlValue], allowlist: Allowlist) -> list[Finding]:
    findings: list[Finding] = []
    for step in steps_of(job):
        uses = step.get("uses")
        if not isinstance(uses, str) or allowlist.allows(uses):
            continue
        pinned = allowlist.pinned_for(uses)
        if pinned is not None:
            fix = f"pin it to the allowlisted sha: `uses: {pinned}`"
        else:
            fix = (
                "use only allowlisted actions on forge-quick ("
                + ", ".join(a.uses.partition("@")[0] for a in allowlist.actions)
                + "); anything else runs on a hosted or forge-pool runner"
            )
        findings.append(
            _finding(ctx, f"step `uses: {uses.strip()}` is not in the forge-quick allowlist at its pinned sha", fix)
        )
    return findings


def _indirect_quick_route_ok(runs_on: YamlValue, quick_producers: frozenset[str], private: bool = False) -> bool:
    """True when `runs-on` routes via an approved `needs.<producer>.outputs.quick-*`
    output from a job that computes quick labels from `FORGE_QUICK_LABELS`, without
    falling back to heavy `forge-pool` labels (forge-ci/ci.yml#724)."""

    if not isinstance(runs_on, str):
        return False
    expr = runs_on.strip()
    if not (expr.startswith("${{") and expr.endswith("}}")):
        return False
    if _POOL_OUTPUT_OR_VAR_RE.search(expr):
        return False
    refs = _NEEDS_OUTPUT_KEY_RE.findall(expr)
    has_quick_ref = any(dep in quick_producers and key.lower() in _QUICK_OUTPUT_KEYS for dep, key in refs)
    if not has_quick_ref:
        return False
    has_hosted_fallback = bool(_HOSTED_FALLBACK_RE.search(expr) or re.search(r"""'"ubuntu-[A-Za-z0-9.-]+"'""", expr))
    if private:
        return not has_hosted_fallback and "ubuntu-latest" not in expr.lower()
    return has_hosted_fallback


def _quick_route_ok(runs_on: YamlValue, quick_producers: frozenset[str], private: bool = False) -> bool:
    return _kill_switch_ok(runs_on, private) or _indirect_quick_route_ok(runs_on, quick_producers, private)


def _job_findings(
    ctx: JobContext,
    job: dict[str, YamlValue],
    allowlist: Allowlist,
    private: bool,
    *,
    quick_producers: frozenset[str] = frozenset(),
) -> list[Finding]:
    findings: list[Finding] = []
    if not _timeout_ok(job.get("timeout-minutes")):
        findings.append(
            _finding(
                ctx,
                f"`timeout-minutes` is {job.get('timeout-minutes')!r}, not a number <= {MAX_TIMEOUT_MINUTES}",
                f"set `timeout-minutes: {MAX_TIMEOUT_MINUTES}` (or less); longer work belongs on a hosted or forge-pool runner",
            )
        )
    findings.extend(_uses_findings(ctx, job, allowlist))
    for key in ("container", "services"):
        if key in job:
            findings.append(
                _finding(
                    ctx,
                    f"it declares `{key}:`",
                    f"drop `{key}:`; forge-quick runners have no docker, so container work runs elsewhere",
                )
            )
    if not _quick_route_ok(job.get("runs-on"), quick_producers, private):
        findings.append(
            _finding(
                ctx,
                "its `runs-on` does not go through the kill switch",
                f"use `runs-on: [self-hosted, {LABEL}]` (private repositories never use hosted runners, RUN-008)"
                if private
                else f"use `runs-on: {_KILL_SWITCH_EXAMPLE}`: an unset vars.{VAR} sends the job to hosted runners",
            )
        )
    return findings


def check_run_004(repo_root: Path, allowlist: Allowlist | None = None, *, private: bool = False) -> list[Finding]:
    allowed = load_allowlist() if allowlist is None else allowlist
    findings: list[Finding] = []
    for wf in load_workflows(repo_root):
        if wf.status != LoadStatus.OK:
            continue
        try:
            text = (repo_root / wf.path).read_text(encoding="utf-8")
        except OSError:
            text = ""
        producers = _quick_producers(wf.document)
        for job_id, job in jobs_of(as_dict(wf.document)).items():
            reach = _reach(job, producers)
            ctx = JobContext(wf.path, job_id, _job_line(text, job_id), reach.why)
            if reach.direct:
                findings.extend(_job_findings(ctx, job, allowed, private, quick_producers=producers))
            elif _indirect_quick_route_ok(job.get("runs-on"), producers, private):
                ind_ctx = JobContext(
                    wf.path,
                    job_id,
                    ctx.line,
                    f"runs-on consumes quick-runs-on from needs.{'/'.join(reach.via_needs)}",
                )
                findings.extend(_job_findings(ind_ctx, job, allowed, private, quick_producers=producers))
            elif reach.via_needs:
                findings.append(
                    Finding(
                        rule=RULE,
                        path=wf.path,
                        line=ctx.line,
                        status=Status.NEEDS_REVIEW,
                        message=f"job '{job_id}' takes runs-on from needs.{'/'.join(reach.via_needs)} outputs that are "
                        f"computed from the forge-quick label or vars.{VAR}; RUN-004 cannot verify its limits statically",
                        fix=f"if the job may land on forge-quick, give it `runs-on: {_KILL_SWITCH_EXAMPLE}` and the "
                        "forge-quick limits; otherwise compute its labels from a non-forge-quick variable",
                    )
                )
    return findings


@dataclass(frozen=True)
class _JobLines:
    header_line: int | None
    header_raw: str
    runs_on_line: int | None
    runs_on_raw: str


def _line_indent(line: str) -> int:
    return len(line) - len(line.lstrip())


def _find_job_header(lines: list[str], job_id: str) -> int | None:
    pattern = re.compile(rf"^(?P<q>['\"]?){re.escape(job_id)}(?P=q)\s*:")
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
        if indent == job_indent and pattern.match(stripped):
            return idx
    return None


def _find_runs_on(lines: list[str], header_idx: int) -> int | None:
    job_indent = _line_indent(lines[header_idx])
    prop_indent: int | None = None
    for idx in range(header_idx + 1, len(lines)):
        raw = lines[idx]
        stripped = raw.lstrip()
        if not stripped or stripped.startswith("#"):
            continue
        indent = _line_indent(raw)
        if indent <= job_indent:
            break
        if prop_indent is None:
            prop_indent = indent
        if indent == prop_indent and re.match(r"^runs-on\s*:", stripped):
            return idx
    return None


def _job_lines(text: str, job_id: str) -> _JobLines:
    lines = text.splitlines()
    header_idx = _find_job_header(lines, job_id)
    if header_idx is None:
        return _JobLines(None, "", None, "")
    runs_on_idx = _find_runs_on(lines, header_idx)
    return _JobLines(
        header_line=header_idx + 1,
        header_raw=lines[header_idx],
        runs_on_line=runs_on_idx + 1 if runs_on_idx is not None else None,
        runs_on_raw=lines[runs_on_idx] if runs_on_idx is not None else "",
    )


def _needs_count(job: dict[str, YamlValue]) -> int:
    needs = job.get("needs")
    if isinstance(needs, str):
        return 1
    if isinstance(needs, list):
        return len(needs)
    return 0


def _strip_shell_comments(run: str) -> str:
    return "\n".join(_SHELL_COMMENT_RE.sub("", line) for line in run.splitlines())


def _is_heavy_work_job(job: dict[str, YamlValue]) -> bool:
    """True when a job runs builds, test suites, containers, or heavy artifact/publish work."""
    if "container" in job or "services" in job:
        return True
    for step in steps_of(job):
        uses = step.get("uses")
        if isinstance(uses, str):
            action = uses.strip().partition("@")[0].lower()
            if any(action.startswith(prefix) for prefix in _HEAVY_ACTION_PREFIXES):
                return True
        run = step.get("run")
        if isinstance(run, str) and _HEAVY_WORK_RE.search(_strip_shell_comments(run)):
            return True
    return False


def _step_decision_reason(step: dict[str, YamlValue], *, allow_summary: bool) -> str | None:
    uses = step.get("uses")
    if isinstance(uses, str) and uses.strip().partition("@")[0].lower() == _POOL_SELECT_ACTION:
        return "invokes forge-ci/ci.yml/actions/pool-select"
    run = step.get("run")
    if not isinstance(run, str):
        return None
    code = _strip_shell_comments(run)
    if _SIGNAL_PROBE_RE.search(code):
        return "probes Signal fleet routing (fleet_route.py / signal.forge-ci.com/v1/pool)"
    if _CANCEL_SUPERSEDED_RE.search(code):
        return "runs cancel-superseded merge-queue cleanup"
    if allow_summary and _SUMMARY_SCRIPT_RE.search(code):
        return "runs lightweight CI summary / decision / cancellation script"
    return None


def _is_summary_aggregator_job(job_id: str, job: dict[str, YamlValue]) -> bool:
    if _needs_count(job) < 2:
        return False
    blob = _flat({k: v for k, v in job.items() if k in ("if", "env", "steps")})
    if _NEEDS_AGGREGATE_RE.search(blob):
        return True
    name = str(job.get("name", ""))
    return bool(_SUMMARY_JOB_HINT_RE.search(job_id) or _SUMMARY_JOB_HINT_RE.search(name))


def _decision_maker_reason(job: dict[str, YamlValue], job_id: str = "") -> str | None:
    if "uses" in job:
        return None
    heavy = _is_heavy_work_job(job)
    for step in steps_of(job):
        reason = _step_decision_reason(step, allow_summary=not heavy)
        if reason is not None:
            return reason
    if not heavy and _is_summary_aggregator_job(job_id, job):
        return "aggregates required CI check results across multiple upstream jobs"
    return None


def _check_run_006_job(
    wf_path: str,
    text: str,
    job_id: str,
    job: dict[str, YamlValue],
    quick_producers: frozenset[str],
    private: bool,
) -> Finding | None:
    reason = _decision_maker_reason(job, job_id)
    if reason is None or _quick_route_ok(job.get("runs-on"), quick_producers, private):
        return None
    loc = _job_lines(text, job_id)
    if allowed(loc.header_raw, RULE_006) or allowed(loc.runs_on_raw, RULE_006):
        return None
    runs_on = job.get("runs-on")
    return Finding(
        rule=RULE_006,
        path=wf_path,
        line=loc.runs_on_line or loc.header_line,
        status=Status.VIOLATION,
        message=(
            f"decision-maker job '{job_id}' ({reason}) has `runs-on: {runs_on!r}` instead of "
            f"the `vars.{VAR}` forge-quick kill switch or an approved `quick-runs-on` route"
        ),
        fix=(
            f"route '{job_id}' through `forge-quick` with `runs-on: {_RUN_006_KILL_SWITCH}` "
            "(or `needs.route.outputs.quick-runs-on` backed by `FORGE_QUICK_LABELS`), "
            f"`timeout-minutes: {MAX_TIMEOUT_MINUTES}`, and allowlisted action SHAs from "
            "`ci_lint/data/forge_quick_allowlist.toml` (or excuse a deliberate exception with a "
            f"same-line `# ci-lint: allow {RULE_006} <reason>` on the job header or `runs-on:` line)"
        ),
    )


def check_run_006(repo_root: Path, *, private: bool = False) -> list[Finding]:
    """RUN-006: pool-routing, fast merge-queue administrative decision-maker,
    and lightweight required CI summary/aggregator jobs must route through
    `forge-quick` (`vars.FORGE_QUICK_LABELS` or approved `quick-runs-on`)."""

    findings: list[Finding] = []
    for wf in load_workflows(repo_root):
        if wf.status != LoadStatus.OK:
            continue
        try:
            text = (repo_root / wf.path).read_text(encoding="utf-8")
        except OSError:
            text = ""
        producers = _quick_producers(wf.document)
        for job_id, job in jobs_of(as_dict(wf.document)).items():
            finding = _check_run_006_job(wf.path, text, job_id, job, producers, private)
            if finding is not None:
                findings.append(finding)
    return findings
