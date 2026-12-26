"""RUN-007: forge-ci first -- heavy jobs reach the Dell fleet through a
Signal lease, never the legacy JIT path (docs/policy-general.md).

A job whose `runs-on` names the `forge-pool` label directly (literal string,
label list, or `labels:` of a group mapping) or reads `vars.FORGE_POOL_LABELS`
directly (e.g. `fromJSON(vars.FORGE_POOL_LABELS)`) is dispatched by
gh-runner's legacy JIT path: no Signal lease, so the job's trust is
`internal`, tenant caches are read-only and no repo-cache snapshot is
attached (forge-ci/soldr#4649: Lint went from 41 s to 35-80 min). Such jobs
must take `runs-on` from an `actions/pool-select` selector output
(`fromJSON(needs.<pool>.outputs.runs-on)`) with a lease or route.

Report-only for now: findings are `needs_review`, so existing consumers are
not broken all at once. A deliberate exception is excused with a same-line
`# ci-lint: allow RUN-007 <reason>` on the job header or `runs-on:` line.
Pool-routing decision-maker jobs are RUN-006's business and are skipped.
"""

from __future__ import annotations

import re
from pathlib import Path

from ci_lint.finding import Finding, Status
from ci_lint.rules.forge_quick import _decision_maker_reason, _job_lines
from ci_lint.rules.test_invocations import allowed
from ci_lint.workflow_scan import as_dict, jobs_of, load_workflows
from ci_lint.yaml_io import LoadStatus, YamlValue

RULE = "RUN-007"
_POOL_VAR_RE = re.compile(r"vars\.FORGE_POOL_LABELS\b", re.IGNORECASE)
_POOL_LABEL_RE = re.compile(r"(?<![A-Za-z0-9_-])forge-pool(?![A-Za-z0-9_-])", re.IGNORECASE)
_SELECTOR_RE = re.compile(r"needs\.[A-Za-z0-9_-]+\.outputs", re.IGNORECASE)


def _runs_on_texts(runs_on: YamlValue) -> list[str]:
    if isinstance(runs_on, str):
        return [runs_on]
    if isinstance(runs_on, list):
        return [item for item in runs_on if isinstance(item, str)]
    if isinstance(runs_on, dict):
        out: list[str] = []
        for value in runs_on.values():
            out.extend(_runs_on_texts(value))
        return out
    return []


def legacy_jit_reason(runs_on: YamlValue) -> str | None:
    """Why `runs-on` is a direct (lease-less) forge-pool route, or None."""

    texts = _runs_on_texts(runs_on)
    if any(_SELECTOR_RE.search(t) for t in texts):
        return None
    if any(_POOL_VAR_RE.search(t) for t in texts):
        return "reads vars.FORGE_POOL_LABELS directly"
    if any(_POOL_LABEL_RE.search(t) for t in texts):
        return "names the forge-pool label directly"
    return None


def _check_job(wf_path: str, text: str, job_id: str, job: dict[str, YamlValue]) -> Finding | None:
    if "uses" in job or _decision_maker_reason(job, job_id) is not None:
        return None
    runs_on = job.get("runs-on")
    reason = legacy_jit_reason(runs_on)
    if reason is None:
        return None
    loc = _job_lines(text, job_id)
    if allowed(loc.header_raw, RULE) or allowed(loc.runs_on_raw, RULE):
        return None
    return Finding(
        rule=RULE,
        path=wf_path,
        line=loc.runs_on_line or loc.header_line,
        status=Status.NEEDS_REVIEW,
        message=(
            f"job '{job_id}' `runs-on: {runs_on!r}` {reason}: gh-runner's legacy JIT path "
            "(no Signal lease: trust `internal`, read-only tenant caches, no repo-cache snapshot)"
        ),
        fix=(
            f"add a pool job running `forge-ci/ci.yml/actions/pool-select` with a lease or route "
            f"(`lease-job: {job_id}`) and set `runs-on: ${{{{ fromJSON(needs.<pool>.outputs.runs-on) }}}}`; "
            f"or excuse a deliberate exception with `# ci-lint: allow {RULE} <reason>`"
        ),
    )


def check_run_007(repo_root: Path) -> list[Finding]:
    """RUN-007: heavy jobs route to forge-pool through a pool-select lease."""

    findings: list[Finding] = []
    for wf in load_workflows(repo_root):
        if wf.status != LoadStatus.OK:
            continue
        try:
            text = (repo_root / wf.path).read_text(encoding="utf-8")
        except OSError:
            text = ""
        for job_id, job in jobs_of(as_dict(wf.document)).items():
            finding = _check_job(wf.path, text, job_id, job)
            if finding is not None:
                findings.append(finding)
    return findings
