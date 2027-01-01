"""Hosted consumers share immutable-base trust and per-job attestation decisions."""

import re
from dataclasses import dataclass, replace
from pathlib import Path

from ci_lint.attestations import Definition, JobDecision, LaneMaxAge, decide_jobs, definition_problems
from ci_lint.attestations import load_definition as load_attestation_definition
from ci_lint.attestations import verify_commit as verify_attestations
from ci_lint.author_access import author_id, resolve_write_access
from ci_lint.cargo_messages import JsonValue
from ci_lint.gate_trust import TRUSTED_ASSOCIATIONS, TrustInput, decide
from ci_lint.github_api import FetchStatusFn
from ci_lint.local_gate import VERIFY_TOKEN, load_gate_config_at
from ci_lint.merge_queue_trust import decide_merge_group, merge_group_event
from ci_lint.proof_v3 import BaseAnchor, ExternalPrReceipt
from ci_lint.rules.contract import extract_bracket_tokens
from ci_lint.runtime.gate import QueueReuse
from ci_lint.workflow_replay_maintenance import non_attestable_jobs
from ci_lint.workflow_scan import jobs_of, load_workflows_at, steps_of


@dataclass(frozen=True)
class _BaseSkipPolicy:
    definition: Definition | None
    skip_jobs: tuple[str, ...]
    lane_ages: tuple[LaneMaxAge, ...]


def _resolve_skip_policy(repo: Path, base_sha: str) -> _BaseSkipPolicy | None:
    loaded_gate = load_gate_config_at(repo, base_sha)
    if loaded_gate.findings:
        return None
    base = loaded_gate.config
    if base is not None and base.trust is not None:
        lanes = tuple(lane.id for lane in base.lanes)
        loaded = load_attestation_definition(repo, rev=base_sha, lanes=lanes)
        definition = loaded.definition if loaded is not None else None
        ages = (
            *(definition.lane_max_ages if definition is not None else ()),
            *(LaneMaxAge(lane.id, lane.max_age_hours) for lane in base.lanes),
        )
        return _BaseSkipPolicy(definition=definition, skip_jobs=base.trust.skip, lane_ages=ages)
    loaded = load_attestation_definition(repo, rev=base_sha, lanes=None)
    if loaded is None or loaded.definition is None or loaded.findings or not loaded.definition.all_skip_jobs():
        return None
    definition = loaded.definition
    return _BaseSkipPolicy(
        definition=definition,
        skip_jobs=definition.all_skip_jobs(),
        lane_ages=definition.lane_max_ages,
    )


def job_decisions(repo: Path, inp: TrustInput, head_trusted: bool) -> tuple[JobDecision, ...]:
    """GATE-010: per skippable job (from [gate.trust].skip or standalone
    ci-attestations.yml jobs/surfaces), from the BASE commit's declarations and
    the head's Ci-Attestation / Ci-Proof v3 records."""

    if not inp.base_sha:
        return ()
    policy = _resolve_skip_policy(repo, inp.base_sha)
    if policy is None:
        return ()
    if definition_problems(repo, inp.base_sha):
        return tuple(JobDecision(job, False, "ci-attestations.yml on the base is invalid") for job in policy.skip_jobs)
    ages = {entry.lane: entry.max_age_hours for entry in policy.lane_ages}
    is_fork = bool(inp.head_repo and inp.base_repo and inp.head_repo != inp.base_repo)
    allow_stamp = not is_fork and (inp.author_association or "") in TRUSTED_ASSOCIATIONS
    commit = (
        verify_attestations(
            repo,
            inp.head_sha,
            policy.definition,
            max_age_hours=ages,
            base_sha=inp.base_sha,
            allow_stamp=allow_stamp,
            expected_scope=inp.base_repo,
            base_anchor=inp.base_anchor,
            external_receipts=inp.external_receipts,
        )
        if policy.definition is not None
        else None
    )
    decisions = decide_jobs(policy.definition, policy.skip_jobs, head_trusted=head_trusted, commit=commit)
    if not any(item.skip for item in decisions):
        return decisions
    target_workflows = frozenset(item.job.split(":", 1)[0] for item in decisions if ":" in item.job)
    try:
        remote = non_attestable_jobs(load_workflows_at(repo, inp.base_sha, only_workflows=target_workflows))
    except (OSError, ValueError):
        return tuple(JobDecision(item.job, False, "base workflow provenance unavailable") for item in decisions)
    return tuple(
        JobDecision(item.job, False, "remote-only work remains required on GitHub") if item.job in remote else item
        for item in decisions
    )


def trust_input(payload: dict[str, JsonValue], event: str, sha: str) -> TrustInput:
    pr = payload.get("pull_request")
    pr = pr if isinstance(pr, dict) else {}

    def text(obj: JsonValue, *keys: str) -> str | None:
        for key in keys:
            obj = obj.get(key) if isinstance(obj, dict) else None
        return obj if isinstance(obj, str) else None

    raw_labels = pr.get("labels")
    title = pr.get("title")
    labels = tuple(
        str(label["name"])
        for label in (raw_labels if isinstance(raw_labels, list) else [])
        if isinstance(label, dict) and isinstance(label.get("name"), str)
    )
    return TrustInput(
        event=event,
        head_sha=sha,
        base_sha=text(pr, "base", "sha"),
        author_association=text(pr, "author_association"),
        head_repo=text(pr, "head", "repo", "full_name"),
        base_repo=text(pr, "base", "repo", "full_name"),
        labels=labels,
        title_tags=tuple(extract_bracket_tokens(title)) if isinstance(title, str) else (),
        author_login=text(pr, "user", "login"),
        author_id=author_id(pr),
        author_type=text(pr, "user", "type"),
    )


def _standalone_verify_job(repo: Path, workflow: str, base_sha: str) -> str | None:
    loaded = load_attestation_definition(repo, rev=base_sha, lanes=None)
    if loaded is None or loaded.definition is None or loaded.findings:
        return None
    if not any(job.startswith(workflow + ":") for job in loaded.definition.all_skip_jobs()):
        return None
    try:
        workflows = load_workflows_at(repo, base_sha, only_workflows=frozenset({workflow}))
    except (OSError, ValueError):
        return None
    target = f".github/workflows/{workflow}"
    doc = next((wf.document for wf in workflows if wf.path == target and isinstance(wf.document, dict)), None)
    if doc is None:
        return None
    verifiers = [
        job_id
        for job_id, job in jobs_of(doc).items()
        if any(isinstance(step.get("run"), str) and VERIFY_TOKEN in str(step.get("run")) for step in steps_of(job))
    ]
    return verifiers[0] if len(verifiers) == 1 else None


def _verifier_outputs(
    repo: Path, workflow: str, base_sha: str, needs: dict[str, JsonValue]
) -> dict[str, JsonValue] | None:
    loaded = load_gate_config_at(repo, base_sha)
    if loaded.findings:
        return None
    base = loaded.config
    if base is not None and base.verify is not None:
        if base.verify.workflow != workflow:
            return None
        verify_job: str | None = base.verify.job
    else:
        verify_job = _standalone_verify_job(repo, workflow, base_sha)
    if verify_job is None:
        return None
    verifier = needs.get(verify_job)
    if not isinstance(verifier, dict) or verifier.get("result") != "success":
        return None
    outputs = verifier.get("outputs")
    return outputs if isinstance(outputs, dict) else None


def verified_jobs(
    repo: Path,
    workflow: str,
    payload: dict[str, JsonValue],
    *,
    event: str,
    needs: dict[str, JsonValue],
    local_replay: bool = False,
    external_receipts: tuple[ExternalPrReceipt, ...] = (),
    base_anchor: BaseAnchor | None = None,
) -> tuple[JobDecision, ...]:
    """Re-decide the actual head; verifier outputs alone never authorize a skip."""
    if local_replay or event != "pull_request" or re.fullmatch(r"[A-Za-z0-9_.-]+\.ya?ml", workflow) is None:
        return ()
    pr = payload.get("pull_request")
    head = pr.get("head") if isinstance(pr, dict) else None
    sha = head.get("sha") if isinstance(head, dict) else None
    if not isinstance(sha, str):
        return ()
    inp = replace(
        trust_input(payload, event, sha),
        external_receipts=external_receipts,
        base_anchor=base_anchor,
    )
    inp = resolve_write_access(inp)
    if not inp.base_sha:
        return ()
    outputs = _verifier_outputs(repo, workflow, inp.base_sha, needs)
    if outputs is None:
        return ()
    decision = decide(repo, inp)
    return tuple(
        replace(item, job=item.job.split(":", 1)[1])
        for item in job_decisions(repo, inp, decision.trusted)
        if item.skip
        and item.job.startswith(workflow + ":")
        and outputs.get("skip_" + item.job.split(":", 1)[1]) == "true"
    )


def verified_merge_group_jobs(
    repo: Path,
    workflow: str,
    payload: dict[str, JsonValue],
    *,
    event: str,
    needs: dict[str, JsonValue],
    fetch: FetchStatusFn | None,
    token: str,
    repo_slug: str | None = None,
    local_replay: bool = False,
    external_receipts: tuple[ExternalPrReceipt, ...] = (),
    base_anchor: BaseAnchor | None = None,
) -> QueueReuse | None:
    """#419 clause 5: re-derive the merge-queue trust decision in the aggregator.

    `None` off the queue path (any event but `merge_group` -- push never
    reuses here -- local replay, or a bad workflow name). Otherwise the
    decision is recomputed GET-only from scratch: the verifier job's
    `skip_<job>` outputs only narrow it, never authorize a skip. An
    unreadable API (or no token) is `unverifiable`; every other refusal is
    an empty skip set, so a skipped required job is the TEST-001 failure."""

    if local_replay or event != "merge_group" or re.fullmatch(r"[A-Za-z0-9_.-]+\.ya?ml", workflow) is None:
        return None
    group_event = merge_group_event(payload, repo_slug)
    if group_event is None:
        return QueueReuse((), unverifiable="the merge_group payload lacks head_ref/head_sha/base_sha")
    outputs = _verifier_outputs(repo, workflow, group_event.base_sha, needs)
    if outputs is None:
        return QueueReuse(())
    if fetch is None or not token:
        return QueueReuse((), unverifiable="no GITHUB_TOKEN to re-read the queue entry")
    group = decide_merge_group(
        repo,
        event,
        group_event,
        fetch=fetch,
        token=token,
        external_receipts=external_receipts,
        base_anchor=base_anchor,
    )
    if group.decision.reason == "queue-unreadable":
        return QueueReuse((), pr=group.pr, unverifiable=group.decision.detail)
    if not group.decision.trusted or group.pr_input is None:
        return QueueReuse((), pr=group.pr, tree=group.tree)
    jobs = tuple(
        replace(item, job=item.job.split(":", 1)[1])
        for item in job_decisions(repo, group.pr_input, True)
        if item.skip
        and item.job.startswith(workflow + ":")
        and outputs.get("skip_" + item.job.split(":", 1)[1]) == "true"
    )
    return QueueReuse(jobs, pr=group.pr, tree=group.tree)
