"""GATE-008: an attested PR head may stand in for its remote quick-gate jobs.

zackees/ci.yml#190 (pilot #189, design docs/designs/pr-critical-path.md).
GATE-003 makes every PR head carry a tree-bound `Local-Gate:` trailer, and
GATE-001 makes the mirrored remote jobs run exactly the gate command. On a
repository that opts in, `ci-lint local-gate verify --trust` decides whether
those remote jobs may be *skipped* for this head: the job-level `if:` of
each declared `[gate.trust].skip` job consumes the verify job's `trusted`
output. The decision fails closed -- every row below that is not
`trusted` means the jobs run exactly as they did before.

The decision reads the opt-in, the required lanes and the surfaces from the
**base** commit's declaration, never the head's, so a PR cannot weaken its
own gate and then attest against the weaker one. It never trusts a push,
schedule or dispatch run: the default-branch push after a merge always runs
the jobs for real, which is the post-merge catch for a bad attestation or a
merge skew, ahead of the release gate's exact-SHA full run.

A repository may name owners in its base `ci.toml` (`[lint] trusted-owners`).
A pull request opened by one of them keeps its attested skips when it edits a
trust surface such as a workflow file. Editing the declarations that say what
an attestation proves (`OWNER_FIXED_SURFACES`) still forces the remote run, and
so do every other row and the audit sample.

Reason codes (`trust_reason` output): `trusted`, `shadow` (would trust;
mode = shadow), `not-pull-request`, `not-opted-in`, `base-unavailable`,
`full-label`, `fork`, `author-not-trusted`, `head-not-attested`,
`lanes-missing`, `surface-changed`, `audit-sample`.
"""

from __future__ import annotations

import re
import tomllib
from dataclasses import dataclass
from pathlib import Path
from typing import TYPE_CHECKING

from ci_lint.finding import Finding, Status
from ci_lint.toml_cursor import Cursor, TomlValue

if TYPE_CHECKING:
    from ci_lint.attestations import Definition
    from ci_lint.local_gate import GateConfig
    from ci_lint.proof_v3 import BaseAnchor, ExternalPrReceipt

TRUST_MODES: tuple[str, ...] = ("never", "shadow", "enforce")
# `author_association` values of people who can push to the repository.
TRUSTED_ASSOCIATIONS: frozenset[str] = frozenset({"OWNER", "MEMBER", "COLLABORATOR"})
DEFAULT_FULL_LABELS: tuple[str, ...] = ("ci-full",)
DEFAULT_AUDIT_RATE = 10
STANDALONE_FULL_LABELS: tuple[str, ...] = ("ci-full", "full-ci")
STANDALONE_AUDIT_RATE = 20
STANDALONE_SURFACES: tuple[str, ...] = (
    "ci-attestations.yml",
    ".github/workflows/**",
    "Cargo.toml",
    "ci.toml",
    "local-gate.toml",
)
# What an attestation means is declared here, so not even an owner's PR may
# change one of these and be judged by receipts alone.
OWNER_FIXED_SURFACES: frozenset[str] = frozenset({"ci-attestations.yml", "local-gate.toml"})
TRUSTED_OUTPUT = "trusted"
_PLAN_OUTPUT_KEYS: frozenset[str] = frozenset({"plan"})
_JOB_REF = re.compile(r"^[^/:]+:[^:]+$")
_LOCAL_USES = re.compile(r"""uses:\s*['"]?\./(?P<path>[^\s'"@]+)""")

# A status function other than success() replaces Actions' implicit success().
_STATUS_FUNCTION = re.compile(r"\b(?:always|cancelled|failure)\s*\(\s*\)")


@dataclass(frozen=True)
class CoveredBy:
    """A skip job that is not a GATE-001 mirror runs more than the gate
    command; this names the local lanes the owner asserts cover it."""

    job: str
    lanes: tuple[str, ...]


@dataclass(frozen=True)
class TrustConfig:
    mode: str
    skip: tuple[str, ...]  # `<workflow file>:<job id>`
    covered_by: tuple[CoveredBy, ...]
    surfaces: tuple[str, ...]
    full_labels: tuple[str, ...]
    audit_rate: int  # 1 in N trusted heads still runs remotely; 0 disables

    def lanes_for(self, job: str) -> tuple[str, ...] | None:
        for entry in self.covered_by:
            if entry.job == job:
                return entry.lanes
        return None


def parse_trust(raw: dict[str, TomlValue], *, path: str, source: str, findings: list[Finding]) -> TrustConfig | None:
    sub = Cursor(raw, path, findings, source)
    mode = sub.str_("mode", required=False, default="never") or "never"
    skip = sub.list_str("skip", required=False)
    covered = sub.dict_str_list_str("covered-by", required=False)
    surfaces = sub.list_str("surfaces", required=False)
    full_labels = sub.list_str("full-labels", required=False, default=DEFAULT_FULL_LABELS)
    audit_rate = sub.int_("audit-rate", required=False, default=DEFAULT_AUDIT_RATE)
    sub.finish()

    def bad(message: str, fix: str) -> None:
        findings.append(Finding(rule="GATE-008", path=source, message=f"{path}: {message}", fix=fix))

    if mode not in TRUST_MODES:
        bad(f"'mode' is {mode!r}", f"set it to one of {', '.join(TRUST_MODES)}")
        mode = "never"
    rate = audit_rate if audit_rate is not None else DEFAULT_AUDIT_RATE
    if rate < 0 or rate == 1:
        bad(f"'audit-rate' is {rate}", "use 0 (no audit sample) or N >= 2 (1 in N attested heads still runs remotely)")
        rate = DEFAULT_AUDIT_RATE
    for job in (*skip, *covered):
        if not _JOB_REF.match(job):
            bad(f"job {job!r} is not '<workflow file>:<job id>'", "write it as e.g. 'ci.yml:lint'")
    if mode != "never" and not skip:
        bad("trust is enabled but 'skip' names no job", "list the remote quick-gate jobs the attestation stands in for")
    return TrustConfig(
        mode=mode,
        skip=tuple(skip),
        covered_by=tuple(CoveredBy(e.key, e.values) for e in covered.entries),
        surfaces=tuple(surfaces),
        full_labels=tuple(full_labels),
        audit_rate=rate,
    )


@dataclass(frozen=True)
class TrustInput:
    """What the PR event says, plus the base commit to read policy from."""

    event: str
    head_sha: str
    base_sha: str | None
    author_association: str | None
    head_repo: str | None
    base_repo: str | None
    labels: tuple[str, ...]
    title_tags: tuple[str, ...] = ()
    author_login: str | None = None
    external_receipts: tuple[ExternalPrReceipt, ...] = ()
    base_anchor: BaseAnchor | None = None


@dataclass(frozen=True)
class TrustDecision:
    trusted: bool  # skip the declared jobs
    would_trust: bool  # what enforce mode would have decided (shadow reporting)
    reason: str
    detail: str

    def render(self) -> str:
        verdict = "skip remote quick gate" if self.trusted else "run remote quick gate"
        return f"[GATE-008] {verdict} ({self.reason}): {self.detail}"


def _no(reason: str, detail: str) -> TrustDecision:
    return TrustDecision(False, False, reason, detail)


def glob_matches(pattern: str, path: str) -> bool:
    from ci_lint.lane_cache import glob_to_regex  # noqa: PLC0415 -- avoid an import cycle

    return glob_to_regex(pattern).match(path) is not None


def audit_sampled(head_sha: str, rate: int) -> bool:
    """Deterministic per head: every new push is a fresh 1-in-N draw, and a
    rerun of the same head gets the same answer."""

    if rate <= 0:
        return False
    import hashlib  # noqa: PLC0415

    return int(hashlib.sha256(head_sha.encode()).hexdigest()[:8], 16) % rate == 0


def automatic_surfaces(
    repo: Path,
    rev: str,
    config_source: str,
    gate_run: tuple[str, ...],
    lane_runs: tuple[tuple[str, ...], ...],
    workflows: tuple[str, ...],
) -> tuple[str, ...]:
    """Files whose change alters what "passed locally" or the skipped jobs
    mean: the declaration, every repository file named in the gate's or a
    lane's argv, their statically resolvable tracked Python imports, each
    named workflow, and every local reusable workflow or
    action those workflows reference (transitively, over-approximated by a
    text scan of the whole file)."""

    from ci_lint.local_gate import GitError, _git  # noqa: PLC0415

    try:
        tracked = set(_git(repo, "ls-tree", "-r", "--name-only", rev).splitlines())
    except GitError:
        tracked = set()
    out: set[str] = {config_source, "ci-attestations.yml"}
    for argv in (gate_run, *lane_runs):
        out.update(token for token in argv if token in tracked)
    from ci_lint.gate_python_surfaces import python_surfaces  # noqa: PLC0415

    out.update(python_surfaces(repo, rev, tracked, tuple(sorted(out))))
    todo = [f".github/workflows/{wf}" for wf in workflows]
    seen: set[str] = set()
    while todo:
        path = todo.pop()
        if path in seen:
            continue
        seen.add(path)
        out.add(path)
        try:
            text = _git(repo, "show", f"{rev}:{path}")
        except GitError:
            continue
        for match in _LOCAL_USES.finditer(text):
            target = match.group("path").rstrip("/")
            if target.endswith((".yml", ".yaml")):
                todo.append(target)
            else:
                out.add(f"{target}/**")
                for name in ("action.yml", "action.yaml"):
                    todo.append(f"{target}/{name}")
    return tuple(sorted(out))


def trust_surfaces(repo: Path, rev: str, base: GateConfig) -> tuple[str, ...]:
    """The declared plus automatic surfaces of the gate declared at `rev`."""

    assert base.trust is not None
    workflows = tuple(
        sorted({job.split(":", 1)[0] for job in base.trust.skip} | ({base.verify.workflow} if base.verify else set()))
    )
    return (
        *base.trust.surfaces,
        *automatic_surfaces(repo, rev, base.source, base.run, tuple(lane.run for lane in base.lanes), workflows),
    )


def standalone_trust(definition: Definition) -> TrustConfig:
    """Synthesize a GATE-008 TrustConfig from a standalone ci-attestations.yml."""

    return TrustConfig(
        mode="enforce",
        skip=definition.all_skip_jobs(),
        covered_by=(),
        surfaces=STANDALONE_SURFACES,
        full_labels=STANDALONE_FULL_LABELS,
        audit_rate=STANDALONE_AUDIT_RATE,
    )


def standalone_trust_surfaces(repo: Path, rev: str, definition: Definition) -> tuple[str, ...]:
    """Trust surfaces for a standalone ci-attestations.yml declaration."""

    workflows = tuple(sorted({job.split(":", 1)[0] for job in definition.all_skip_jobs()}))
    auto = automatic_surfaces(repo, rev, definition.source, (), (), workflows)
    return tuple(dict.fromkeys((*STANDALONE_SURFACES, *auto)))


@dataclass(frozen=True)
class _BaseTrust:
    base: GateConfig | None
    trust: TrustConfig
    definition: Definition | None
    standalone: bool


@dataclass(frozen=True)
class _HeadProof:
    ok: bool
    reason: str
    detail: str
    valid_gates: tuple[str, ...] = ()
    via_ci_attestation: bool = False
    valid_proof_jobs: tuple[str, ...] = ()
    via_ci_proof_v3: bool = False
    via_external_oidc: bool = False


def _resolve_base_trust(repo: Path, base_sha: str) -> _BaseTrust | None:
    from ci_lint.attestations import load_definition as load_attestation_definition  # noqa: PLC0415
    from ci_lint.local_gate import load_gate_config_at  # noqa: PLC0415 -- local_gate imports this module

    loaded = load_gate_config_at(repo, base_sha)
    if loaded.findings:
        return None
    base = loaded.config
    att_loaded = load_attestation_definition(repo, rev=base_sha, lanes=None)
    definition = att_loaded.definition if (att_loaded is not None and not att_loaded.findings) else None
    if base is not None and base.trust is not None:
        if base.trust.mode == "never":
            return None
        return _BaseTrust(base=base, trust=base.trust, definition=definition, standalone=False)
    if definition is not None and definition.all_skip_jobs():
        return _BaseTrust(base=base, trust=standalone_trust(definition), definition=definition, standalone=True)
    return None


def _valid_ci_gates(
    repo: Path, head_sha: str, definition: Definition | None, base: GateConfig | None
) -> tuple[str, ...]:
    if definition is None:
        return ()
    from ci_lint.attestations import verify_commit as verify_attestations  # noqa: PLC0415

    ages: dict[str, float] = {entry.lane: entry.max_age_hours for entry in definition.lane_max_ages}
    if base is not None:
        ages.update({lane.id: lane.max_age_hours for lane in base.lanes})
    commit = verify_attestations(repo, head_sha, definition, max_age_hours=ages)
    if commit.malformed:
        return ()
    return commit.valid


def _missing_local_gate_lanes(repo: Path, head_sha: str, base: GateConfig) -> tuple[str, ...]:
    from ci_lint.local_gate import _git, parse_attestation  # noqa: PLC0415

    att = parse_attestation(_git(repo, "log", "-1", "--format=%B", head_sha))
    items = [item.split(":", 1) for item in (att.lanes or "").split(",") if item] if att else []
    provenance = {i[0] for i in items if len(i) == 2 and i[1] != "n/a"}
    not_applicable = {i[0] for i in items if len(i) == 2 and i[1] == "n/a"}
    # An `optional` lane that could not run on the author's host counts
    # as present for the head-level check; its gates simply carry no
    # attestation (GATE-010: omission = not run, so CI runs them).
    return tuple(
        lane.id
        for lane in base.lanes
        if lane.id not in provenance and not (lane.optional and lane.id in not_applicable)
    )


def _check_v3_dag_proof(
    repo: Path,
    head_sha: str,
    resolved: _BaseTrust,
    *,
    base_sha: str | None,
    allow_stamp: bool,
    expected_scope: str | None,
    external_receipts: tuple[ExternalPrReceipt, ...],
    base_anchor: BaseAnchor | None,
    surfaces: tuple[str, ...],
    waive_non_owner_surfaces: bool,
) -> _HeadProof | None:
    definition = resolved.definition
    if definition is None or definition.proof_policy is None or base_sha is None:
        return None
    from ci_lint.proof_v3 import resolve_proofs  # noqa: PLC0415

    dag = resolve_proofs(
        repo,
        base_sha,
        head_sha,
        definition.proof_policy,
        legacy_definition=definition,
        allow_stamp=allow_stamp,
        expected_scope=expected_scope,
        base_anchor=base_anchor,
        external_receipts=external_receipts,
        trust_surfaces=surfaces,
        waive_non_owner_surfaces=waive_non_owner_surfaces,
    )
    if dag.rejected_reason is not None or dag.malformed:
        why = dag.rejected_detail or "; ".join(dag.malformed)
        return _HeadProof(False, "head-not-attested", f"{head_sha[:12]} failed Ci-Proof v3 DAG check: {why}")
    if dag.satisfied_jobs:
        return _HeadProof(
            True,
            "attested",
            "",
            valid_proof_jobs=dag.satisfied_jobs,
            via_ci_proof_v3=True,
            via_external_oidc=not allow_stamp,
        )
    return None


def _check_head_proof(
    repo: Path,
    head_sha: str,
    resolved: _BaseTrust,
    *,
    base_sha: str | None = None,
    allow_stamp: bool = True,
    expected_scope: str | None = None,
    external_receipts: tuple[ExternalPrReceipt, ...] = (),
    base_anchor: BaseAnchor | None = None,
    surfaces: tuple[str, ...] = (),
    waive_non_owner_surfaces: bool = False,
) -> _HeadProof:
    from ci_lint.local_gate import check_commit, tampered_attestation_problems  # noqa: PLC0415

    tampered = tampered_attestation_problems(repo, head_sha)
    if tampered:
        detail = "; ".join(tampered)
        return _HeadProof(
            False, "head-not-attested", f"{head_sha[:12]} has tampered or malformed Ci-Attestation trailer(s): {detail}"
        )
    if allow_stamp:
        state = check_commit(repo, head_sha)
        if state.state == "attested":
            if resolved.base is not None and resolved.base.lanes:
                missing = _missing_local_gate_lanes(repo, head_sha, resolved.base)
                if missing:
                    valid_gates = _valid_ci_gates(repo, head_sha, resolved.definition, resolved.base)
                    if valid_gates:
                        return _HeadProof(True, "attested", "", valid_gates=valid_gates, via_ci_attestation=True)
                    v3 = _check_v3_dag_proof(
                        repo,
                        head_sha,
                        resolved,
                        base_sha=base_sha,
                        allow_stamp=True,
                        expected_scope=expected_scope,
                        external_receipts=external_receipts,
                        base_anchor=base_anchor,
                        surfaces=surfaces,
                        waive_non_owner_surfaces=waive_non_owner_surfaces,
                    )
                    if v3 is not None:
                        return v3
                    return _HeadProof(
                        False, "lanes-missing", f"the trailer lacks base-declared lane(s) {', '.join(missing)}"
                    )
            return _HeadProof(True, "attested", "")
        valid_gates = _valid_ci_gates(repo, head_sha, resolved.definition, resolved.base)
        if valid_gates:
            return _HeadProof(True, "attested", "", valid_gates=valid_gates, via_ci_attestation=True)
    else:
        state = check_commit(repo, head_sha)
    v3 = _check_v3_dag_proof(
        repo,
        head_sha,
        resolved,
        base_sha=base_sha,
        allow_stamp=allow_stamp,
        expected_scope=expected_scope,
        external_receipts=external_receipts,
        base_anchor=base_anchor,
        surfaces=surfaces,
        waive_non_owner_surfaces=waive_non_owner_surfaces,
    )
    if v3 is not None:
        return v3
    return _HeadProof(False, "head-not-attested", f"{head_sha[:12]} is {state.state}: {state.detail}")


def _surfaces_for(repo: Path, base_sha: str, resolved: _BaseTrust) -> tuple[str, ...]:
    if not resolved.standalone:
        assert resolved.base is not None
        return trust_surfaces(repo, base_sha, resolved.base)
    assert resolved.definition is not None
    surfaces = standalone_trust_surfaces(repo, base_sha, resolved.definition)
    if resolved.base is not None:
        extra = automatic_surfaces(
            repo,
            base_sha,
            resolved.base.source,
            resolved.base.run,
            tuple(lane.run for lane in resolved.base.lanes),
            (),
        )
        return tuple(dict.fromkeys((*surfaces, *extra)))
    return surfaces


def trusted_owners(repo: Path, base_sha: str) -> frozenset[str]:
    """`[lint] trusted-owners` of the base commit's ci.toml; empty on any doubt."""

    from ci_lint.local_gate import GitError, _git  # noqa: PLC0415 -- local_gate imports this module

    try:
        lint = tomllib.loads(_git(repo, "show", f"{base_sha}:ci.toml")).get("lint")
    except (GitError, tomllib.TOMLDecodeError):
        return frozenset()
    owners = lint.get("trusted-owners") if isinstance(lint, dict) else None
    if not isinstance(owners, list) or not all(isinstance(name, str) and name for name in owners):
        return frozenset()
    return frozenset(name.casefold() for name in owners)


@dataclass(frozen=True)
class _SurfaceHit:
    path: str
    pattern: str


def _surface_hits(changed: list[str], surfaces: tuple[str, ...]) -> tuple[_SurfaceHit, ...]:
    hits: list[_SurfaceHit] = []
    for path in changed:
        pattern = next((p for p in surfaces if path == p or glob_matches(p, path)), None)
        if pattern is not None:
            hits.append(_SurfaceHit(path, pattern))
    return tuple(hits)


def decide(repo: Path, inp: TrustInput) -> TrustDecision:  # noqa: C901
    from ci_lint.local_gate import GitError, _git  # noqa: PLC0415 -- local_gate imports this module

    if inp.event not in ("pull_request", "pull_request_target"):
        return _no("not-pull-request", f"event '{inp.event}' always runs the remote jobs (the post-merge catch)")
    if not inp.base_sha:
        return _no("base-unavailable", "no base commit in the event payload")
    try:
        merge_base = _git(repo, "merge-base", inp.base_sha, inp.head_sha).strip()
    except GitError as exc:
        return _no("base-unavailable", f"cannot relate base {inp.base_sha[:12]} to head (fetch full history): {exc}")
    from ci_lint.attestations import definition_problems  # noqa: PLC0415

    for side, rev in (("base", inp.base_sha), ("head", inp.head_sha)):
        problems = definition_problems(repo, rev)
        if problems:
            return _no(f"invalid-{side}-policy", f"ci-attestations.yml on the {side} is invalid: {problems[0].message}")
    resolved = _resolve_base_trust(repo, inp.base_sha)
    if resolved is None:
        return _no(
            "not-opted-in", "the base commit does not enable [gate.trust] or standalone ci-attestations.yml jobs"
        )
    trust = resolved.trust
    hit = sorted(set((*inp.labels, *inp.title_tags)) & set(trust.full_labels))
    if hit:
        return _no("full-label", f"selection {hit[0]!r} forces the full remote run")
    is_fork = bool(inp.head_repo and inp.base_repo and inp.head_repo != inp.base_repo)
    untrusted_author = (inp.author_association or "") not in TRUSTED_ASSOCIATIONS
    allow_stamp = not is_fork and not untrusted_author
    has_external_path = bool(
        inp.external_receipts and resolved.definition is not None and resolved.definition.proof_policy is not None
    )
    if is_fork and not has_external_path:
        return _no("fork", f"head repository {inp.head_repo} is a fork of {inp.base_repo}")
    if untrusted_author and not has_external_path:
        return _no(
            "author-not-trusted", f"author association {inp.author_association or 'unknown'!r} has no write access"
        )
    surfaces = _surfaces_for(repo, inp.base_sha, resolved)
    try:
        changed = [p for p in _git(repo, "diff", "--name-only", merge_base, inp.head_sha).splitlines() if p]
    except GitError as exc:
        return _no("base-unavailable", f"cannot diff the PR: {exc}")
    hits = _surface_hits(changed, surfaces)
    by_owner = allow_stamp and bool(hits) and (inp.author_login or "").casefold() in trusted_owners(repo, inp.base_sha)
    proof = _check_head_proof(
        repo,
        inp.head_sha,
        resolved,
        base_sha=inp.base_sha,
        allow_stamp=allow_stamp,
        expected_scope=inp.base_repo,
        external_receipts=inp.external_receipts,
        base_anchor=inp.base_anchor,
        surfaces=surfaces,
        waive_non_owner_surfaces=by_owner,
    )
    if not proof.ok:
        if not allow_stamp and "tampered" not in proof.detail and "evil merge" not in proof.detail:
            if is_fork:
                return _no(
                    "fork", f"head repository {inp.head_repo} is a fork of {inp.base_repo} (no valid OIDC receipt)"
                )
            return _no(
                "author-not-trusted",
                f"author association {inp.author_association or 'unknown'!r} has no write access (no valid OIDC receipt)",
            )
        return _no(proof.reason, proof.detail)
    blocking = next((hit for hit in hits if not by_owner or hit.path in OWNER_FIXED_SURFACES), None)
    if blocking is not None:
        return _no(
            "surface-changed",
            f"the PR changes {blocking.path} (surface {blocking.pattern}); only a remote run can validate it",
        )
    if audit_sampled(inp.head_sha, trust.audit_rate):
        return _no(
            "audit-sample", f"1-in-{trust.audit_rate} audit: this head runs remotely to measure attestation honesty"
        )
    if proof.via_ci_proof_v3:
        origin = "external PR OIDC receipt" if proof.via_external_oidc else "Ci-Proof v3"
        suffix = f"; {origin} jobs {', '.join(proof.valid_proof_jobs)}"
    elif proof.via_ci_attestation:
        suffix = f"; Ci-Attestation gates {', '.join(proof.valid_gates)}"
    elif resolved.base is not None and resolved.base.lanes:
        suffix = f"; lanes {', '.join(lane.id for lane in resolved.base.lanes)}"
    else:
        suffix = ""
    touched = (
        f"{len(hits)} gate surface(s) touched by trusted owner {inp.author_login}"
        if hits
        else "no gate surface touched"
    )
    detail = f"{inp.head_sha[:12]} attested for its tree, {len(changed)} changed path(s), {touched}{suffix}"
    if trust.mode == "shadow":
        return TrustDecision(False, True, "shadow", detail + " (mode = shadow: reported, not applied)")
    return TrustDecision(True, True, "trusted", detail)


@dataclass(frozen=True)
class WorkflowJob:
    """What the static check needs to know about one workflow job."""

    workflow: str  # file name under .github/workflows/
    job_id: str
    condition: str | None  # the job-level `if:`, when it is a string
    runs_verify: bool = False  # a step runs `local-gate verify`


@dataclass(frozen=True)
class WorkflowFacts:
    jobs: tuple[WorkflowJob, ...]
    push_triggered: frozenset[str]  # workflow files with an `on: push` trigger

    def job(self, workflow: str, job_id: str) -> WorkflowJob | None:
        for job in self.jobs:
            if job.workflow == workflow and job.job_id == job_id:
                return job
        return None


def _strip_expr_wrapper(condition: str) -> str:
    text = condition.strip()
    if text.startswith("${{") and text.endswith("}}"):
        return text[3:-2].strip()
    return text


def _decision_producers(job: WorkflowJob) -> list[str]:
    """Return every `needs.<producer>` job ID referenced as a trust/skip decision
    in `job.condition`: flat `needs.<producer>.outputs.(trusted|skip_<job>)` or
    typed JSON plan `fromJSON(needs.<producer>.outputs.plan [|| '{}']).(trusted|skip_<job>|run_<job>)`."""

    condition = job.condition or ""
    if not condition.strip():
        return []
    decision_re = re.compile(
        rf"needs\.([A-Za-z_][A-Za-z0-9_-]*)\.outputs\.(?:{TRUSTED_OUTPUT}|skip_{re.escape(job.job_id)})\b"
    )
    producers: set[str] = set(decision_re.findall(condition))
    from ci_lint.gha_ast import OutputNamespace, extract_fromjson_accesses, parse_expression  # noqa: PLC0415

    parsed = parse_expression(_strip_expr_wrapper(condition))
    if parsed.node is not None:
        norm_id = job.job_id.replace("-", "_")
        accepted_fields = frozenset(
            {
                TRUSTED_OUTPUT,
                f"skip_{job.job_id}",
                f"run_{job.job_id}",
                f"skip_{norm_id}",
                f"run_{norm_id}",
            }
        )
        for access in extract_fromjson_accesses(parsed.node):
            if (
                access.namespace is OutputNamespace.NEEDS
                and access.output_key in _PLAN_OUTPUT_KEYS
                and access.fields
                and access.fields[0] in accepted_fields
            ):
                producers.add(access.producer_id)
    return sorted(producers)


def _decision_findings(
    job: WorkflowJob, workflow: str, workflows: WorkflowFacts, needle: str, per_job: str, path: str
) -> list[Finding]:
    """The skip job's `if:` reads a trust decision, and every
    `needs.<id>.outputs.*` it reads is produced by a job `<id>` in the SAME
    workflow that runs `local-gate verify`: `needs:` cannot cross workflow
    files, so a missing or non-verify producer leaves the decision empty."""

    producers = _decision_producers(job)
    if not producers:
        return [
            Finding(
                rule="GATE-008",
                path=path,
                message=f"skip job '{job.job_id}' has no job-level if: consuming {per_job} (or {needle}), so trust never skips it",
                fix=f"add `{per_job} != 'true'` to its if:",
            )
        ]
    out: list[Finding] = []
    for producer in producers:
        backing = workflows.job(workflow, producer)
        if backing is None or not backing.runs_verify:
            what = "no such job" if backing is None else "that job never runs `local-gate verify`"
            out.append(
                Finding(
                    rule="GATE-008",
                    path=path,
                    status=Status.VIOLATION,
                    message=f"skip job '{job.job_id}' consumes needs.{producer}.outputs.* but {workflow} has {what}",
                    fix=f"add a job '{producer}' to {workflow} that runs `ci-lint local-gate verify --trust --github-output`",
                )
            )
    if not out and not _STATUS_FUNCTION.search(job.condition or ""):
        out.append(
            Finding(
                rule="GATE-008",
                path=path,
                status=Status.NEEDS_REVIEW,
                message=f"skip job '{job.job_id}' has no status function in its if:, so a failed `local-gate verify` "
                "(an untrusted definition or tampered trailer) skips it instead of running it",
                fix=f"use `if: ${{{{ !cancelled() && {per_job} != 'true' }}}}`",
            )
        )
    return out


def check_trust_static(
    trust: TrustConfig | None,
    *,
    verify_job: str | None,
    mirrors: tuple[str, ...],
    lane_ids: tuple[str, ...],
    source: str,
    workflows: WorkflowFacts,
) -> list[Finding]:
    """GATE-008 static half: every skip job consumes the verify job's
    `trusted` output, non-mirror skip jobs name their covering lanes, and
    the workflow still runs on default-branch pushes (the post-merge catch)."""

    if trust is None or trust.mode == "never":
        return []
    out: list[Finding] = []
    if verify_job is None:
        out.append(
            Finding(
                rule="GATE-008",
                path=source,
                message="[gate.trust] needs a 'verify' job to decide trust",
                fix="declare verify = '<workflow>:<job>' (GATE-002)",
            )
        )
        return out
    verify_id = verify_job.split(":", 1)[1]
    for ref in trust.skip:
        workflow, _, job_id = ref.partition(":")
        path = f".github/workflows/{workflow}"
        job = workflows.job(workflow, job_id)
        if job is None:
            out.append(
                Finding(
                    rule="GATE-008",
                    path=source,
                    message=f"skip job '{ref}' does not exist",
                    fix=f"point [gate.trust].skip at a real job in {path}",
                )
            )
            continue
        needle = f"needs.{verify_id}.outputs.{TRUSTED_OUTPUT}"
        per_job = f"needs.{verify_id}.outputs.skip_{job_id}"  # GATE-010 per-job decision
        out.extend(_decision_findings(job, workflow, workflows, needle, per_job, path))
        if ref not in mirrors:
            lanes = trust.lanes_for(ref)
            if lanes is None:
                out.append(
                    Finding(
                        rule="GATE-008",
                        path=source,
                        message=f"skip job '{ref}' is not a GATE-001 mirror and names no covering lanes",
                        fix=f'add [gate.trust].covered-by."{ref}" = [<lane ids>] after confirming those lanes run what it runs',
                    )
                )
            else:
                unknown = [lane for lane in lanes if lane not in lane_ids]
                if unknown:
                    out.append(
                        Finding(
                            rule="GATE-008",
                            path=source,
                            message=f"covered-by for '{ref}' names undeclared lane(s) {', '.join(unknown)}",
                            fix="name lanes declared under [gate.lanes]",
                        )
                    )
        if workflow not in workflows.push_triggered:
            out.append(
                Finding(
                    rule="GATE-008",
                    path=path,
                    status=Status.VIOLATION,
                    message=f"{workflow} has no push trigger, so a skipped PR run is never re-run after merge",
                    fix="trigger the workflow on pushes to the default branch; that run is the post-merge catch",
                )
            )
    return out
