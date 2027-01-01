"""GEN-021/GATE-008 merge_group extension: queue-time verified reuse (#419, #537, soldr#5443).

A `merge_group` run may skip a `[gate.trust].skip` lane only when the
queue entry is provably safe:

1. the group holds exactly one PR -- the queue ref is
   `gh-readonly-queue/<base>/pr-<N>-<base-sha>`, the payload's `base_sha`
   equals `<base-sha>`, that commit is on `<base>` itself (a later entry of
   a multi-PR group is based on the previous entry's queue commit, which is
   not), and the queue head is one commit on that base: its parents are
   exactly `[base]` (squash or rebase queues) or `[base, PR head]` (a
   `mergeMethod: MERGE` queue, which merges the PR head onto the base);
2. **Exact tree (#419)** -- the queue head's tree equals PR `<N>`'s current
   head tree (GET-only); **or**
   **Lane inputs unchanged (#537)** -- every path whose blob differs between
   the PR head and the queue head lies outside the input set of every
   declared `[gate.lanes]` lane and touches no trust surface (this also
   credits an entry queued behind an earlier queue entry); **or**
   **Compositional merge-queue trust (soldr#5443)** -- when `base_sha`
   (`P_main`) is on `<base>` and the queue head `M` is a pure two-parent
   merge commit `(P_main, P_pr)` with `B = merge-base(P_main, P_pr)`:
   - `diff(B..P_main)` and `diff(B..P_pr)` are path-disjoint, `M` introduces
     no extra edits outside their union (evil-merge protection), `P_main`
     touches no policy/trust surface, both sides do not touch cross-cutting
     manifests/configs, and no declared lane reads inputs changed on BOTH
     `B..P_main` and `B..P_pr` (any overlap fails closed: `overlap-rerun`);
   - `P_main` is independently verified (green `push`/`merge_group` CI run
     for every skip workflow with no failing decisive run, or valid fresh
     commit attestations when CI has no decisive run; otherwise fails closed:
     `main-unverified`);
   - PR `<N>`'s head passes the unchanged GATE-008 decision (`decide`) and
     GATE-010 per-job attestation checks under `P_main`'s policy;
   - when all checks pass in enforce mode, grants trust with reason
     `compositional-queue-trust`;
3. PR `<N>`'s head passes the unchanged GATE-008 decision (`decide`) under
   the queue base's `[gate.trust]` -- attestation, lanes, surfaces, fork,
   author, labels, and the same deterministic per-PR-head audit sample.

Every other outcome -- an unreadable API, an unparseable ref, a multi-PR
group, a tree mismatch, overlapping lane inputs, an unverified main parent,
or a closed PR -- is a reason code with no skip. It never applies to `push`:
`decide_merge_group` refuses any other event.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from pathlib import Path
from typing import TYPE_CHECKING
from urllib.parse import quote

from ci_lint.author_access import author_id, resolve_write_access
from ci_lint.cargo_messages import JsonValue
from ci_lint.gate_trust import TrustDecision, TrustInput, decide
from ci_lint.github_api import FetchStatusFn, GitHubApiError
from ci_lint.proof_v3 import BaseAnchor, ExternalPrReceipt, verify_base_anchor_from_api

if TYPE_CHECKING:
    from ci_lint.attestations import Definition
    from ci_lint.gate_trust import _BaseTrust
    from ci_lint.lane_cache import LaneConfig
    from ci_lint.local_gate import GateConfig

_API = "https://api.github.com"
_QUEUE_REF = re.compile(
    r"^(?:refs/heads/)?gh-readonly-queue/(?P<base>.+)/pr-(?P<pr>[1-9][0-9]*)-(?P<sha>[0-9a-f]{40})$"
)
_SHA = re.compile(r"^[0-9a-f]{40}$")
_NO_SIGNAL_CONCLUSIONS: frozenset[str] = frozenset({"cancelled", "skipped", "stale"})
_RUST_TOOLS: frozenset[str] = frozenset({"soldr", "cargo", "rustc", "rustup", "maturin"})
_PYTHON_TOOLS: frozenset[str] = frozenset({"uv", "uvx", "python", "python3", "pip", "poetry", "maturin"})

_POLICY_SURFACES_EXACT: frozenset[str] = frozenset({"local-gate.toml", "ci-attestations.yml", "ci.toml"})
_POLICY_SURFACES_GLOBS: tuple[str, ...] = (".github/workflows/**",)

_RUST_MANIFEST_EXACT: frozenset[str] = frozenset(
    {
        "Cargo.toml",
        "Cargo.lock",
        "rust-toolchain.toml",
        "rust-toolchain",
        "clippy.toml",
        "rustfmt.toml",
        "dylint.toml",
        "deny.toml",
        ".cargo/config.toml",
    }
)
_RUST_MANIFEST_GLOBS: tuple[str, ...] = ("**/Cargo.toml", "dylints/**")

_PYTHON_MANIFEST_EXACT: frozenset[str] = frozenset(
    {
        "pyproject.toml",
        "uv.lock",
        "poetry.lock",
        ".python-version",
        "ruff.toml",
        ".ruff.toml",
        "pyrightconfig.json",
        ".pyrighter/baseline.json",
        ".basedpyright/baseline.json",
        "ci/py-lint-baseline.json",
        "ci/py_lint_baseline.json",
        "ci/python-stringly-baseline.json",
    }
)

_CROSS_CUTTING_EXACT: frozenset[str] = (
    _POLICY_SURFACES_EXACT
    | _RUST_MANIFEST_EXACT
    | _PYTHON_MANIFEST_EXACT
    | frozenset({"package.json", "package-lock.json", "pnpm-lock.yaml", "yarn.lock"})
)
_CROSS_CUTTING_GLOBS: tuple[str, ...] = (*_POLICY_SURFACES_GLOBS, *_RUST_MANIFEST_GLOBS)


@dataclass(frozen=True)
class QueueRef:
    base: str
    pr: int
    base_sha: str


@dataclass(frozen=True)
class MergeGroupEvent:
    repo_slug: str
    head_ref: str
    head_sha: str
    base_sha: str


@dataclass(frozen=True)
class MergeGroupDecision:
    decision: TrustDecision
    pr_input: TrustInput | None  # the PR-head input decide() judged; per-job GATE-010 decisions reuse it
    pr: int | None
    tree: str | None = None  # the proven tree, for the aggregator's provenance line


def parse_queue_ref(ref: str) -> QueueRef | None:
    match = _QUEUE_REF.match(ref)
    if match is None:
        return None
    return QueueRef(match.group("base"), int(match.group("pr")), match.group("sha"))


def merge_group_event(payload: dict[str, JsonValue], repo_slug: str | None) -> MergeGroupEvent | None:
    group = payload.get("merge_group")
    if not isinstance(group, dict):
        return None
    repo_obj = payload.get("repository")
    slug = repo_obj.get("full_name") if isinstance(repo_obj, dict) else None
    slug = slug if isinstance(slug, str) else repo_slug
    head_ref, head_sha, base_sha = (group.get(k) for k in ("head_ref", "head_sha", "base_sha"))
    if not (
        isinstance(slug, str) and isinstance(head_ref, str) and isinstance(head_sha, str) and isinstance(base_sha, str)
    ):
        return None
    return MergeGroupEvent(slug, head_ref, head_sha, base_sha)


def _no(reason: str, detail: str, pr: int | None = None, pr_input: TrustInput | None = None) -> MergeGroupDecision:
    return MergeGroupDecision(TrustDecision(False, False, reason, detail), pr_input, pr)


class _Unreadable(Exception):
    pass


def _get(fetch: FetchStatusFn, token: str, path: str) -> dict[str, JsonValue]:
    try:
        status, body = fetch(f"{_API}{path}", token)
    except GitHubApiError as exc:
        raise _Unreadable(str(exc)) from exc
    if status != 200 or not isinstance(body, dict):
        raise _Unreadable(f"GET {path} -> HTTP {status}")
    return body


def _text(obj: JsonValue, *keys: str) -> str | None:
    for key in keys:
        obj = obj.get(key) if isinstance(obj, dict) else None
    return obj if isinstance(obj, str) else None


def _int_field(obj: dict[str, JsonValue], key: str) -> int | None:
    val = obj.get(key)
    return val if isinstance(val, int) and not isinstance(val, bool) else None


@dataclass(frozen=True)
class _Inexact:
    """An exact-identity clause that failed, kept for the no-credit decision."""

    reason: str
    detail: str


@dataclass(frozen=True)
class InputCredit:
    """#537: whether every lane's inputs are unchanged, and why."""

    unchanged: bool
    detail: str


@dataclass(frozen=True)
class _GroupFacts:
    pull: dict[str, JsonValue]
    pr_head: str
    pr_tree: str
    # The first exact-identity clause that failed (reason, detail), or None
    # when the entry is the attested tree on the base itself. #537 credits
    # such an entry only when the lane inputs are unchanged; soldr#5443
    # credits a two-parent merge commit when main and PR are lane-disjoint.
    inexact: _Inexact | None = None
    queue_tree: str = ""
    parents: tuple[str, ...] = ()


@dataclass(frozen=True)
class _MergeDiffs:
    merge_base: str
    main_paths: tuple[str, ...]
    pr_paths: tuple[str, ...]
    queue_vs_main: frozenset[str]
    queue_vs_pr: frozenset[str]


@dataclass(frozen=True)
class _OverlapCheck:
    ok: bool
    reason: str
    detail: str


@dataclass(frozen=True)
class _MainVerification:
    verified: bool
    reason: str
    detail: str


@dataclass(frozen=True)
class _StandaloneLaneSpec:
    lane_id: str
    inputs: tuple[str, ...]
    run_tokens: tuple[str, ...]
    ecosystems: frozenset[str]


@dataclass(frozen=True)
class _WorkflowRunSummary:
    created_at: str
    run_id: int
    event: str
    conclusion: str


@dataclass(frozen=True)
class _CompositionalCheck:
    ok: bool
    reason: str
    detail: str


def _read_group(
    event: MergeGroupEvent, ref: QueueRef, *, fetch: FetchStatusFn, token: str
) -> _GroupFacts | MergeGroupDecision:
    """GET-only clauses 1-2: one PR in the group, identical trees."""

    slug = event.repo_slug
    try:
        queue_commit = _get(fetch, token, f"/repos/{slug}/git/commits/{event.head_sha}")
        parents = queue_commit.get("parents")
        parent_shas = [_text(p, "sha") for p in parents] if isinstance(parents, list) else []
        if parent_shas[:1] != [event.base_sha] or len(parent_shas) > 2:
            return _no(
                "multi-pr-group", f"queue head {event.head_sha[:12]} is not one commit on the group base", ref.pr
            )
        compare = _get(fetch, token, f"/repos/{slug}/compare/{quote(ref.base, safe='')}...{event.base_sha}")
        inexact: _Inexact | None = None
        if compare.get("status") not in ("identical", "behind"):
            inexact = _Inexact(
                "multi-pr-group",
                f"group base {event.base_sha[:12]} is not on {ref.base} (an earlier queue entry precedes PR #{ref.pr})",
            )
        pull = _get(fetch, token, f"/repos/{slug}/pulls/{ref.pr}")
        pr_head = _text(pull, "head", "sha")
        if (
            pull.get("state") != "open"
            or _text(pull, "base", "ref") != ref.base
            or pr_head is None
            or not _SHA.match(pr_head)
        ):
            return _no("queue-pr-mismatch", f"PR #{ref.pr} is not an open PR into {ref.base}", ref.pr)
        # A merge-method queue commit's second parent is the merged PR head. Any
        # other second parent is a different commit folded into the group.
        if len(parent_shas) == 2 and parent_shas[1] != pr_head:
            return _no(
                "multi-pr-group",
                f"queue head {event.head_sha[:12]} merges {str(parent_shas[1])[:12]}, not PR #{ref.pr} head",
                ref.pr,
            )
        pr_commit = _get(fetch, token, f"/repos/{slug}/git/commits/{pr_head}")
    except _Unreadable as exc:
        return _no("queue-unreadable", f"GitHub API unreadable, failing closed: {exc}", ref.pr)
    queue_tree, pr_tree = _text(queue_commit, "tree", "sha"), _text(pr_commit, "tree", "sha")
    if queue_tree is None or pr_tree is None:
        return _no("queue-unreadable", "a commit's tree is missing from the API response", ref.pr)
    if queue_tree != pr_tree and inexact is None:
        inexact = _Inexact(
            "tree-mismatch", f"queue tree {queue_tree[:12]} != PR #{ref.pr} head tree {pr_tree[:12]}; the base moved"
        )
    resolved_parents = tuple(sha for sha in parent_shas if isinstance(sha, str))
    return _GroupFacts(pull, pr_head, pr_tree, inexact, queue_tree, resolved_parents)


def lane_inputs_unchanged(
    repo: Path, policy_rev: str, pr_head: str, queue_head: str, *, pr_tree: str, queue_tree: str
) -> InputCredit:
    """#537: True when no path that differs between the attested PR head and
    the queue head is an input of any lane declared at `policy_rev`, or a
    trust surface. Any doubt (no lanes, an unreadable diff) is False."""

    from ci_lint.gate_trust import glob_matches, trust_surfaces  # noqa: PLC0415
    from ci_lint.lane_cache import TreeEntry, lane_inputs  # noqa: PLC0415
    from ci_lint.local_gate import GitError, _git, load_gate_config_at  # noqa: PLC0415

    try:
        changed = [p for p in _git(repo, "diff", "--name-only", "--no-renames", pr_head, queue_head).splitlines() if p]
    except GitError as exc:
        return InputCredit(False, f"cannot diff the PR head against the queue head: {exc}")
    if not changed and pr_tree != queue_tree:
        return InputCredit(False, "the API reports different trees but git finds no differing path")
    base = load_gate_config_at(repo, policy_rev).config
    if base is None or base.trust is None or not base.lanes:
        return InputCredit(False, "the base declares no [gate.lanes], so every path is an input")
    entries = [TreeEntry(path, "") for path in changed]
    for lane in base.lanes:
        read = lane_inputs(entries, lane, base.run, base.source)
        if read:
            return InputCredit(False, f"lane {lane.id} reads {read[0].path}, which differs from the attested head")
    for path in changed:
        for pattern in trust_surfaces(repo, policy_rev, base):
            if path == pattern or glob_matches(pattern, path):
                return InputCredit(False, f"{path} (surface {pattern}) differs from the attested head")
    return InputCredit(True, f"{len(changed)} path(s) differ from the attested head, none a lane input or surface")


# ── Compositional merge_group trust (forge-ci/soldr#5443) ────────────────────


def _matches_any(path: str, exact: frozenset[str], globs: tuple[str, ...]) -> str | None:
    from ci_lint.gate_trust import glob_matches  # noqa: PLC0415

    if path in exact:
        return path
    for pattern in globs:
        if glob_matches(pattern, path):
            return pattern
    return None


def _is_two_parent_merge(repo: Path, head_sha: str, main_sha: str, pr_head: str, api_parents: tuple[str, ...]) -> bool:
    from ci_lint.local_gate import GitError, _git  # noqa: PLC0415

    if api_parents != (main_sha, pr_head):
        return False
    try:
        git_parents = _git(repo, "log", "-1", "--format=%P", head_sha).split()
    except GitError:
        return False
    return git_parents == [main_sha, pr_head]


def _diff_paths(repo: Path, left: str, right: str) -> tuple[str, ...]:
    from ci_lint.local_gate import _git  # noqa: PLC0415

    lines = _git(repo, "diff", "--name-only", "--no-renames", left, right).splitlines()
    return tuple(sorted({p for p in lines if p}))


def _collect_merge_diffs(repo: Path, main_sha: str, pr_head: str, queue_head: str) -> _MergeDiffs | None:
    from ci_lint.local_gate import GitError, _git  # noqa: PLC0415

    try:
        merge_base = _git(repo, "merge-base", main_sha, pr_head).strip()
        if not merge_base:
            return None
        return _MergeDiffs(
            merge_base=merge_base,
            main_paths=_diff_paths(repo, merge_base, main_sha),
            pr_paths=_diff_paths(repo, merge_base, pr_head),
            queue_vs_main=frozenset(_diff_paths(repo, main_sha, queue_head)),
            queue_vs_pr=frozenset(_diff_paths(repo, pr_head, queue_head)),
        )
    except GitError:
        return None


def _check_merge_purity(diffs: _MergeDiffs) -> _OverlapCheck:
    if not diffs.main_paths:
        return _OverlapCheck(False, "tree-mismatch", "main diff from merge-base is empty despite tree mismatch")
    shared = sorted(set(diffs.main_paths) & set(diffs.pr_paths))
    if shared:
        return _OverlapCheck(
            False, "overlap-rerun", f"main and PR both modify {shared[0]} ({len(shared)} overlapping path(s))"
        )
    extra_main = sorted(diffs.queue_vs_main - set(diffs.pr_paths))
    extra_pr = sorted(diffs.queue_vs_pr - set(diffs.main_paths))
    if extra_main or extra_pr:
        offender = (extra_main or extra_pr)[0]
        return _OverlapCheck(False, "overlap-rerun", f"merge commit modifies {offender} outside disjoint parent diffs")
    return _OverlapCheck(True, "ok", "")


def _check_main_surfaces_and_configs(
    repo: Path, main_sha: str, resolved: _BaseTrust, diffs: _MergeDiffs, base_name: str
) -> _OverlapCheck:
    from ci_lint.gate_trust import _surfaces_for, glob_matches  # noqa: PLC0415

    surfaces = _surfaces_for(repo, main_sha, resolved)
    for path in diffs.main_paths:
        policy_hit = _matches_any(path, _POLICY_SURFACES_EXACT, _POLICY_SURFACES_GLOBS)
        if policy_hit is not None:
            return _OverlapCheck(False, "overlap-rerun", f"{base_name} modifies policy surface {path} ({policy_hit})")
        surface_hit = next((pat for pat in surfaces if path == pat or glob_matches(pat, path)), None)
        if surface_hit is not None:
            return _OverlapCheck(False, "overlap-rerun", f"{base_name} modifies trust surface {path} ({surface_hit})")
    main_cc = next((p for p in diffs.main_paths if _matches_any(p, _CROSS_CUTTING_EXACT, _CROSS_CUTTING_GLOBS)), None)
    pr_cc = next((p for p in diffs.pr_paths if _matches_any(p, _CROSS_CUTTING_EXACT, _CROSS_CUTTING_GLOBS)), None)
    if main_cc is not None and pr_cc is not None:
        return _OverlapCheck(
            False,
            "overlap-rerun",
            f"both {base_name} ({main_cc}) and PR ({pr_cc}) modify cross-cutting manifest/config",
        )
    return _OverlapCheck(True, "ok", "")


def _lane_ecosystems(lane_id: str, tools: tuple[str, ...], definition: Definition | None) -> frozenset[str]:
    ecos: set[str] = set()
    if set(tools) & _RUST_TOOLS or lane_id == "rust":
        ecos.add("rust")
    if set(tools) & _PYTHON_TOOLS or lane_id in ("py-static", "python"):
        ecos.add("python")
    if definition is not None:
        for gate in definition.gates_of_lane(lane_id):
            eco = gate.path.split("/", 1)[0]
            if eco in ("rust", "python"):
                ecos.add(eco)
    return frozenset(ecos)


def _ecosystem_manifest_hit(path: str, ecosystems: frozenset[str]) -> bool:
    if "rust" in ecosystems and _matches_any(path, _RUST_MANIFEST_EXACT, _RUST_MANIFEST_GLOBS) is not None:
        return True
    return "python" in ecosystems and _matches_any(path, _PYTHON_MANIFEST_EXACT, ()) is not None


def _gate_lane_paths(
    paths: tuple[str, ...], lane: LaneConfig, base: GateConfig, ecosystems: frozenset[str]
) -> tuple[str, ...]:
    from ci_lint.lane_cache import TreeEntry, lane_inputs  # noqa: PLC0415

    entries = [TreeEntry(path, "") for path in paths]
    matched = {entry.path for entry in lane_inputs(entries, lane, base.run, base.source)}
    matched.update(path for path in paths if _ecosystem_manifest_hit(path, ecosystems))
    return tuple(sorted(matched))


def _check_gate_lanes_overlap(resolved: _BaseTrust, diffs: _MergeDiffs, base_name: str) -> _OverlapCheck:
    assert resolved.base is not None
    for lane in resolved.base.lanes:
        ecosystems = _lane_ecosystems(lane.id, lane.tools, resolved.definition)
        main_hits = _gate_lane_paths(diffs.main_paths, lane, resolved.base, ecosystems)
        pr_hits = _gate_lane_paths(diffs.pr_paths, lane, resolved.base, ecosystems)
        if main_hits and pr_hits:
            return _OverlapCheck(
                False,
                "overlap-rerun",
                f"lane {lane.id} overlaps between {base_name} ({main_hits[0]}) and PR ({pr_hits[0]})",
            )
    return _OverlapCheck(True, "ok", f"disjoint across {len(resolved.base.lanes)} lane(s)")


def _yaml_str_list(raw: object) -> tuple[str, ...]:
    if not isinstance(raw, list):
        return ()
    return tuple(item for item in raw if isinstance(item, str))


def _skip_lane_ids(definition: Definition, skip_jobs: tuple[str, ...]) -> tuple[str, ...]:
    lanes: list[str] = []
    for job in skip_jobs:
        mapped = definition.job(job)
        if mapped is None:
            continue
        for gate_path in mapped.gates:
            gate = definition.gate(gate_path)
            if gate is not None and gate.lane not in lanes:
                lanes.append(gate.lane)
    return tuple(lanes)


def _load_standalone_lanes(
    repo: Path, rev: str, definition: Definition, skip_jobs: tuple[str, ...]
) -> tuple[_StandaloneLaneSpec, ...]:
    from ci_lint.attestations import DEFINITION_FILE  # noqa: PLC0415
    from ci_lint.local_gate import GitError, _git  # noqa: PLC0415
    from ci_lint.mini_yaml import MiniYamlError, parse  # noqa: PLC0415

    try:
        doc = parse(_git(repo, "show", f"{rev}:{DEFINITION_FILE}"))
    except (GitError, MiniYamlError):
        return ()
    raw_lanes = doc.get("lanes") if isinstance(doc, dict) else None
    lanes_map = raw_lanes if isinstance(raw_lanes, dict) else {}
    lane_ids = _skip_lane_ids(definition, skip_jobs)
    specs: list[_StandaloneLaneSpec] = []
    for lane_id in lane_ids:
        body = lanes_map.get(lane_id)
        body_dict = body if isinstance(body, dict) else {}
        inputs = _yaml_str_list(body_dict.get("inputs"))
        run_tokens = tuple(tok.removeprefix("./") for tok in _yaml_str_list(body_dict.get("run")))
        specs.append(_StandaloneLaneSpec(lane_id, inputs, run_tokens, _lane_ecosystems(lane_id, (), definition)))
    return tuple(specs)


def _standalone_lane_paths(paths: tuple[str, ...], spec: _StandaloneLaneSpec) -> tuple[str, ...]:
    from ci_lint.gate_trust import glob_matches  # noqa: PLC0415

    if not spec.inputs:
        return paths
    matched = [
        path
        for path in paths
        if path in spec.run_tokens
        or _ecosystem_manifest_hit(path, spec.ecosystems)
        or any(path == pat or glob_matches(pat, path) for pat in spec.inputs)
    ]
    return tuple(sorted(matched))


def _check_standalone_lanes_overlap(
    repo: Path, main_sha: str, resolved: _BaseTrust, diffs: _MergeDiffs, base_name: str
) -> _OverlapCheck:
    if resolved.definition is None:
        return _OverlapCheck(False, "overlap-rerun", "no declared lane boundaries to prove disjointness")
    specs = _load_standalone_lanes(repo, main_sha, resolved.definition, resolved.trust.skip)
    if not specs:
        return _OverlapCheck(False, "overlap-rerun", "no declared lanes to prove disjointness")
    for spec in specs:
        main_hits = _standalone_lane_paths(diffs.main_paths, spec)
        pr_hits = _standalone_lane_paths(diffs.pr_paths, spec)
        if main_hits and pr_hits:
            return _OverlapCheck(
                False,
                "overlap-rerun",
                f"lane {spec.lane_id} overlaps between {base_name} ({main_hits[0]}) and PR ({pr_hits[0]})",
            )
    return _OverlapCheck(True, "ok", f"disjoint across {len(specs)} lane(s)")


def _check_lane_disjointness(
    repo: Path, main_sha: str, resolved: _BaseTrust, diffs: _MergeDiffs, base_name: str
) -> _OverlapCheck:
    surface_check = _check_main_surfaces_and_configs(repo, main_sha, resolved, diffs, base_name)
    if not surface_check.ok:
        return surface_check
    if resolved.base is not None and resolved.base.lanes:
        return _check_gate_lanes_overlap(resolved, diffs, base_name)
    return _check_standalone_lanes_overlap(repo, main_sha, resolved, diffs, base_name)


def _parse_main_run(raw: JsonValue, slug: str, main_sha: str, wf_path: str) -> _WorkflowRunSummary | None:
    if not isinstance(raw, dict):
        return None
    if raw.get("path") != wf_path or raw.get("head_sha") != main_sha:
        return None
    event = raw.get("event")
    if event not in ("push", "merge_group") or raw.get("status") != "completed":
        return None
    head_repo = _text(raw, "head_repository", "full_name")
    if head_repo is not None and head_repo.casefold() != slug.casefold():
        return None
    conclusion = raw.get("conclusion")
    run_id = _int_field(raw, "id")
    created_at = raw.get("created_at")
    if not isinstance(conclusion, str) or not conclusion or run_id is None or not isinstance(created_at, str):
        return None
    return _WorkflowRunSummary(created_at, run_id, str(event), conclusion)


def _newest_decisive_run(runs: list[_WorkflowRunSummary], event_name: str) -> _WorkflowRunSummary | None:
    decisive = [r for r in runs if r.event == event_name and r.conclusion not in _NO_SIGNAL_CONCLUSIONS]
    if not decisive:
        return None
    decisive.sort(key=lambda r: (r.created_at, r.run_id), reverse=True)
    return decisive[0]


def _check_workflow_main_runs(
    raw_runs: list[JsonValue], slug: str, main_sha: str, wf_path: str
) -> _MainVerification | None:
    matched = [summary for raw in raw_runs if (summary := _parse_main_run(raw, slug, main_sha, wf_path)) is not None]
    push_run = _newest_decisive_run(matched, "push")
    queue_run = _newest_decisive_run(matched, "merge_group")
    if push_run is not None and push_run.conclusion != "success":
        return _MainVerification(
            False,
            "main-unverified",
            f"{wf_path} push run {push_run.run_id} on {main_sha[:12]} concluded {push_run.conclusion!r}",
        )
    if queue_run is not None and queue_run.conclusion != "success" and push_run is None:
        return _MainVerification(
            False,
            "main-unverified",
            f"{wf_path} merge_group run {queue_run.run_id} on {main_sha[:12]} concluded {queue_run.conclusion!r}",
        )
    if push_run is None and queue_run is None:
        return None
    return _MainVerification(True, "main-ci-green", wf_path)


def _check_main_ci_runs(
    slug: str, main_sha: str, workflows: tuple[str, ...], *, fetch: FetchStatusFn, token: str
) -> _MainVerification | None:
    path = f"/repos/{slug}/actions/runs?head_sha={main_sha}&per_page=100"
    try:
        status, body = fetch(f"{_API}{path}", token)
    except GitHubApiError as exc:
        raise _Unreadable(str(exc)) from exc
    if status >= 500:
        raise _Unreadable(f"GET {path} -> HTTP {status}")
    if status != 200 or not isinstance(body, dict):
        return None
    raw_runs = body.get("workflow_runs")
    if not isinstance(raw_runs, list):
        return None
    all_green = True
    for wf_path in workflows:
        verdict = _check_workflow_main_runs(raw_runs, slug, main_sha, wf_path)
        if verdict is None:
            all_green = False
        elif not verdict.verified:
            return verdict
    if all_green:
        return _MainVerification(
            True, "main-ci-green", f"main parent {main_sha[:12]} has green CI for {', '.join(workflows)}"
        )
    return None


def _main_commit_attested(repo: Path, main_sha: str, resolved: _BaseTrust) -> _MainVerification:
    from ci_lint.attestations import decide_jobs, verify_commit  # noqa: PLC0415
    from ci_lint.gate_trust import _check_head_proof  # noqa: PLC0415

    proof = _check_head_proof(repo, main_sha, resolved)
    if not proof.ok:
        return _MainVerification(
            False, "main-unverified", f"main parent {main_sha[:12]} has no green CI and is unattested ({proof.reason})"
        )
    if resolved.definition is not None:
        ages: dict[str, float] = {entry.lane: entry.max_age_hours for entry in resolved.definition.lane_max_ages}
        if resolved.base is not None:
            ages.update({lane.id: lane.max_age_hours for lane in resolved.base.lanes})
        commit = verify_commit(repo, main_sha, resolved.definition, max_age_hours=ages)
        decisions = decide_jobs(resolved.definition, resolved.trust.skip, head_trusted=True, commit=commit)
        lacking = next((item for item in decisions if not item.skip), None)
        if lacking is not None:
            return _MainVerification(
                False,
                "main-unverified",
                f"main parent {main_sha[:12]} attestation does not cover {lacking.job} ({lacking.reason})",
            )
    return _MainVerification(True, "main-attested", f"main parent {main_sha[:12]} carries valid fresh attestations")


def _verify_main_parent(
    repo: Path, event: MergeGroupEvent, resolved: _BaseTrust, *, fetch: FetchStatusFn, token: str
) -> _MainVerification:
    workflows = tuple(sorted({f".github/workflows/{job.split(':', 1)[0]}" for job in resolved.trust.skip}))
    if not workflows:
        return _MainVerification(False, "main-unverified", "base trust declares no skip workflows")
    ci_result = _check_main_ci_runs(event.repo_slug, event.base_sha, workflows, fetch=fetch, token=token)
    if ci_result is not None:
        return ci_result
    return _main_commit_attested(repo, event.base_sha, resolved)


def _check_compositional(
    repo: Path,
    event: MergeGroupEvent,
    ref: QueueRef,
    facts: _GroupFacts,
    *,
    fetch: FetchStatusFn,
    token: str,
) -> _CompositionalCheck:
    from ci_lint.attestations import definition_problems  # noqa: PLC0415
    from ci_lint.gate_trust import _resolve_base_trust  # noqa: PLC0415

    diffs = _collect_merge_diffs(repo, event.base_sha, facts.pr_head, event.head_sha)
    if diffs is None:
        return _CompositionalCheck(
            False, "tree-mismatch", f"cannot compute merge-base between {event.base_sha[:12]} and {facts.pr_head[:12]}"
        )
    purity = _check_merge_purity(diffs)
    if not purity.ok:
        return _CompositionalCheck(False, purity.reason, purity.detail)
    for side, rev in (("base", event.base_sha), ("head", facts.pr_head)):
        problems = definition_problems(repo, rev)
        if problems:
            return _CompositionalCheck(
                False, f"invalid-{side}-policy", f"ci-attestations.yml on the {side} is invalid: {problems[0].message}"
            )
    resolved = _resolve_base_trust(repo, event.base_sha)
    if resolved is None:
        return _CompositionalCheck(
            False, "not-opted-in", "the base commit does not enable [gate.trust] or standalone ci-attestations.yml jobs"
        )
    disjoint = _check_lane_disjointness(repo, event.base_sha, resolved, diffs, ref.base)
    if not disjoint.ok:
        return _CompositionalCheck(False, disjoint.reason, disjoint.detail)
    try:
        main_ver = _verify_main_parent(repo, event, resolved, fetch=fetch, token=token)
    except _Unreadable as exc:
        return _CompositionalCheck(False, "queue-unreadable", f"GitHub API unreadable, failing closed: {exc}")
    if not main_ver.verified:
        return _CompositionalCheck(False, main_ver.reason, main_ver.detail)
    return _CompositionalCheck(
        True,
        "compositional-queue-trust",
        f"{len(diffs.main_paths)} {ref.base} path(s) disjoint from {len(diffs.pr_paths)} PR path(s) "
        f"({disjoint.detail}; {main_ver.detail})",
    )


def _build_pr_input(
    pull: dict[str, JsonValue],
    pr_head: str,
    base_sha: str,
    *,
    external_receipts: tuple[ExternalPrReceipt, ...] = (),
    base_anchor: BaseAnchor | None = None,
) -> TrustInput:
    raw_labels = pull.get("labels")
    labels = tuple(
        str(label["name"])
        for label in (raw_labels if isinstance(raw_labels, list) else [])
        if isinstance(label, dict) and isinstance(label.get("name"), str)
    )
    return TrustInput(
        event="pull_request",
        head_sha=pr_head,
        base_sha=base_sha,  # the queue base owns the policy, as a PR base does
        author_association=_text(pull, "author_association"),
        head_repo=_text(pull, "head", "repo", "full_name"),
        base_repo=_text(pull, "base", "repo", "full_name"),
        labels=labels,
        author_login=_text(pull, "user", "login"),
        author_id=author_id(pull),
        author_type=_text(pull, "user", "type"),
        external_receipts=external_receipts,
        base_anchor=base_anchor,
    )


def _resolve_inexact(
    repo: Path,
    event: MergeGroupEvent,
    ref: QueueRef,
    facts: _GroupFacts,
    pr_input: TrustInput,
    *,
    fetch: FetchStatusFn,
    token: str,
) -> _CompositionalCheck | MergeGroupDecision:
    assert facts.inexact is not None
    inexact = facts.inexact
    result = lane_inputs_unchanged(
        repo, event.base_sha, facts.pr_head, event.head_sha, pr_tree=facts.pr_tree, queue_tree=facts.queue_tree
    )
    if result.unchanged:
        return _CompositionalCheck(True, "trusted", f" (lane inputs unchanged after {inexact.reason}: {result.detail})")
    if inexact.reason != "tree-mismatch" or not _is_two_parent_merge(
        repo, event.head_sha, event.base_sha, facts.pr_head, facts.parents
    ):
        return _no(inexact.reason, f"{inexact.detail}; {result.detail}, run everything", ref.pr, pr_input)
    comp = _check_compositional(repo, event, ref, facts, fetch=fetch, token=token)
    if not comp.ok:
        return _no(comp.reason, f"{inexact.detail}; {comp.detail}, run everything", ref.pr, pr_input)
    return _CompositionalCheck(True, "compositional-queue-trust", f" (compositional trust: {comp.detail})")


def _validate_queue_event(event_name: str, event: MergeGroupEvent | None) -> QueueRef | MergeGroupDecision:
    if event_name != "merge_group":
        return _no("not-merge-group", f"event '{event_name}' never reuses through the merge-queue path")
    if event is None:
        return _no("queue-unreadable", "the merge_group payload lacks head_ref/head_sha/base_sha")
    ref = parse_queue_ref(event.head_ref)
    if ref is None:
        return _no("queue-ref-unparseable", f"{event.head_ref!r} is not gh-readonly-queue/<base>/pr-<N>-<sha>")
    if not (_SHA.match(event.head_sha) and _SHA.match(event.base_sha)):
        return _no("queue-unreadable", "merge_group head_sha/base_sha are not commit SHAs", ref.pr)
    if ref.base_sha != event.base_sha:
        return _no("multi-pr-group", f"queue ref base {ref.base_sha[:12]} != group base {event.base_sha[:12]}", ref.pr)
    return ref


def _relation_text(credit: str, granted_reason: str) -> str:
    if not credit:
        return "== queue tree"
    if granted_reason == "compositional-queue-trust":
        return "compositionally disjoint with queue base"
    return "inputs == queue inputs"


def _resolve_queue_base_anchor(
    repo: Path,
    event: MergeGroupEvent,
    *,
    fetch: FetchStatusFn,
    token: str,
    explicit_anchor: BaseAnchor | None,
) -> BaseAnchor | None:
    if explicit_anchor is not None:
        return explicit_anchor
    from ci_lint.gate_trust import _resolve_base_trust  # noqa: PLC0415

    resolved = _resolve_base_trust(repo, event.base_sha)
    if resolved is None or resolved.definition is None or resolved.definition.proof_policy is None:
        return None
    workflows = tuple(sorted({f".github/workflows/{job.split(':', 1)[0]}" for job in resolved.trust.skip}))
    if not workflows:
        return None
    return verify_base_anchor_from_api(event.repo_slug, event.base_sha, workflows, fetch=fetch, token=token)


def decide_merge_group(
    repo: Path,
    event_name: str,
    event: MergeGroupEvent | None,
    *,
    fetch: FetchStatusFn,
    token: str,
    external_receipts: tuple[ExternalPrReceipt, ...] = (),
    base_anchor: BaseAnchor | None = None,
) -> MergeGroupDecision:
    ref = _validate_queue_event(event_name, event)
    if isinstance(ref, MergeGroupDecision):
        return ref
    assert event is not None
    facts = _read_group(event, ref, fetch=fetch, token=token)
    if isinstance(facts, MergeGroupDecision):
        return facts
    resolved_anchor = _resolve_queue_base_anchor(repo, event, fetch=fetch, token=token, explicit_anchor=base_anchor)
    pr_input = _build_pr_input(
        facts.pull,
        facts.pr_head,
        event.base_sha,
        external_receipts=external_receipts,
        base_anchor=resolved_anchor,
    )
    pr_input = resolve_write_access(pr_input, fetch=fetch, token=token)
    credit = ""
    granted_reason = "trusted"
    if facts.inexact is not None:
        resolved = _resolve_inexact(repo, event, ref, facts, pr_input, fetch=fetch, token=token)
        if isinstance(resolved, MergeGroupDecision):
            return resolved
        credit = resolved.detail
        granted_reason = resolved.reason
    inner = decide(repo, pr_input)
    relation = _relation_text(credit, granted_reason)
    detail = f"PR #{ref.pr} head {facts.pr_head[:12]} tree {facts.pr_tree[:12]} {relation}{credit}: {inner.detail}"
    reason = granted_reason if inner.trusted else inner.reason
    return MergeGroupDecision(
        TrustDecision(inner.trusted, inner.would_trust, reason, detail), pr_input, ref.pr, facts.pr_tree
    )
