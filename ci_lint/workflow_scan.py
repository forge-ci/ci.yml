"""Discover and parse workflow / composite-action YAML files.

Shared by rule groups 2-5 (workflows, shell budget, tools, secrets), so the
YAML-fallback-order concern (`ci_lint.yaml_io`) lives in exactly one place.
"""

from __future__ import annotations

import json
import re
import tempfile
from collections import deque
from dataclasses import dataclass, field
from enum import Enum
from pathlib import Path
from typing import TypedDict, cast

from ci_lint import mini_yaml
from ci_lint.proc import run_captured
from ci_lint.yaml_io import LoadResult, LoadStatus, YamlValue, load_yaml_file, yaml_tooling_available

_REMOTE_ONLY_MARKER = "CI_REMOTE_ONLY"
_VERIFY_STEP_TOKEN = "local-gate verify"
_REMOTE_MARKER_KEY_RE = re.compile(r"""(?<![A-Za-z0-9_])['"]?CI_REMOTE_ONLY['"]?\s*:""")
_LOCAL_USES_INLINE_RE = re.compile(
    r"""(?<![A-Za-z0-9_])['"]?uses['"]?\s*:\s*['"]?(\./\.github/workflows/[^\s'",}]+)['"]?"""
)
_BLOCK_SCALAR_RE = re.compile(r"(?::|\s*-)\s*[|>][+-]?\d*[+-]?\s*$")
_YAML_ALIAS_OR_MERGE_RE = re.compile(r"(?:^-\s+<<\s*:|^<<\s*:|[{,]\s*<<\s*:|:\s+[&*][A-Za-z_][A-Za-z0-9_-]*(?:\s|$))")
_DOC_START_MARKERS: frozenset[str] = frozenset({"---"})
_DOC_END_MARKERS: frozenset[str] = frozenset({"..."})


class _WorkflowKey(Enum):
    JOBS = "jobs"
    USES = "uses"
    RUN = "run"


@dataclass(frozen=True)
class _KeyValue:
    key: str
    rest: str


class _StdlibStepWire(TypedDict):
    run: str


class _StdlibJobWire(TypedDict, total=False):
    uses: str
    env: dict[str, str]
    steps: list[_StdlibStepWire]


class _StdlibWorkflowWire(TypedDict):
    jobs: dict[str, _StdlibJobWire]


@dataclass(frozen=True)
class _StdlibStep:
    run: str

    def to_wire(self) -> _StdlibStepWire:
        return {"run": self.run}


@dataclass
class _StdlibJob:
    job_id: str
    uses: str | None = None
    remote_only: bool = False
    has_verify: bool = False

    def to_wire(self) -> _StdlibJobWire:
        out: _StdlibJobWire = {}
        if self.uses is not None:
            out["uses"] = self.uses
        if self.remote_only:
            env_map: dict[str, str] = {}
            env_map[_REMOTE_ONLY_MARKER] = "stdlib"
            out["env"] = env_map
        if self.has_verify:
            out["steps"] = [_StdlibStep(_VERIFY_STEP_TOKEN).to_wire()]
        return out


@dataclass(frozen=True)
class _StdlibWorkflow:
    jobs: tuple[_StdlibJob, ...]

    def to_wire(self) -> _StdlibWorkflowWire:
        return {"jobs": {job.job_id: job.to_wire() for job in self.jobs}}


@dataclass
class _StdlibScanState:
    saw_content: bool = False
    saw_doc_start: bool = False
    saw_jobs: bool = False
    in_jobs: bool = False
    job_indent: int | None = None
    prop_indent: int | None = None
    block_indent: int | None = None
    block_is_run: bool = False
    current_job: _StdlibJob | None = None
    jobs: list[_StdlibJob] = field(default_factory=list)


def _parse_workflow_key(raw: str) -> _WorkflowKey | None:
    try:
        return _WorkflowKey(raw)
    except ValueError:
        return None


def _strip_yaml_comment(raw: str) -> str:
    quote = ""
    i = 0
    n = len(raw)
    while i < n:
        ch = raw[i]
        if quote:
            if quote == '"' and ch == "\\" and i + 1 < n:
                i += 2
                continue
            if ch == quote:
                if quote == "'" and i + 1 < n and raw[i + 1] == "'":
                    i += 2
                    continue
                quote = ""
        elif ch in ("'", '"'):
            quote = ch
        elif ch == "#" and (i == 0 or raw[i - 1] in (" ", "\t")):
            return raw[:i].rstrip()
        i += 1
    return raw.rstrip()


def _unquote_scalar(token: str) -> str:
    val = token.strip()
    if len(val) >= 2 and val[0] == "'" and val[-1] == "'":
        return val[1:-1].replace("''", "'")
    if len(val) >= 2 and val[0] == '"' and val[-1] == '"':
        return val[1:-1].replace('\\"', '"').replace("\\\\", "\\")
    return val


def _split_mapping_line(stripped: str) -> _KeyValue | None:
    quote = ""
    for idx, ch in enumerate(stripped):
        if quote:
            if ch == quote:
                quote = ""
            continue
        if ch in ("'", '"'):
            quote = ch
        elif ch == ":" and (idx + 1 == len(stripped) or stripped[idx + 1] == " "):
            key = _unquote_scalar(stripped[:idx])
            return _KeyValue(key, stripped[idx + 1 :].strip()) if key else None
    return None


def _is_run_key_line(stripped: str) -> bool:
    candidate = stripped[2:].lstrip() if stripped.startswith("- ") else stripped
    split = _split_mapping_line(candidate)
    return split is not None and _parse_workflow_key(split.key) is _WorkflowKey.RUN


def _scan_inline_job_flow(job: _StdlibJob, rest: str) -> None:
    if not (rest.startswith("{") and rest.endswith("}")):
        raise ValueError("base workflow policy cannot be parsed")
    if _REMOTE_MARKER_KEY_RE.search(rest) is not None:
        job.remote_only = True
    uses_match = _LOCAL_USES_INLINE_RE.search(rest)
    if uses_match is not None:
        job.uses = uses_match.group(1)
    if _VERIFY_STEP_TOKEN in rest:
        job.has_verify = True


def _handle_top_level_line(state: _StdlibScanState, stripped: str) -> None:
    state.in_jobs = False
    state.current_job = None
    state.job_indent = None
    state.prop_indent = None
    split = _split_mapping_line(stripped)
    if split is not None and _parse_workflow_key(split.key) is _WorkflowKey.JOBS:
        if split.rest:
            raise ValueError("base workflow policy cannot be parsed")
        state.saw_jobs = True
        state.in_jobs = True
        return
    if _BLOCK_SCALAR_RE.search(stripped) is not None:
        state.block_indent = 0
        state.block_is_run = False


def _handle_job_header_line(state: _StdlibScanState, stripped: str) -> None:
    if stripped.startswith("- ") or stripped == "-":
        raise ValueError("base workflow policy cannot be parsed")
    split = _split_mapping_line(stripped)
    if split is None:
        raise ValueError("base workflow policy cannot be parsed")
    job = _StdlibJob(job_id=split.key)
    state.jobs.append(job)
    state.current_job = job
    state.prop_indent = None
    if split.rest:
        _scan_inline_job_flow(job, split.rest)


def _handle_job_body_line(state: _StdlibScanState, indent: int, stripped: str) -> None:
    job = state.current_job
    if job is None:
        raise ValueError("base workflow policy cannot be parsed")
    if state.prop_indent is None:
        state.prop_indent = indent
    is_run = _is_run_key_line(stripped)
    if _BLOCK_SCALAR_RE.search(stripped) is not None:
        if not is_run and _REMOTE_MARKER_KEY_RE.search(stripped) is not None:
            job.remote_only = True
        state.block_indent = indent
        state.block_is_run = is_run
        return
    if is_run:
        if _VERIFY_STEP_TOKEN in stripped:
            job.has_verify = True
        return
    if _REMOTE_MARKER_KEY_RE.search(stripped) is not None:
        job.remote_only = True
    if indent == state.prop_indent:
        split = _split_mapping_line(stripped)
        if split is not None and _parse_workflow_key(split.key) is _WorkflowKey.USES and split.rest:
            job.uses = _unquote_scalar(split.rest)


def _advance_block_scalar(state: _StdlibScanState, raw: str) -> bool:
    if state.block_indent is None:
        return False
    if not raw.strip():
        return True
    indent = len(raw) - len(raw.lstrip(" "))
    if indent > state.block_indent:
        if state.block_is_run and state.current_job is not None and _VERIFY_STEP_TOKEN in raw:
            state.current_job.has_verify = True
        return True
    state.block_indent = None
    state.block_is_run = False
    return False


def _scan_jobs_section_line(state: _StdlibScanState, indent: int, stripped: str) -> None:
    if state.job_indent is None:
        state.job_indent = indent
    if indent < state.job_indent:
        raise ValueError("base workflow policy cannot be parsed")
    if indent == state.job_indent:
        _handle_job_header_line(state, stripped)
    else:
        _handle_job_body_line(state, indent, stripped)


def _handle_doc_marker(state: _StdlibScanState, stripped: str) -> bool:
    if stripped in _DOC_END_MARKERS:
        raise ValueError("base workflow policy cannot be parsed")
    if stripped not in _DOC_START_MARKERS:
        return False
    if state.saw_doc_start or state.saw_content:
        raise ValueError("base workflow policy cannot be parsed")
    state.saw_doc_start = True
    return True


def _scan_workflow_line(state: _StdlibScanState, raw: str) -> None:
    if _advance_block_scalar(state, raw):
        return
    if "\t" in raw[: len(raw) - len(raw.lstrip())]:
        raise ValueError("base workflow policy cannot be parsed")
    body = _strip_yaml_comment(raw)
    stripped = body.lstrip(" ")
    if not stripped or _handle_doc_marker(state, stripped):
        return
    state.saw_content = True
    if _YAML_ALIAS_OR_MERGE_RE.search(stripped) is not None:
        raise ValueError("base workflow policy cannot be parsed")
    indent = len(body) - len(stripped)
    if indent == 0:
        _handle_top_level_line(state, stripped)
    elif state.in_jobs:
        _scan_jobs_section_line(state, indent, stripped)
    elif _BLOCK_SCALAR_RE.search(stripped) is not None:
        state.block_indent = indent
        state.block_is_run = False


def parse_workflow_stdlib(text: str) -> LoadResult:
    """Fail-closed stdlib-only parser for workflow provenance (`CI_REMOTE_ONLY`,
    local `uses: ./.github/workflows/...` callees, and `local-gate verify` steps)
    used when neither PyYAML nor `yq` is installed."""
    stripped_doc = text.lstrip()
    if not stripped_doc:
        raise ValueError("base workflow policy cannot be parsed")
    if stripped_doc.startswith("{"):
        try:
            parsed_json: object = json.loads(stripped_doc)
        except ValueError as exc:
            raise ValueError("base workflow policy cannot be parsed") from exc
        if not isinstance(parsed_json, dict):
            raise ValueError("base workflow policy cannot be parsed")
        return LoadResult(LoadStatus.OK, cast(YamlValue, parsed_json), None)
    try:
        parsed_mini = mini_yaml.parse(text)
    except mini_yaml.MiniYamlError:
        parsed_mini = None
    if isinstance(parsed_mini, dict):
        return LoadResult(LoadStatus.OK, parsed_mini, None)
    state = _StdlibScanState()
    for raw in text.splitlines():
        _scan_workflow_line(state, raw)
    if not state.saw_jobs:
        raise ValueError("base workflow policy cannot be parsed")
    wire = _StdlibWorkflow(tuple(state.jobs)).to_wire()
    return LoadResult(LoadStatus.OK, cast(YamlValue, wire), None)


@dataclass(frozen=True)
class _WorkflowEntry:
    basename: str
    repo_path: str


@dataclass(frozen=True)
class _WorkflowIndex:
    entries: tuple[_WorkflowEntry, ...]

    def lookup(self, basename: str) -> str | None:
        for entry in self.entries:
            if entry.basename == basename:
                return entry.repo_path
        return None

    def all_paths(self) -> tuple[str, ...]:
        return tuple(entry.repo_path for entry in self.entries)


def _available_workflow_paths(ls_tree_stdout: str) -> _WorkflowIndex:
    entries: list[_WorkflowEntry] = []
    for name in ls_tree_stdout.split("\0"):
        path = Path(name)
        if path.parent.as_posix() == ".github/workflows" and path.suffix in (".yml", ".yaml"):
            entries.append(_WorkflowEntry(basename=path.name, repo_path=name))
    return _WorkflowIndex(tuple(entries))


def _initial_workflow_queue(index: _WorkflowIndex, only_workflows: frozenset[str] | None) -> deque[str]:
    if only_workflows is None:
        return deque(index.all_paths())
    out: deque[str] = deque()
    for wf in sorted(only_workflows):
        target = index.lookup(wf)
        if target is not None:
            out.append(target)
    return out


def parse_local_workflow_callees(loaded: LoadResult) -> tuple[str, ...]:
    """Extract basenames of local `./.github/workflows/...` reusable workflow callees."""
    callees: list[str] = []
    for job in jobs_of(as_dict(loaded.document)).values():
        uses = job.get("uses")
        if isinstance(uses, str) and uses.startswith("./.github/workflows/"):
            callee = Path(uses.split("@", 1)[0]).name
            if callee and callee not in callees:
                callees.append(callee)
    return tuple(callees)


def _enqueue_local_callees(
    loaded: LoadResult,
    index: _WorkflowIndex,
    seen: set[str],
    pending: deque[str],
) -> None:
    for callee in parse_local_workflow_callees(loaded):
        target = index.lookup(callee)
        if target is not None and target not in seen:
            seen.add(target)
            pending.append(target)


def _parse_workflow_source(staged: Path, source_text: str, *, use_yaml_tooling: bool) -> LoadResult:
    if use_yaml_tooling:
        staged.write_text(source_text, encoding="utf-8")
        loaded = load_yaml_file(staged)
        if loaded.status != LoadStatus.OK or not isinstance(loaded.document, dict):
            raise ValueError("base workflow policy cannot be parsed")
        return loaded
    return parse_workflow_stdlib(source_text)


@dataclass(frozen=True)
class ParsedYamlFile:
    path: str  # repo-relative, forward-slash
    document: YamlValue | None
    status: LoadStatus
    reason: str | None


def _rel(repo_root: Path, path: Path) -> str:
    return path.relative_to(repo_root).as_posix()


def discover_workflow_files(repo_root: Path) -> list[Path]:
    wf_dir = repo_root / ".github" / "workflows"
    if not wf_dir.is_dir():
        return []
    out = sorted(p for p in wf_dir.iterdir() if p.is_file() and p.suffix in (".yml", ".yaml"))
    return out


def discover_composite_actions(repo_root: Path) -> list[Path]:
    out: list[Path] = []
    actions_dir = repo_root / ".github" / "actions"
    if actions_dir.is_dir():
        out.extend(sorted(actions_dir.rglob("action.yml")))
        out.extend(sorted(actions_dir.rglob("action.yaml")))
    root_action = repo_root / "action.yml"
    if root_action.is_file():
        out.append(root_action)
    root_action_yaml = repo_root / "action.yaml"
    if root_action_yaml.is_file():
        out.append(root_action_yaml)
    return out


def load(repo_root: Path, path: Path) -> ParsedYamlFile:
    result = load_yaml_file(path)
    return ParsedYamlFile(
        path=_rel(repo_root, path),
        document=result.document,
        status=result.status,
        reason=result.reason,
    )


def load_workflows(repo_root: Path) -> list[ParsedYamlFile]:
    return [load(repo_root, p) for p in discover_workflow_files(repo_root)]


def load_workflows_at(
    repo_root: Path,
    rev: str,
    *,
    only_workflows: frozenset[str] | None = None,
) -> tuple[ParsedYamlFile, ...]:
    """Read immutable base workflows through the existing YAML loader (or
    fail-closed stdlib provenance parser when PyYAML and `yq` are absent).

    When `only_workflows` is provided (workflow basenames such as `{"ci.yml"}`),
    only those workflows and any local `./.github/workflows/*.yml` callees they
    transitively reference via `uses:` are read from Git.

    Refuse unavailable or unparseable source; never substitute the checkout.
    """
    if re.fullmatch(r"[0-9a-f]{40}", rev) is None:
        raise ValueError("workflow policy requires an exact Git commit")
    listed = run_captured(["git", "ls-tree", "-r", "-z", "--name-only", rev, "--", ".github/workflows"], cwd=repo_root)
    if not listed.ok:
        raise ValueError("base workflows unavailable")
    index = _available_workflow_paths(listed.stdout)
    pending = _initial_workflow_queue(index, only_workflows)
    seen: set[str] = set(pending)
    use_yaml_tooling = yaml_tooling_available()
    files: list[ParsedYamlFile] = []
    with tempfile.TemporaryDirectory(prefix="ci-base-workflows-") as scratch:
        staged = Path(scratch) / "workflow.yml"
        while pending:
            name = pending.popleft()
            source = run_captured(["git", "show", f"{rev}:{name}"], cwd=repo_root)
            if not source.ok:
                raise ValueError("base workflow unavailable")
            loaded = _parse_workflow_source(staged, source.stdout, use_yaml_tooling=use_yaml_tooling)
            files.append(ParsedYamlFile(name, loaded.document, loaded.status, loaded.reason))
            _enqueue_local_callees(loaded, index, seen, pending)
    return tuple(files)


def load_composite_actions(repo_root: Path) -> list[ParsedYamlFile]:
    return [load(repo_root, p) for p in discover_composite_actions(repo_root)]


def as_dict(value: YamlValue) -> dict[str, YamlValue]:
    return value if isinstance(value, dict) else {}


def as_list(value: YamlValue) -> list[YamlValue]:
    return value if isinstance(value, list) else []


def get_on_section(doc: dict[str, YamlValue]) -> dict[str, YamlValue]:
    """The `on:` trigger section, robust to YAML 1.1's "Norway problem": a
    bare `on:` key parses as the boolean `True` under PyYAML's safe_load
    (and often ends up as the string "true" once round-tripped through
    `yq -o=json`). Try every form before giving up."""

    value: YamlValue = None
    found = False
    for key in ("on", True, "true", "True"):
        if key in doc:
            value = doc[key]
            found = True
            break
    if not found:
        return {}
    if isinstance(value, dict):
        return value
    if isinstance(value, list):
        return {str(v): None for v in value}
    if isinstance(value, str):
        return {value: None}
    return {}


def jobs_of(doc: dict[str, YamlValue]) -> dict[str, dict[str, YamlValue]]:
    jobs = doc.get("jobs")
    if not isinstance(jobs, dict):
        return {}
    return {k: v for k, v in jobs.items() if isinstance(v, dict)}


def steps_of(job: dict[str, YamlValue]) -> list[dict[str, YamlValue]]:
    steps = job.get("steps")
    if not isinstance(steps, list):
        return []
    return [s for s in steps if isinstance(s, dict)]
