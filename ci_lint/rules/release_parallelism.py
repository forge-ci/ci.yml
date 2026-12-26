# pyright: strict
"""REL-015 (forge-ci/soldr#5465, #5468): ban hardcoded `CARGO_BUILD_JOBS <= 2`
or `SOLDR_JOBS <= 2` on `FORGE_CI` / Dell release jobs.

Legacy hosted-runner OOM workarounds (`CARGO_BUILD_JOBS: "2"` / `SOLDR_JOBS: "2"`
excused with `# ci-lint: allow GEN-012`) silently throttle 16-to-64-core Dell
`FORGE_CI` release runners down to 2 cores, inflating release wall time by
3x-5x. Release jobs targeting `FORGE_CI` / Dell runners must rely on adaptive
memory admission and swap headroom rather than hardcoding `<= 2` build jobs.

Eagerly parses release workflow `env:` blocks and shell assignments into frozen
`ReleaseJobCapEntry` records, then evaluates them with pure decision logic.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from enum import Enum
from pathlib import Path

from ci_lint.finding import Finding, Status
from ci_lint.rules.release_channels import is_release_workflow
from ci_lint.rules.release_forge_cache import is_forge_routed
from ci_lint.rules.release_recompute import reachable_from_release
from ci_lint.rules.test_invocations import allowed, raw_lines_of
from ci_lint.workflow_scan import ParsedYamlFile, as_dict, jobs_of, load_workflows, steps_of
from ci_lint.yaml_io import LoadStatus, YamlValue

RULE = "REL-015"
POLICY = "docs/policy-general.md#no-low-build-job-caps-on-forge-ci-release-jobs-rel-015"
MAX_FORBIDDEN_JOBS = 2

_SHELL_ASSIGN_RE = re.compile(r"\b(?:export\s+)?(?P<var>CARGO_BUILD_JOBS|SOLDR_JOBS)\s*=\s*['\"]?(?P<val>\d+)['\"]?\b")
_YAML_VAR_LINE_RE = re.compile(
    r'^\s*(?:-\s+)?["\']?(?P<var>CARGO_BUILD_JOBS|SOLDR_JOBS)["\']?\s*:\s*["\']?(?P<val>\d+)["\']?'
)
_FORGE_ENV_HINT_RE = re.compile(r"\b(?:FORGE_CI|FORGE_COOK|FORGE_POOL_LABELS|FORGE_CACHE)\b")


class ParallelismVar(Enum):
    """Build parallelism env variable capped in a release workflow."""

    CARGO_BUILD_JOBS = "CARGO_BUILD_JOBS"
    SOLDR_JOBS = "SOLDR_JOBS"


class EnvScope(Enum):
    """Location of a hardcoded build-parallelism cap."""

    WORKFLOW = "workflow"
    JOB = "job"
    STEP = "step"
    RUN_SCRIPT = "run"


@dataclass(frozen=True)
class ReleaseJobCapEntry:
    """Eagerly parsed build-job cap in a release workflow."""

    workflow_path: str
    job_id: str | None
    scope: EnvScope
    var: ParallelismVar
    cap_value: int
    targets_forge_ci: bool
    line: int | None
    allowed_rel_015: bool


def _parse_int_cap(value: YamlValue) -> int | None:
    if isinstance(value, bool):
        return None
    if isinstance(value, int):
        return value
    if isinstance(value, str):
        stripped = value.strip().strip("'\"")
        if stripped.isdigit():
            return int(stripped)
    return None


def _job_targets_forge_ci(job: dict[str, YamlValue], workflow_has_forge_env: bool) -> bool:
    if is_forge_routed(job.get("runs-on")):
        return True
    job_env = as_dict(job.get("env"))
    if any(_FORGE_ENV_HINT_RE.search(key) for key in job_env):
        return True
    for step in steps_of(job):
        run = step.get("run")
        if isinstance(run, str) and ("forge_env.py" in run or _FORGE_ENV_HINT_RE.search(run)):
            return True
    if workflow_has_forge_env:
        runs_on = job.get("runs-on")
        if isinstance(runs_on, str) and "ubuntu" in runs_on.lower():
            return True
    return False


@dataclass(frozen=True)
class _CapLineInfo:
    line: int | None
    allowed_rel_015: bool


def _find_var_line(raw_lines: list[str], var_name: str, cap_value: int, start_line: int = 1) -> _CapLineInfo:
    for idx in range(max(0, start_line - 1), len(raw_lines)):
        raw = raw_lines[idx]
        code, _, _comment = raw.partition("#")
        m_yaml = _YAML_VAR_LINE_RE.match(code)
        if m_yaml and m_yaml.group("var") == var_name and int(m_yaml.group("val")) == cap_value:
            return _CapLineInfo(line=idx + 1, allowed_rel_015=allowed(raw, RULE))
        m_shell = _SHELL_ASSIGN_RE.search(code)
        if m_shell and m_shell.group("var") == var_name and int(m_shell.group("val")) == cap_value:
            return _CapLineInfo(line=idx + 1, allowed_rel_015=allowed(raw, RULE))
    return _CapLineInfo(line=None, allowed_rel_015=False)


def _find_job_start_line(raw_lines: list[str], job_id: str) -> int:
    pattern = re.compile(rf"^\s+{re.escape(job_id)}\s*:")
    for idx, line in enumerate(raw_lines, start=1):
        if pattern.match(line):
            return idx
    return 1


def _entries_from_env_map(
    wf_path: str,
    job_id: str | None,
    scope: EnvScope,
    env_map: dict[str, YamlValue],
    targets_forge: bool,
    raw_lines: list[str],
    start_line: int,
) -> list[ReleaseJobCapEntry]:
    out: list[ReleaseJobCapEntry] = []
    for var in ParallelismVar:
        if var.value not in env_map:
            continue
        cap = _parse_int_cap(env_map[var.value])
        if cap is None:
            continue
        info = _find_var_line(raw_lines, var.value, cap, start_line)
        out.append(
            ReleaseJobCapEntry(
                workflow_path=wf_path,
                job_id=job_id,
                scope=scope,
                var=var,
                cap_value=cap,
                targets_forge_ci=targets_forge,
                line=info.line,
                allowed_rel_015=info.allowed_rel_015,
            )
        )
    return out


def _entries_from_run_script(
    wf_path: str,
    job_id: str,
    run_text: str,
    targets_forge: bool,
    raw_lines: list[str],
    start_line: int,
) -> list[ReleaseJobCapEntry]:
    out: list[ReleaseJobCapEntry] = []
    for raw_line in run_text.splitlines():
        code, _, _comment = raw_line.partition("#")
        for match in _SHELL_ASSIGN_RE.finditer(code):
            var = ParallelismVar(match.group("var"))
            cap = int(match.group("val"))
            info = _find_var_line(raw_lines, var.value, cap, start_line)
            out.append(
                ReleaseJobCapEntry(
                    workflow_path=wf_path,
                    job_id=job_id,
                    scope=EnvScope.RUN_SCRIPT,
                    var=var,
                    cap_value=cap,
                    targets_forge_ci=targets_forge,
                    line=info.line,
                    allowed_rel_015=info.allowed_rel_015 or allowed(raw_line, RULE),
                )
            )
    return out


def _rel_015_workflows(workflows: list[ParsedYamlFile]) -> list[ParsedYamlFile]:
    """Release workflows plus local reusable callees invoked for actual build/release work (skipping `route_only: true`)."""

    by_path = {wf.path: wf for wf in workflows}
    pending = [wf for wf in workflows if is_release_workflow(wf.document)]
    seen: dict[str, ParsedYamlFile] = {}
    while pending:
        wf = pending.pop()
        if wf.path in seen:
            continue
        seen[wf.path] = wf
        for job in jobs_of(as_dict(wf.document)).values():
            uses = job.get("uses")
            if not (isinstance(uses, str) and uses.startswith("./.github/workflows/")):
                continue
            with_map = as_dict(job.get("with"))
            if with_map.get("route_only") is True:
                continue
            callee = uses[2:].split("@", 1)[0]
            if callee in by_path and reachable_from_release(job.get("if")):
                pending.append(by_path[callee])
    return list(seen.values())


def parse_release_parallelism_entries(wf: ParsedYamlFile, raw_lines: list[str]) -> tuple[ReleaseJobCapEntry, ...]:
    """Eagerly extract build-parallelism env caps from one release workflow."""

    if wf.status != LoadStatus.OK or wf.document is None:
        return ()
    doc = as_dict(wf.document)
    wf_env = as_dict(doc.get("env"))
    wf_has_forge_env = any(_FORGE_ENV_HINT_RE.search(k) for k in wf_env)
    all_jobs = jobs_of(doc)
    any_forge_job = any(_job_targets_forge_ci(j, wf_has_forge_env) for j in all_jobs.values())

    entries: list[ReleaseJobCapEntry] = []
    entries.extend(_entries_from_env_map(wf.path, None, EnvScope.WORKFLOW, wf_env, any_forge_job, raw_lines, 1))
    for job_id, job in all_jobs.items():
        targets_forge = _job_targets_forge_ci(job, wf_has_forge_env)
        start_line = _find_job_start_line(raw_lines, job_id)
        entries.extend(
            _entries_from_env_map(
                wf.path, job_id, EnvScope.JOB, as_dict(job.get("env")), targets_forge, raw_lines, start_line
            )
        )
        for step in steps_of(job):
            step_env = as_dict(step.get("env"))
            # Throwaway uncached bootstrap steps that explicitly clear `RUSTC_WRAPPER`
            # bypass embedded daemon admission and are exempt from REL-015.
            if step_env.get("RUSTC_WRAPPER") == "":
                continue
            entries.extend(
                _entries_from_env_map(wf.path, job_id, EnvScope.STEP, step_env, targets_forge, raw_lines, start_line)
            )
            run_text = step.get("run")
            if isinstance(run_text, str):
                entries.extend(
                    _entries_from_run_script(wf.path, job_id, run_text, targets_forge, raw_lines, start_line)
                )
    return tuple(entries)


def evaluate_release_parallelism(entries: tuple[ReleaseJobCapEntry, ...]) -> tuple[Finding, ...]:
    """Pure decision logic for REL-015: ban `CARGO_BUILD_JOBS <= 2` / `SOLDR_JOBS <= 2` on FORGE_CI release jobs."""

    findings: list[Finding] = []
    seen_keys: set[str] = set()
    for entry in entries:
        if not entry.targets_forge_ci or entry.cap_value > MAX_FORBIDDEN_JOBS or entry.allowed_rel_015:
            continue
        dedup_key = f"{entry.workflow_path}:{entry.job_id}:{entry.var.value}:{entry.line}"
        if dedup_key in seen_keys:
            continue
        seen_keys.add(dedup_key)
        where = f"job '{entry.job_id}' ({entry.scope.value})" if entry.job_id else "workflow env"
        findings.append(
            Finding(
                rule=RULE,
                path=entry.workflow_path,
                line=entry.line,
                status=Status.VIOLATION,
                message=(
                    f"Forge CI release {where} hardcodes `{entry.var.value}={entry.cap_value}` "
                    f"(<= {MAX_FORBIDDEN_JOBS}), throttling multi-core Dell release runners down to "
                    f"{entry.cap_value} job(s)"
                ),
                fix=(
                    f"remove hardcoded `{entry.var.value} <= {MAX_FORBIDDEN_JOBS}` and rely on adaptive "
                    "memory admission + swap headroom on Forge CI / Dell release runners (or excuse a "
                    f"verified OOM-only lane with `# ci-lint: allow {RULE} <reason>`) ({POLICY})"
                ),
            )
        )
    return tuple(findings)


def check_rel_015(repo_root: Path) -> list[Finding]:
    """REL-015: ban hardcoded `CARGO_BUILD_JOBS <= 2` / `SOLDR_JOBS <= 2` on Forge CI release jobs."""

    workflows = [wf for wf in load_workflows(repo_root) if wf.status == LoadStatus.OK]
    entries: list[ReleaseJobCapEntry] = []
    for wf in _rel_015_workflows(workflows):
        raw_lines = raw_lines_of(repo_root / wf.path)
        entries.extend(parse_release_parallelism_entries(wf, raw_lines))
    return list(evaluate_release_parallelism(tuple(entries)))
