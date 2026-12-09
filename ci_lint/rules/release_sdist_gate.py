"""REL-011: release workflow Python archive version-prefix & sdist pre-publish gating.

Motivating incident: forge-ci/soldr Auto Release 48209124151 (soldr#4202):

1. Direct version-tag interpolation into Python archive filenames:
   A release workflow step interpolated a version/tag expression directly into
   a Python sdist or wheel filename, e.g.
   `dist/soldr-${{ needs.prepare.outputs.version }}.tar.gz`. When tags or
   prepare outputs carry a leading `v` (like `v0.9.66`), PEP 440 archive
   filenames omit the `v` (`soldr-0.9.66.tar.gz`), so the interpolated path
   (`soldr-v0.9.66.tar.gz`) does not exist.

2. Unpaired sdist gating before GitHub Release publication:
   A release workflow had a `build_sdist` (or sdist build/smoke) job gating
   `publish-pypi`, while the GitHub Release `publish` job omitted `build_sdist`
   from its `needs:` (or listed it under `if: always() ...` without checking
   `needs.<sdist>.result`). When `build_sdist` failed, `publish` still ran and
   minted an immutable GitHub Release tag before PyPI publication failed.

Static precheck & `ci-lint local-gate lint`: scans release workflows (tag-push
or primary-artifact publishing workflows plus local reusable workflows they
call). A same-line `# ci-lint: allow REL-011 <reason>` on the step line or job
header/`needs:`/`if:` line excuses a deliberate exception.
"""

from __future__ import annotations

import re
from collections.abc import Iterator
from dataclasses import dataclass
from pathlib import Path

from ci_lint.finding import Finding
from ci_lint.rules.forge_quick import _job_lines
from ci_lint.rules.release_channels import _release_scope, _strings
from ci_lint.rules.release_recompute import reachable_from_release
from ci_lint.rules.test_invocations import allowed, logical_lines, raw_lines_of, with_yaml_comment
from ci_lint.workflow_scan import ParsedYamlFile, as_dict, jobs_of, load_workflows, steps_of
from ci_lint.yaml_io import LoadStatus, YamlValue

RULE = "REL-011"
POLICY = "docs/policy-general.md#release-sdist-version-prefix-and-pre-publish-gating-rel-011"

# Python archive filenames with a direct `${{ ... }}` version interpolation:
# - sdist: `<name>-${{ <expr> }}.tar.gz` (no target triple between expr and .tar.gz)
# - wheel: `<name>-${{ <expr> }}(-<tags>)?.whl`
_PY_ARCHIVE_EXPR_RE = re.compile(
    r"(?<![A-Za-z0-9_])([A-Za-z0-9_.-]+)-\$\{\{\s*([^}]+?)\s*\}\}"
    r"(?:\.tar\.gz|(?:-[A-Za-z0-9_.*-]+)?\.whl)\b"
)

# Expressions that commonly carry a leading `v` (e.g. `v0.9.66`).
_TAG_OR_VERSION_EXPR_RE = re.compile(
    r"^(?:"
    r"github\.ref_name"
    r"|github\.event\.release\.tag_name"
    r"|inputs\.(?:version|tag|tag_name|release_tag)"
    r"|needs\.[A-Za-z0-9_-]+\.outputs\.(?:version|tag|tag_name|release_tag|ref_name)"
    r")$"
)

# Expressions that explicitly strip a leading `v` or normalize to PEP 440.
_SAFE_EXPR_HINT_RE = re.compile(
    r"\breplace\s*\(|\bstartsWith\s*\(|\blstrip\b"
    r"|\.(?:bare_version|version_no_v|pep440_version|pypi_version|crate_version|clean_version|raw_version)\b",
    re.IGNORECASE,
)

_PYPI_PUBLISH_RE = re.compile(
    r"pypa/gh-action-pypi-publish|\btwine\s+upload\b|\bmaturin\s+(?:publish|upload)\b",
    re.IGNORECASE,
)
_GH_RELEASE_PUBLISH_RE = re.compile(
    r"softprops/action-gh-release|actions/create-release"
    r"|\bgh\s+release\s+(?:create|upload)\b"
    r"|\brelease_publish\.py\s+(?:create-draft|publish|ensure-tag)\b",
    re.IGNORECASE,
)
_SDIST_JOB_RE = re.compile(r"(?:^|[_-])sdist(?:$|[_-])|\bsdist\b", re.IGNORECASE)
_DEV_CHANNEL_IF_RE = re.compile(r"inputs\.channel\s*==\s*['\"]dev['\"]")
_ALWAYS_RE = re.compile(r"\balways\s*\(\s*\)")


@dataclass(frozen=True)
class _ArchiveMatch:
    archive: str
    expr: str


@dataclass(frozen=True)
class _GatedSdist:
    sdist_id: str
    pypi_id: str


def _needs_of(job: dict[str, YamlValue]) -> tuple[str, ...]:
    raw = job.get("needs")
    if isinstance(raw, str) and raw.strip():
        return (raw.strip(),)
    if isinstance(raw, list):
        return tuple(item.strip() for item in raw if isinstance(item, str) and item.strip())
    return ()


def _is_v_prefixed_expr(expr: str) -> bool:
    compact = re.sub(r"\s+", "", expr)
    if _SAFE_EXPR_HINT_RE.search(expr):
        return False
    return _TAG_OR_VERSION_EXPR_RE.match(compact) is not None


def _iter_archive_interpolations(text: str) -> Iterator[_ArchiveMatch]:
    for match in _PY_ARCHIVE_EXPR_RE.finditer(text):
        expr = match.group(2).strip()
        if _is_v_prefixed_expr(expr):
            yield _ArchiveMatch(match.group(0), expr)


def _check_archive_version_interp(wf: ParsedYamlFile, raw_lines: list[str]) -> list[Finding]:
    findings: list[Finding] = []
    for job_id, job in jobs_of(as_dict(wf.document)).items():
        if not reachable_from_release(job.get("if")):
            continue
        for step_idx, step in enumerate(steps_of(job)):
            if not reachable_from_release(step.get("if")):
                continue
            run_text = step.get("run")
            if not isinstance(run_text, str):
                continue
            for line in logical_lines(run_text):
                raw_line = with_yaml_comment(line, raw_lines)
                if allowed(raw_line, RULE):
                    continue
                for hit in _iter_archive_interpolations(line):
                    findings.append(
                        Finding(
                            rule=RULE,
                            path=wf.path,
                            message=(
                                f"jobs.{job_id}.steps[{step_idx}] directly interpolates "
                                f"`${{{{ {hit.expr} }}}}` into Python archive filename `{hit.archive}`; "
                                "when tags or outputs carry a leading `v` (e.g. `v0.9.66`), PEP 440 "
                                "sdist/wheel filenames omit `v` (`<pkg>-0.9.66.tar.gz`) and the path breaks"
                            ),
                            fix=(
                                "pass `--dist <dir>` and normalize the tag (`lstrip('v')`) inside the "
                                "script, use a glob (`dist/*.tar.gz` / `dist/*.whl`), or interpolate an "
                                "explicitly stripped PEP 440 output; or excuse with "
                                f"`# ci-lint: allow {RULE} <reason>` ({POLICY})"
                            ),
                        )
                    )
    return findings


def _is_pypi_publish_job(job_id: str, job: dict[str, YamlValue]) -> bool:
    text = "\n".join(_strings(job))
    if _PYPI_PUBLISH_RE.search(text):
        return True
    lower = job_id.lower()
    return "pypi" in lower and ("publish" in lower or "upload" in lower)


def _is_sdist_job(job_id: str, job: dict[str, YamlValue]) -> bool:
    if _is_pypi_publish_job(job_id, job):
        return False
    name = job.get("name")
    name_str = name if isinstance(name, str) else ""
    return bool(_SDIST_JOB_RE.search(job_id) or _SDIST_JOB_RE.search(name_str))


def _is_gh_release_publish_job(job_id: str, job: dict[str, YamlValue]) -> bool:
    if _is_pypi_publish_job(job_id, job):
        return False
    lower = job_id.lower()
    if lower.startswith(("dev_", "dev-")):
        return False
    cond = job.get("if")
    if isinstance(cond, str) and _DEV_CHANNEL_IF_RE.search(cond):
        return False
    text = "\n".join(_strings(job))
    return _GH_RELEASE_PUBLISH_RE.search(text) is not None


def _job_allows_rule(text: str, job_id: str) -> bool:
    loc = _job_lines(text, job_id)
    if allowed(loc.header_raw, RULE):
        return True
    lines = text.splitlines()
    if loc.header_line is None:
        return False
    # Check job-level `needs:` / `if:` lines before `steps:`.
    for idx in range(loc.header_line, min(len(lines), loc.header_line + 40)):
        line = lines[idx]
        if re.match(r"^\s{2}[A-Za-z0-9_-]+\s*:", line):
            break
        if re.match(r"^\s{4}steps\s*:", line):
            break
        if allowed(line, RULE):
            return True
    return False


def _checks_sdist_result(cond: YamlValue, sdist_job: str) -> bool:
    if not isinstance(cond, str) or not _ALWAYS_RE.search(cond):
        return True
    pattern = re.compile(rf"\bneeds\.{re.escape(sdist_job)}\.result\b")
    return pattern.search(cond) is not None


def _gated_sdist_jobs(doc: dict[str, YamlValue]) -> list[_GatedSdist]:
    jobs = jobs_of(doc)
    sdist_jobs = [jid for jid, job in jobs.items() if _is_sdist_job(jid, job)]
    if not sdist_jobs:
        return []
    pypi_jobs = {jid: _needs_of(job) for jid, job in jobs.items() if _is_pypi_publish_job(jid, job)}
    gated: list[_GatedSdist] = []
    for sdist_id in sdist_jobs:
        for pypi_id, pypi_needs in pypi_jobs.items():
            if sdist_id in pypi_needs:
                gated.append(_GatedSdist(sdist_id, pypi_id))
                break
    return gated


def _sdist_gate_finding(
    wf_path: str,
    gh_id: str,
    gh_job: dict[str, YamlValue],
    line: int | None,
    gate: _GatedSdist,
) -> Finding | None:
    gh_needs = _needs_of(gh_job)
    if gate.sdist_id not in gh_needs:
        return Finding(
            rule=RULE,
            path=wf_path,
            line=line,
            message=(
                f"GitHub Release job '{gh_id}' omits sdist job '{gate.sdist_id}' from `needs:`, "
                f"even though '{gate.sdist_id}' gates PyPI publish job '{gate.pypi_id}'; an sdist "
                "failure can mint an immutable GitHub Release tag before PyPI fails"
            ),
            fix=(
                f"add `{gate.sdist_id}` to `jobs.{gh_id}.needs` (and check "
                f"`needs.{gate.sdist_id}.result == 'success'` in `if:` when using `always()`) "
                f"so an sdist failure blocks GitHub Release publication ({POLICY})"
            ),
        )
    if not _checks_sdist_result(gh_job.get("if"), gate.sdist_id):
        return Finding(
            rule=RULE,
            path=wf_path,
            line=line,
            message=(
                f"GitHub Release job '{gh_id}' lists '{gate.sdist_id}' in `needs:` with "
                f"`if: always() ...` but omits `needs.{gate.sdist_id}.result` from `if:`; "
                f"a failed '{gate.sdist_id}' still allows '{gh_id}' to mint an immutable release"
            ),
            fix=(
                f"require `needs.{gate.sdist_id}.result == 'success'` (plus any explicit "
                f"promotion-skip branch) in `jobs.{gh_id}.if` ({POLICY})"
            ),
        )
    return None


def _check_sdist_pre_publish_gate(wf: ParsedYamlFile, text: str) -> list[Finding]:
    doc = as_dict(wf.document)
    jobs = jobs_of(doc)
    gated_sdists = _gated_sdist_jobs(doc)
    if not gated_sdists:
        return []
    sdist_ids = {g.sdist_id for g in gated_sdists}
    findings: list[Finding] = []
    for gh_id, gh_job in jobs.items():
        if gh_id in sdist_ids or not _is_gh_release_publish_job(gh_id, gh_job):
            continue
        if not reachable_from_release(gh_job.get("if")) or _job_allows_rule(text, gh_id):
            continue
        loc = _job_lines(text, gh_id)
        for gate in gated_sdists:
            finding = _sdist_gate_finding(wf.path, gh_id, gh_job, loc.header_line, gate)
            if finding is not None:
                findings.append(finding)
    return findings


def check_rel_011(repo_root: Path) -> list[Finding]:
    """REL-011: release sdist/wheel version-prefix interpolation & pre-publish gating."""

    workflows = [wf for wf in load_workflows(repo_root) if wf.status == LoadStatus.OK]
    findings: list[Finding] = []
    for wf in _release_scope(workflows):
        raw_lines = raw_lines_of(repo_root / wf.path)
        text = "\n".join(raw_lines)
        findings.extend(_check_archive_version_interp(wf, raw_lines))
        findings.extend(_check_sdist_pre_publish_gate(wf, text))
    return findings
