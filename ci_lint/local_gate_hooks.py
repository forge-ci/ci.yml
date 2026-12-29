"""Pre-push attestation checks and git hook management for `ci_lint.local_gate`."""

from __future__ import annotations

import shlex
import subprocess
import sys
from dataclasses import dataclass, field
from pathlib import Path
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from ci_lint.local_gate import GateConfig


@dataclass(frozen=True)
class PushCheck:
    exit_code: int
    problems: list[str]
    # Unattested heads admitted by an explicit WIP reason (ci.yml#406).
    wip: list[str] = field(default_factory=list)
    # Unattested heads let through because the pushed policy is `mode = "shadow"`.
    shadow: list[str] = field(default_factory=list)
    # Unattested heads let through because no declared lane reads any changed
    # path (soldr#4195). Reported, never silent.
    inert: list[str] = field(default_factory=list)
    # True when a checked head's policy leaves `mode` to the shadow default.
    mode_defaulted: bool = False
    # Unattested heads admitted under deprecated `mode = "enforce"` (ci.yml#597).
    deprecated_enforce: list[str] = field(default_factory=list)


def tampered_attestation_problems(repo: Path, sha: str) -> tuple[str, ...]:
    """Return problems for any unreadable record or bad-stamp Ci-Attestation / Ci-Proof on `sha`.

    Missing client attestations are allowed (client attestation is optional),
    but tamper-evidence stays fail-closed when a record is present and
    unreadable or its stamp does not match (ci.yml#597, ci.yml#701, soldr#5579).
    """
    from ci_lint import local_gate as _lg  # noqa: PLC0415
    from ci_lint.attestations import parse_trailers as parse_attestation_trailers  # noqa: PLC0415
    from ci_lint.attestations import unreadable_records  # noqa: PLC0415
    from ci_lint.proof_v3 import tampered_proof_problems  # noqa: PLC0415

    try:
        message = _lg._git(repo, "log", "-1", "--format=%B", sha)
    except _lg.GitError:
        return ()
    problems = list(unreadable_records(message))
    for item in parse_attestation_trailers(message):
        if item.attestation is not None and item.attestation.compute_stamp() != item.attestation.stamp:
            problems.append(f"{item.attestation.gate}: bad-stamp: stamp does not match the record")
    for err in tampered_proof_problems(repo, sha):
        if err not in problems:
            problems.append(err)
    return tuple(problems)


def _publication_problems(repo: Path, sha: str, config: GateConfig) -> tuple[str, ...]:
    """Enrolled consumers publish fresh gate proof from the outgoing tree."""
    if config.replay is None or not config.replay.qualified or not config.replay.provider_query:
        return ()
    if not config.lanes:
        return ("enrolled publication requires declared gate lanes",)
    from ci_lint.attestations import MISSING, VALID  # noqa: PLC0415
    from ci_lint.attestations import load_definition as load_attestation_definition  # noqa: PLC0415
    from ci_lint.attestations import verify_commit as verify_gate_attestations  # noqa: PLC0415

    definition = load_attestation_definition(repo, rev=sha, lanes=tuple(lane.id for lane in config.lanes))
    if definition is None or definition.definition is None:
        return ("enrolled publication requires ci-attestations.yml in the outgoing commit",)
    if definition.findings:
        return tuple(f"outgoing attestation definition: {finding.message}" for finding in definition.findings)
    required_lanes = {lane.id for lane in config.lanes if not lane.optional}
    required = {gate.path for gate in definition.definition.gates if gate.lane in required_lanes}
    commit = verify_gate_attestations(
        repo, sha, definition.definition, max_age_hours={lane.id: lane.max_age_hours for lane in config.lanes}
    )
    problems = tuple(f"malformed gate attestation: {message}" for message in commit.malformed)
    return problems + tuple(
        f"{status.gate}: {status.state}: {status.detail}"
        for status in commit.statuses
        if status.state != VALID and (status.gate in required or status.state != MISSING)
    )


def _commit_exists(repo: Path, sha: str) -> bool:
    from ci_lint import local_gate as _lg  # noqa: PLC0415

    try:
        _lg._git(repo, "rev-parse", "--verify", "--quiet", f"{sha}^{{commit}}")
    except _lg.GitError:
        return False
    return True


def _default_branch_refs(repo: Path, remote: str | None) -> list[str]:
    """Candidate refs for the remote's default branch: origin/HEAD, then the
    pushed-to remote's HEAD/main/master, then origin's main/master."""

    names = ["origin"] + ([remote] if remote and remote != "origin" else [])
    refs = [f"refs/remotes/{name}/HEAD" for name in names]
    refs += [f"refs/remotes/{name}/{branch}" for name in names for branch in ("main", "master")]
    return [ref for ref in refs if _commit_exists(repo, ref)]


def _remote_bases(repo: Path, local_sha: str, remote_sha: str, remote: str | None) -> list[str]:
    """Every commit whose policy the push is judged against besides its own:
    the remote tip when it is known locally, AND the merge-base of the
    *pushed* commit (not HEAD) with the remote's default branch."""
    from ci_lint import local_gate as _lg  # noqa: PLC0415

    bases: list[str] = []
    if remote_sha != _lg.ZERO_SHA and _commit_exists(repo, remote_sha):
        bases.append(remote_sha)
    for ref in _default_branch_refs(repo, remote):
        try:
            merge_base = _lg._git(repo, "merge-base", ref, local_sha).strip()
        except _lg.GitError:
            continue
        if merge_base:
            bases.append(merge_base)
            break
    return bases


def _no_lane_work(repo: Path, sha: str, config: GateConfig) -> str | None:
    """Reason when every declared lane already holds a fresh pass for `sha`."""
    from ci_lint import local_gate as _lg  # noqa: PLC0415
    from ci_lint.lane_cache import (  # noqa: PLC0415 -- GATE-007 lane cache
        ToolVersions,
        lane_key,
        lookup,
        tree_entries,
        tree_file,
    )
    from ci_lint.workflow_replay_runtime import query_execution_pins  # noqa: PLC0415

    if not config.lanes:
        return None
    try:
        entries = tree_entries(repo, sha)
        ci_toml = tree_file(repo, sha, "ci.toml")
        pins = query_execution_pins(repo, config.replay)
    except (OSError, ValueError, subprocess.TimeoutExpired, _lg.GitError):
        return None
    versions = ToolVersions()
    query = config.replay.provider_query if config.replay else ()
    for lane in config.lanes:
        key = lane_key(
            entries,
            lane,
            gate_run=(*config.run, *query),
            gate_source=config.source,
            versions=versions,
            provider=pins,
            ci_toml=ci_toml,
        )
        if lookup(repo, lane, key.key) is None:
            return None
    return (
        f"every declared gate lane ({len(config.lanes)}) already holds a fresh pass for this exact "
        "tree; the gate would execute nothing"
    )


def _push_inert_reason(
    repo: Path, local_sha: str, remote_sha: str, remote: str | None, config: GateConfig
) -> str | None:
    """soldr#4195: the inert-change reason for a pushed head, or None."""
    from ci_lint import local_gate as _lg  # noqa: PLC0415

    bases = _remote_bases(repo, local_sha, remote_sha, remote)
    if bases:
        reason = None
        for base in bases:
            reason = _lg.inert_change(repo, base, local_sha, config)
            if reason is None:
                break
        if reason is not None:
            return reason
    return _no_lane_work(repo, local_sha, config)


def hook_script(launcher: str, *, remote_probe: bool = True) -> str:
    # The launcher names the interpreter that installed the hook, which under
    # `uvx` is a temporary path inside uv's cache. uv garbage-collects that
    # cache, so the hook silently stops gating every later push once the
    # interpreter is gone -- the worst failure a gate can have. Probe the
    # launcher first and refuse loudly if it died, rather than exec'ing a
    # missing binary and failing opaquely at push time.
    #
    # The probe is `local-gate --help`, not `--version`: `--version` is not a
    # valid ci_lint invocation (argparse rejects it with exit 2), so probing on
    # it would report every healthy hook as broken.
    from ci_lint import local_gate as _lg  # noqa: PLC0415

    probe = f"{launcher} local-gate --help >/dev/null 2>&1"
    lines = [
        "#!/bin/sh",
        _lg.HOOK_MARKER.rstrip("\n"),
        f"if ! {probe}; then",
        '  echo "ci-lint local-gate: this pre-push hook can no longer run ci-lint." >&2',
        '  echo "  The interpreter that installed it was probably a temporary uv/venv path." >&2',
        '  echo "  Reinstall with a durable launcher, for example:" >&2',
        '  echo "    ci-lint local-gate install-hook --force --launcher \\"env PYTHONPATH=/path/to/ci.yml python3 -m ci_lint\\"" >&2',
        '  echo "  or run the gate by hand before pushing: ci-lint local-gate run" >&2',
        "  exit 1",
        "fi",
    ]
    if remote_probe:
        # ci.yml#580: a ci-lint older than forge-ci/ci.yml 2773dbf ignores
        # CI_LINT_GATE_REMOTE and runs the whole gate on the workstation
        # without saying so. Agents run gates with this hook's launcher, so
        # when remote gating is requested and the launcher lacks it, say so.
        lines += [
            'case "$(printf %s "${CI_LINT_GATE_REMOTE:-}" | tr -d "[:space:]" | tr "[:upper:]" "[:lower:]")" in',
            "  ''|0|off|local|false|no) ;;",
            f"  *) if ! {launcher} local-gate run --help 2>/dev/null | grep -q CI_LINT_GATE_REMOTE; then",
            '       echo "ci-lint local-gate: CI_LINT_GATE_REMOTE is set but this hook\'s ci-lint predates remote gates" >&2',
            '       echo "  (forge-ci/ci.yml 2773dbf); its local-gate run would gate on this machine." >&2',
            '       echo "  Reinstall the hook from a current ci-lint: ci-lint local-gate install-hook --force" >&2',
            "     fi ;;",
            "esac",
        ]
    lines += [
        f'exec {launcher} local-gate check-push "$@"',
        "",
    ]
    return "\n".join(lines)


def default_launcher() -> str:
    package_parent = Path(__file__).resolve().parent.parent
    return f"env PYTHONPATH={shlex.quote(str(package_parent))} {shlex.quote(sys.executable)} -m ci_lint"


@dataclass(frozen=True)
class HookInstall:
    exit_code: int
    message: str


_HOOK_TAIL = ' local-gate check-push "$@"'


def _is_managed_header(text: str) -> bool:
    """The ci-lint marker must be a header line (the first few lines), not a
    comment or string further down some other tool's hook."""
    from ci_lint import local_gate as _lg  # noqa: PLC0415

    return any(line.startswith(_lg.HOOK_MARKER_PREFIX) for line in text.splitlines()[:3])


def _is_pristine(text: str) -> bool:
    """True when `text` is exactly what `hook_script` generates for the
    launcher it names."""

    for line in text.splitlines():
        if line.startswith("exec ") and line.endswith(_HOOK_TAIL):
            launcher = line[len("exec ") : -len(_HOOK_TAIL)]
            return text in (hook_script(launcher), hook_script(launcher, remote_probe=False))
    return False


def _backup(hook: Path, existing: str) -> str:
    from ci_lint import local_gate as _lg  # noqa: PLC0415

    backup = hook.with_name(hook.name + _lg.CUSTOM_BACKUP_SUFFIX)
    note = f"; replaced an earlier backup at {backup}" if backup.exists() else f"; saved the old hook as {backup}"
    backup.write_text(existing, encoding="utf-8")
    backup.chmod(0o755)
    return note


def install_hook(repo: Path, launcher: str, *, force: bool = False) -> HookInstall:
    from ci_lint import local_gate as _lg  # noqa: PLC0415

    try:
        hooks_dir = Path(_lg._git(repo, "rev-parse", "--git-path", "hooks").strip())
    except _lg.GitError as exc:
        return HookInstall(2, f"local-gate hook install: {exc}")
    if not hooks_dir.is_absolute():
        hooks_dir = repo / hooks_dir
    hook = hooks_dir / "pre-push"
    existing = hook.read_text(encoding="utf-8", errors="replace") if hook.exists() else None
    managed = existing is not None and _is_managed_header(existing)
    edited = managed and existing is not None and not _is_pristine(existing)
    if existing is not None and (not managed or edited) and not force:
        what = "was edited after ci-lint installed it" if managed else "was not installed by ci-lint"
        return HookInstall(
            1,
            f"local-gate hook install: {hook} {what}; call `local-gate check-push` from it yourself, "
            f"or pass --force to replace it (with --force, the old hook is kept as {hook.name}{_lg.CUSTOM_BACKUP_SUFFIX})",
        )
    script = hook_script(launcher)
    if existing == script:
        return HookInstall(0, f"local-gate hook install: {hook} is already current")
    hooks_dir.mkdir(parents=True, exist_ok=True)
    note = _backup(hook, existing) if existing is not None and (not managed or edited) else ""
    hook.write_text(script, encoding="utf-8")
    hook.chmod(0o755)
    verb = "refreshed" if managed else "wrote"
    return HookInstall(0, f"local-gate hook install: {verb} {hook}{note}")
