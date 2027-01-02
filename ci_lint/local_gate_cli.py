"""CLI wiring for `ci-lint local-gate ...` (GATE-001..004, zackees/ci.yml#166).
Kept out of ci_lint/cli.py, which only calls `register(sub)`.

    local-gate run          run the declared gate; stamp HEAD with a tree-bound trailer
    local-gate verify       CI side (GATE-003): fail fast on an unattested PR head
    local-gate check-push   git pre-push hook body (reads git's stdin)
    local-gate install-hook write .git/hooks/pre-push calling check-push
    local-gate lint         static GATE-001/002 against the workflows; GATE-016 lint never under bosn
    local-gate first-pass   live GET-only first-push pass rate (GATE-004)

Exit codes: 0 pass, 1 violation/failure, 2 usage or environment error.
"""

from __future__ import annotations

import argparse
import json
import re
import subprocess
import sys
import time
from dataclasses import dataclass, replace
from datetime import datetime, timezone
from pathlib import Path
from typing import TYPE_CHECKING

from ci_lint import _env
from ci_lint._env import EnvKey

if TYPE_CHECKING:
    from ci_lint.attestations import Definition, JobDecision
    from ci_lint.cargo_messages import JsonValue
    from ci_lint.gate_trust import TrustDecision, TrustInput
    from ci_lint.github_api import HttpResult
    from ci_lint.local_gate import GateConfig, RunOutcome, VerifyOutcome

_DEFINITION_FILE = "ci-attestations.yml"
_DEFAULT_FIRST_PASS_TARGET = 0.8
_DEFAULT_FIRST_PASS_MIN_PRS = 5


def default_fetch_status(url: str, token: str) -> HttpResult:
    from ci_lint.github_api import default_fetch_status as _default_fetch_status  # noqa: PLC0415

    return _default_fetch_status(url, token)


def run_gate(
    repo: Path,
    config: GateConfig,
    *,
    stamp: bool = True,
    force: bool = False,
    use_cache: bool = True,
    serial_heavy: bool = False,
) -> RunOutcome:
    from ci_lint.local_gate import run_gate as _run_gate  # noqa: PLC0415

    return _run_gate(
        repo,
        config,
        stamp=stamp,
        force=force,
        use_cache=use_cache,
        serial_heavy=serial_heavy,
    )


def _job_decisions(repo: Path, inp: TrustInput, head_trusted: bool) -> tuple[JobDecision, ...]:
    if not inp.base_sha:
        return ()
    from ci_lint.hosted_attestations import job_decisions as _hosted_job_decisions  # noqa: PLC0415

    return _hosted_job_decisions(repo, inp, head_trusted)


def _config(repo: Path, command: str) -> GateConfig | None:
    from ci_lint.local_gate import load_gate_config  # noqa: PLC0415

    loaded = load_gate_config(repo)
    config = loaded.config
    for finding in loaded.findings:
        print(finding.render(), file=sys.stderr)
    if config is None:
        print(
            f"ci-lint local-gate {command}: no local gate declared (ci.toml [local.gate] or local-gate.toml [gate])",
            file=sys.stderr,
        )
    return config


def _event_payload() -> dict[str, JsonValue]:
    path = _env.get_str(EnvKey.GITHUB_EVENT_PATH)
    if not path or not Path(path).is_file():
        return {}
    try:
        payload = json.loads(Path(path).read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return {}
    return payload if isinstance(payload, dict) else {}


REMOTE_ENV = "CI_LINT_GATE_REMOTE"
REMOTE_TOOL_ENV = "CI_LINT_GATE_REMOTE_TOOL"
_REMOTE_OFF = {"", "0", "off", "local", "false", "no"}
# The hook probes `local-gate run --help` for this marker before a remote
# run, so keep REMOTE_ENV in it (ci.yml#580).
REMOTE_HELP = (
    f"{REMOTE_ENV}=<host> delegates the run to that fleet host through forge-ci/gh-runner's "
    f"scripts/remote-gate.py ({REMOTE_TOOL_ENV} overrides the tool path)"
)
_REMOTE_TOOL = Path("gh-runner") / "scripts" / "remote-gate.py"


def _remote_tool_candidates(repo: Path) -> list[Path]:
    """Where gh-runner's remote-gate.py may live, best first (ci.yml#581):
    a `gh-runner` checkout beside the repository or beside its main checkout
    (worktrees resolve through the shared git dir), then any sibling
    `gh-runner*` clone there (newest remote-gate.py first), then the
    well-known install path `$XDG_DATA_HOME/forge-ci/gh-runner`."""
    from ci_lint.local_gate import GitError, _git  # noqa: PLC0415

    roots = [repo.parent]
    try:
        common = Path(_git(repo, "rev-parse", "--path-format=absolute", "--git-common-dir"))
        if common.parent.parent not in roots:
            roots.append(common.parent.parent)
    except GitError:
        pass
    exact = [root / _REMOTE_TOOL for root in roots]
    siblings: list[Path] = []
    for root in roots:
        try:
            dirs = sorted(d for d in root.iterdir() if d.name.startswith("gh-runner") and d.name != "gh-runner")
        except OSError:
            continue
        siblings.extend(d / "scripts" / "remote-gate.py" for d in dirs)
    found = [c for c in siblings if c.is_file()]
    found.sort(key=lambda c: c.stat().st_mtime, reverse=True)
    data = Path(_env.get_str(EnvKey.XDG_DATA_HOME) or Path.home() / ".local" / "share")
    return [*exact, *found, data / "forge-ci" / _REMOTE_TOOL]


def _remote_tool(repo: Path) -> Path | None:
    """forge-ci/gh-runner's remote-gate.py: $CI_LINT_GATE_REMOTE_TOOL, else the
    first existing `_remote_tool_candidates` entry."""
    explicit = _env.get_str_or(EnvKey.CI_LINT_GATE_REMOTE_TOOL).strip()
    if explicit:
        path = Path(explicit).expanduser()
        return path if path.is_file() else None
    return next((c for c in _remote_tool_candidates(repo) if c.is_file()), None)


def _run_remote(repo: Path, host: str, args: argparse.Namespace) -> int:
    """Opt-in: run this gate on a fleet host through gh-runner's remote-gate.py,
    which runs the same pinned `ci-lint local-gate run` there and resets the
    local branch to the attested head it returns (gh-runner#344)."""
    flags = [name for name in ("no_stamp", "force", "no_cache", "serial_heavy") if getattr(args, name)]
    if flags:
        print(
            f"ci-lint local-gate run: {REMOTE_ENV}={host} does not support "
            + ", ".join("--" + f.replace("_", "-") for f in flags)
            + f"; unset {REMOTE_ENV} to run locally",
            file=sys.stderr,
        )
        return 2
    tool = _remote_tool(repo)
    if tool is None:
        explicit = _env.get_str_or(EnvKey.CI_LINT_GATE_REMOTE_TOOL).strip()
        why = (
            f"{REMOTE_TOOL_ENV}={explicit} is not a file"
            if explicit
            else "none found at:\n" + "\n".join(f"    {c}" for c in _remote_tool_candidates(repo))
        )
        print(
            f"ci-lint local-gate run: {REMOTE_ENV}={host} needs forge-ci/gh-runner's "
            f"scripts/remote-gate.py; {why}\n"
            f"  fix: export {REMOTE_TOOL_ENV}=/path/to/gh-runner/scripts/remote-gate.py\n"
            "  or:  git clone https://github.com/forge-ci/gh-runner ~/.local/share/forge-ci/gh-runner\n"
            f"  (not running the gate locally; unset {REMOTE_ENV} for a local run)",
            file=sys.stderr,
        )
        return 2
    env = _env.without(EnvKey.CI_LINT_GATE_REMOTE, EnvKey.CI_LINT_GATE_REMOTE_TOOL)
    print(f"ci-lint local-gate run: delegating to {host} via {tool}", file=sys.stderr, flush=True)
    try:
        result = subprocess.run(
            ["uv", "run", "--no-project", "python", str(tool), host, str(repo)], env=env, check=False
        )
    except OSError as err:
        print(f"ci-lint local-gate run: cannot start remote-gate: {err}", file=sys.stderr)
        return 2
    return 0 if result.returncode == 0 else 1


def _cmd_run(args: argparse.Namespace) -> int:
    repo = Path(args.repo).resolve()
    config = _config(repo, "run")
    if config is None:
        return 2
    host = _env.get_str_or(EnvKey.CI_LINT_GATE_REMOTE).strip()
    if host.lower() not in _REMOTE_OFF:
        return _run_remote(repo, host, args)
    outcome = run_gate(
        repo,
        config,
        stamp=not args.no_stamp,
        force=args.force,
        use_cache=not args.no_cache,
        serial_heavy=args.serial_heavy,
    )
    print(outcome.message, file=sys.stderr if outcome.exit_code else sys.stdout)
    return outcome.exit_code


def _cmd_push(args: argparse.Namespace) -> int:
    from ci_lint.gate_publish import publish  # noqa: PLC0415

    outcome = publish(Path(args.repo).resolve(), sha=args.sha, remote=args.remote)
    print(outcome.message, file=sys.stderr if outcome.exit_code else sys.stdout)
    return outcome.exit_code


def _python_push_notice(repo: Path, base: str, head: str) -> str | None:
    from ci_lint.python_attestation import require_python_attestation  # noqa: PLC0415

    try:
        return require_python_attestation(repo, base, head)
    except ValueError as exc:
        return str(exc)


@dataclass(frozen=True)
class _BasePolicyResult:
    config: GateConfig | None = None
    error: VerifyOutcome | None = None


def _pr_base_config(repo: Path, config: GateConfig, base_sha: str | None) -> _BasePolicyResult:
    from ci_lint.local_gate import GitError, VerifyOutcome, _git, load_gate_config_at  # noqa: PLC0415

    if base_sha is None or re.fullmatch(r"[0-9a-f]{40}", base_sha) is None:
        return _BasePolicyResult(
            error=VerifyOutcome(2, False, "base-unavailable", "[GATE-003] a valid PR base commit is required")
        )
    try:
        _git(repo, "cat-file", "-e", f"{base_sha}^{{commit}}")
    except GitError:
        return _BasePolicyResult(
            error=VerifyOutcome(
                2, False, "base-unavailable", "[GATE-003] PR base commit is unavailable; fetch full history"
            )
        )
    base_policy = load_gate_config_at(repo, base_sha)
    if base_policy.findings:
        return _BasePolicyResult(
            error=VerifyOutcome(
                2, False, "invalid-base-policy", "\n".join(finding.render() for finding in base_policy.findings)
            )
        )
    # Initial enrollment can have no base declaration. Once adopted, a
    # head cannot weaken mode or exemptions; the base owns both policies.
    return _BasePolicyResult(config=base_policy.config or config)


def _verify_policy(
    repo: Path, config: GateConfig, inp: TrustInput, *, author: str | None, local_replay: bool
) -> VerifyOutcome:
    from ci_lint.local_gate import VerifyOutcome, verify  # noqa: PLC0415

    if local_replay:
        return VerifyOutcome(
            0, False, "local-replay", "[GATE-003] local workflow replay: run checks before creating attestation"
        )
    is_pr = inp.event in ("pull_request", "pull_request_target")
    if is_pr:
        resolved = _pr_base_config(repo, config, inp.base_sha)
        if resolved.error is not None:
            return resolved.error
        assert resolved.config is not None
        config = resolved.config
    outcome = verify(repo, config, sha=inp.head_sha, event=inp.event, author=author, base=inp.base_sha)
    if outcome.exit_code != 0:
        return outcome
    if is_pr and inp.base_sha and inp.head_repo and inp.head_repo == inp.base_repo and outcome.attested:
        notice = _python_push_notice(repo, inp.base_sha, inp.head_sha)
        if notice is not None:
            return VerifyOutcome(0, False, "python-lint-unattested", notice)
    return outcome


def _jobs_trusted(repo: Path, outcome: VerifyOutcome, inp: TrustInput, trusted: bool) -> bool:
    if not trusted:
        return False
    if outcome.state == "python-lint-unattested" and inp.base_sha:
        from ci_lint.attestations import load_definition as load_attestation_definition  # noqa: PLC0415

        if load_attestation_definition(repo, rev=inp.base_sha) is None:
            return False
    return True


def _has_standalone_attestations(repo: Path, base_sha: str | None) -> bool:
    if (repo / _DEFINITION_FILE).is_file():
        return True
    if base_sha and re.fullmatch(r"[0-9a-f]{40}", base_sha):
        from ci_lint.attestations import load_definition as load_attestation_definition  # noqa: PLC0415

        return load_attestation_definition(repo, rev=base_sha, lanes=None) is not None
    return False


def _validate_base_commit(repo: Path, base_sha: str | None) -> VerifyOutcome | None:
    from ci_lint.local_gate import GitError, VerifyOutcome, _git  # noqa: PLC0415

    if base_sha is None or re.fullmatch(r"[0-9a-f]{40}", base_sha) is None:
        return VerifyOutcome(2, False, "base-unavailable", "[GATE-003] a valid PR base commit is required")
    try:
        _git(repo, "cat-file", "-e", f"{base_sha}^{{commit}}")
    except GitError:
        return VerifyOutcome(
            2, False, "base-unavailable", "[GATE-003] PR base commit is unavailable; fetch full history"
        )
    return None


def _base_gate_broken(repo: Path, base_sha: str | None) -> bool:
    if base_sha is None or re.fullmatch(r"[0-9a-f]{40}", base_sha) is None:
        return False
    from ci_lint.local_gate import load_gate_config_at  # noqa: PLC0415

    return bool(load_gate_config_at(repo, base_sha).findings)


def _verify_standalone_commit(repo: Path, inp: TrustInput, definition: Definition) -> VerifyOutcome:
    from ci_lint.attestations import verify_commit as verify_attestations  # noqa: PLC0415
    from ci_lint.gate_trust import TRUSTED_ASSOCIATIONS  # noqa: PLC0415
    from ci_lint.local_gate import VerifyOutcome  # noqa: PLC0415

    assert inp.base_sha is not None
    ages = {entry.lane: entry.max_age_hours for entry in definition.lane_max_ages}
    is_fork = bool(inp.head_repo and inp.base_repo and inp.head_repo != inp.base_repo)
    allow_stamp = not is_fork and (inp.author_association or "") in TRUSTED_ASSOCIATIONS
    commit = verify_attestations(
        repo,
        inp.head_sha,
        definition,
        max_age_hours=ages,
        base_sha=inp.base_sha,
        allow_stamp=allow_stamp,
        expected_scope=inp.base_repo,
        base_anchor=inp.base_anchor,
        external_receipts=inp.external_receipts,
    )
    if commit.malformed:
        return VerifyOutcome(
            1, False, "tampered", f"[GATE-003] {inp.head_sha[:12]} rejected: {'; '.join(commit.malformed)}"
        )
    valid_gates = commit.valid
    if valid_gates or commit.satisfied_proof_jobs:
        if valid_gates and inp.head_repo and inp.head_repo == inp.base_repo:
            notice = _python_push_notice(repo, inp.base_sha, inp.head_sha)
            if notice is not None and not commit.satisfied_proof_jobs:
                return VerifyOutcome(0, False, "python-lint-unattested", notice)
        proved = ", ".join(valid_gates) if valid_gates else ", ".join(commit.satisfied_proof_jobs)
        label = "Ci-Attestation" if valid_gates else "Ci-Proof v3"
        return VerifyOutcome(
            0,
            True,
            "attested",
            f"[GATE-003] {inp.head_sha[:12]} attested: {label} valid for {proved}",
        )
    state = (
        commit.errors[0].state
        if commit.errors
        else (commit.proof_errors[0].state.value if commit.proof_errors else "missing")
    )
    return VerifyOutcome(
        0,
        False,
        state,
        f"[GATE-003] {inp.head_sha[:12]} not attested ({state}): no valid Ci-Attestation or Ci-Proof trailer; CI will run the checks",
    )


def _verify_standalone(repo: Path, inp: TrustInput, *, author: str | None, local_replay: bool) -> VerifyOutcome:
    from ci_lint.local_gate import VerifyOutcome  # noqa: PLC0415

    if local_replay:
        return VerifyOutcome(
            0, False, "local-replay", "[GATE-003] local workflow replay: run checks before creating attestation"
        )
    if inp.event not in ("pull_request", "pull_request_target"):
        return VerifyOutcome(
            0, False, "not-applicable", f"[GATE-003] event '{inp.event}' is not a pull request; nothing to verify"
        )
    from ci_lint.attestations import load_definition as load_attestation_definition  # noqa: PLC0415
    from ci_lint.local_gate import load_gate_config_at, tampered_attestation_problems  # noqa: PLC0415

    tampered = tampered_attestation_problems(repo, inp.head_sha)
    if tampered:
        detail = "; ".join(tampered)
        return VerifyOutcome(
            1,
            False,
            "tampered",
            f"[GATE-003] {inp.head_sha[:12]} rejected: malformed or tampered Ci-Attestation trailer ({detail})",
        )
    base_err = _validate_base_commit(repo, inp.base_sha)
    if base_err is not None:
        return base_err
    assert inp.base_sha is not None
    base_policy = load_gate_config_at(repo, inp.base_sha)
    if base_policy.findings:
        return VerifyOutcome(
            2, False, "invalid-base-policy", "\n".join(finding.render() for finding in base_policy.findings)
        )
    if base_policy.config is not None:
        return _verify_policy(repo, base_policy.config, inp, author=author, local_replay=local_replay)
    att_loaded = load_attestation_definition(repo, rev=inp.base_sha, lanes=None)
    if att_loaded is None or att_loaded.definition is None:
        return VerifyOutcome(
            0,
            False,
            "missing",
            f"[GATE-003] {inp.head_sha[:12]} not attested (no {_DEFINITION_FILE} on base {inp.base_sha[:12]})",
        )
    if att_loaded.findings:
        return VerifyOutcome(
            2, False, "invalid-base-policy", "\n".join(finding.render() for finding in att_loaded.findings)
        )
    return _verify_standalone_commit(repo, inp, att_loaded.definition)


def _definition_verdict(repo: Path, inp: TrustInput, payload: dict[str, JsonValue]) -> VerifyOutcome | None:
    """The outcome an invalid `ci-attestations.yml` forces on a PR or queue run,
    or None when base and head are both usable. Trust is refused separately
    (`gate_trust.decide`), so every job runs in each case here."""

    base = inp.base_sha
    if inp.event == "merge_group":
        from ci_lint.merge_queue_trust import merge_group_event  # noqa: PLC0415

        group = merge_group_event(payload, _env.get_str(EnvKey.GITHUB_REPOSITORY))
        base = base or (group.base_sha if group is not None else None)
    elif inp.event not in ("pull_request", "pull_request_target"):
        return None
    if base is None or re.fullmatch(r"[0-9a-f]{40}", base) is None:
        return None
    from ci_lint.attestations import definition_problems  # noqa: PLC0415
    from ci_lint.local_gate import VerifyOutcome  # noqa: PLC0415

    head_problems = definition_problems(repo, inp.head_sha)
    base_problems = definition_problems(repo, base)
    if base_problems and not head_problems:
        # Failing here would leave no way to merge the fix.
        return VerifyOutcome(
            0,
            False,
            "base-policy-repair",
            f"[GATE-010] {_DEFINITION_FILE} on base {base[:12]} is invalid ({base_problems[0].message}); "
            "this head no longer is. Nothing is skipped.",
        )
    if not base_problems and not head_problems:
        return None
    side = "base" if base_problems else "head"
    return VerifyOutcome(
        2,
        False,
        f"invalid-{side}-policy",
        "\n".join(finding.render() for finding in (base_problems or head_problems)),
    )


def _apply_definition_verdict(
    repo: Path, outcome: VerifyOutcome, inp: TrustInput, payload: dict[str, JsonValue], *, local_replay: bool
) -> VerifyOutcome:
    """A tampered trailer or a broken base gate file stays the reported failure."""

    verdict = None if local_replay else _definition_verdict(repo, inp, payload)
    if verdict is None or outcome.state == "tampered" or _base_gate_broken(repo, inp.base_sha):
        return outcome
    if verdict.state == "base-policy-repair" and _env.flag(EnvKey.GITHUB_ACTIONS):
        print(f"::warning title=GATE-010 invalid base policy::{verdict.message}")
    return verdict


@dataclass(frozen=True)
class _VerifyContext:
    event: str
    sha: str | None
    author: str | None
    candidate_base: str | None


def _str_key(obj: dict[str, JsonValue], key: str) -> str | None:
    val = obj.get(key)
    return val if isinstance(val, str) else None


def _verify_context(args: argparse.Namespace, payload: dict[str, JsonValue]) -> _VerifyContext:
    pr = payload.get("pull_request")
    pr = pr if isinstance(pr, dict) else {}
    mg = payload.get("merge_group")
    mg = mg if isinstance(mg, dict) else {}
    head = head_v if isinstance(head_v := pr.get("head"), dict) else {}
    user = user_v if isinstance(user_v := pr.get("user"), dict) else {}
    base_obj = base_v if isinstance(base_v := pr.get("base"), dict) else {}
    event = args.event or _env.get_str(EnvKey.GITHUB_EVENT_NAME) or ""
    sha = args.sha or _str_key(head, "sha") or _str_key(mg, "head_sha") or _env.get_str(EnvKey.GITHUB_SHA)
    author = args.author or _str_key(user, "login")
    candidate_base = args.base_sha or _str_key(base_obj, "sha") or _str_key(mg, "base_sha")
    return _VerifyContext(event=event, sha=sha, author=author, candidate_base=candidate_base)


def _report_skip_note(
    repo: Path,
    inp: TrustInput,
    decision: TrustDecision,
    jobs: tuple[JobDecision, ...],
    report: list[str],
) -> None:
    """Print why a pull request still lints and add it to the job summary."""

    from ci_lint.skip_report import skip_note, workflow_warning  # noqa: PLC0415

    note = skip_note(repo, inp, decision, jobs)
    if note is None:
        return
    if note.warning and _env.flag(EnvKey.GITHUB_ACTIONS):
        print(workflow_warning(note.text))
    else:
        print(f"[GATE-008] {note.text}")
    report.append(f"**Warning:** {note.text}" if note.warning else note.text)


def _append_trust_outputs(
    repo: Path,
    outcome: VerifyOutcome,
    event: str,
    payload: dict[str, JsonValue],
    policy_input: TrustInput,
    lines: list[str],
    *,
    local_replay: bool,
) -> None:
    outcome_trust = _trust_decision(repo, event, payload, policy_input, local_replay=local_replay)
    decision, trust_inp = outcome_trust.decision, outcome_trust.input
    print(decision.render())
    lines += [
        f"trusted={'true' if decision.trusted else 'false'}",
        f"would_trust={'true' if decision.would_trust else 'false'}",
        f"trust_reason={decision.reason}",
    ]
    report = [decision.render()]
    jobs_trusted = _jobs_trusted(repo, outcome, trust_inp, decision.trusted)
    job_results = _job_decisions(repo, trust_inp, jobs_trusted)
    if job_results:
        from ci_lint.attestations import output_name as attestation_output_name  # noqa: PLC0415

        for job in job_results:
            lines.append(f"{attestation_output_name(job.job)}={'true' if job.skip else 'false'}")
            report.append(f"[GATE-010] {job.job}: {'skip' if job.skip else 'run'} ({job.reason})")
    for line in report[1:]:
        print(line)
    if trust_inp.event.startswith("pull_request"):
        _report_skip_note(repo, trust_inp, decision, job_results, report)
    summary = _env.get_str(EnvKey.GITHUB_STEP_SUMMARY)
    if summary:
        with open(summary, "a", encoding="utf-8") as fh:
            fh.write("\n\n".join(report) + "\n")


def _cmd_verify(args: argparse.Namespace) -> int:
    from ci_lint.local_gate import load_gate_config  # noqa: PLC0415

    repo = Path(args.repo).resolve()
    loaded = load_gate_config(repo)
    for finding in loaded.findings:
        print(finding.render(), file=sys.stderr)
    if loaded.findings:
        return 2
    config = loaded.config
    payload = _event_payload()
    ctx = _verify_context(args, payload)
    if config is None and not _has_standalone_attestations(repo, ctx.candidate_base):
        print(
            "ci-lint local-gate verify: no local gate declared (ci.toml [local.gate] or local-gate.toml [gate])",
            file=sys.stderr,
        )
        return 2
    if not ctx.sha:
        print("ci-lint local-gate verify: --sha is required outside GitHub Actions", file=sys.stderr)
        return 2
    # ACT is the fleet's local-runner signal. A replay creates proof only
    # after its checks finish; a previous stamp must never skip those checks.
    local_replay = _env.flag(EnvKey.ACT)
    policy_input = _trust_input(args, payload, ctx.event, ctx.sha)
    if not local_replay and ctx.event.startswith("pull_request"):
        from ci_lint.author_access import resolve_write_access  # noqa: PLC0415

        policy_input = resolve_write_access(policy_input)
    outcome = (
        _verify_policy(repo, config, policy_input, author=ctx.author, local_replay=local_replay)
        if config is not None
        else _verify_standalone(repo, policy_input, author=ctx.author, local_replay=local_replay)
    )
    outcome = _apply_definition_verdict(repo, outcome, policy_input, payload, local_replay=local_replay)
    print(outcome.message)
    if outcome.exit_code and _env.flag(EnvKey.GITHUB_ACTIONS):
        print(f"::error title=GATE-003 local gate not run::{outcome.message.splitlines()[0]}")
    lines = [f"attested={'true' if outcome.attested else 'false'}", f"state={outcome.state}"]
    if args.trust:
        _append_trust_outputs(repo, outcome, ctx.event, payload, policy_input, lines, local_replay=local_replay)
    if args.github_output:
        target = _env.get_str(EnvKey.GITHUB_OUTPUT)
        if target:
            with open(target, "a", encoding="utf-8") as fh:
                fh.write("\n".join(lines) + "\n")
    return outcome.exit_code


@dataclass(frozen=True)
class _TrustOutcome:
    decision: TrustDecision
    input: TrustInput  # the head the per-job GATE-010 decisions judge


def _trust_decision(
    repo: Path, event: str, payload: dict[str, JsonValue], inp: TrustInput, *, local_replay: bool
) -> _TrustOutcome:
    from ci_lint.gate_trust import TrustDecision  # noqa: PLC0415
    from ci_lint.gate_trust import decide as decide_trust  # noqa: PLC0415

    if local_replay:
        return _TrustOutcome(
            TrustDecision(False, False, "local-replay", "local execution never reuses a commit attestation"), inp
        )
    if event == "merge_group":
        from ci_lint.merge_queue_trust import decide_merge_group, merge_group_event  # noqa: PLC0415

        # #419: reuse only a single-PR, tree-identical, attested queue entry.
        group = decide_merge_group(
            repo,
            event,
            merge_group_event(payload, _env.get_str(EnvKey.GITHUB_REPOSITORY)),
            fetch=default_fetch_status,
            token=_env.get_first(EnvKey.GITHUB_TOKEN, EnvKey.GH_TOKEN) or "",
        )
        return _TrustOutcome(group.decision, group.pr_input or inp)
    return _TrustOutcome(decide_trust(repo, inp), inp)


def _trust_input(args: argparse.Namespace, payload: dict[str, JsonValue], event: str, sha: str) -> TrustInput:
    if isinstance(payload.get("pull_request"), dict):
        from ci_lint.hosted_attestations import trust_input  # noqa: PLC0415

        inp = trust_input(payload, event, sha)
    else:
        from ci_lint.gate_trust import TrustInput  # noqa: PLC0415

        inp = TrustInput(
            event=event,
            head_sha=sha,
            base_sha=None,
            author_association=None,
            head_repo=None,
            base_repo=None,
            labels=(),
        )
    return replace(
        inp,
        base_sha=args.base_sha or inp.base_sha,
        author_association=args.author_association or inp.author_association,
        labels=tuple(args.label) if args.label else inp.labels,
    )


def _cmd_lanes(args: argparse.Namespace) -> int:
    """GATE-007: show each lane's key, input count and cache state for HEAD."""
    from ci_lint.lane_cache import run_audit, simulate  # noqa: PLC0415

    repo = Path(args.repo).resolve()
    config = _config(repo, "lanes")
    if config is None:
        return 2
    if not config.lanes:
        print("no [gate.lanes] declared: the gate runs as one command and nothing is cached")
        return 0
    if args.audit:
        lane = next((ln for ln in config.lanes if ln.id == args.audit), None)
        if lane is None:
            print(f"no lane {args.audit!r}; declared: {', '.join(ln.id for ln in config.lanes)}", file=sys.stderr)
            return 2
        audit = run_audit(repo, lane, config.run, config.source)
        if audit is None:
            print("local-gate lanes --audit needs strace on PATH (Linux)", file=sys.stderr)
            return 2
        print(f"{audit.lane}: opened {audit.opened} tracked files; excluded but read: {len(audit.excluded_reads)}")
        for path in audit.excluded_reads:
            print(f"  UNSAFE EXCLUSION: {path}")
        print("note: reads by daemons or containers outside the traced process tree are not visible")
        return 1 if audit.excluded_reads else 0
    if args.simulate:
        for sim in simulate(repo, config.lanes, config.run, config.source, commits=args.simulate):
            print(
                f"{sim.lane:10} reusable {sim.reusable}/{sim.commits} ({sim.rate:.0%})  most often forced by: "
                + (", ".join(sim.top_triggers) or "-")
            )
        return 0
    return _show_lane_cache(repo, config)


def _show_lane_cache(repo: Path, config: GateConfig) -> int:
    from ci_lint.lane_cache import ToolVersions, lane_key, lookup, tree_entries, tree_file  # noqa: PLC0415
    from ci_lint.workflow_replay_runtime import query_execution_pins  # noqa: PLC0415

    entries = tree_entries(repo, "HEAD")
    ci_toml = tree_file(repo, "HEAD", "ci.toml")  # #401: semantic pin hashing per lane
    versions = ToolVersions()
    try:
        pins = query_execution_pins(repo, config.replay)
    except (OSError, ValueError, subprocess.TimeoutExpired) as exc:
        print(f"local-gate lanes: execution provider refused: {exc}", file=sys.stderr)
        return 2
    for lane in config.lanes:
        query = config.replay.provider_query if config.replay else ()
        key = lane_key(
            entries,
            lane,
            gate_run=(*config.run, *query),
            gate_source=config.source,
            versions=versions,
            provider=pins,
            ci_toml=ci_toml,
        )
        hit = lookup(repo, lane, key.key)
        state = f"HIT (passed {hit.age_hours(time.time()):.1f} h ago in {hit.secs}s)" if hit else "miss"
        tools = ", ".join(f"{t.tool}={t.version}" for t in key.tools) or "none declared"
        print(f"{lane.id:10} {state:34} key={key.key[:12]} inputs={key.inputs} tools: {tools}")
    return 0


def _cmd_check_push(args: argparse.Namespace) -> int:
    from ci_lint.local_gate import WIP_PUSH_ENV, check_push  # noqa: PLC0415

    repo = Path(args.repo).resolve()
    wip_raw = _env.get_str(EnvKey.CI_LINT_GATE_WIP_PUSH)
    push = check_push(
        repo,
        sys.stdin.read(),
        wip_reason=wip_raw,
        remote=args.hook_args[0] if args.hook_args else None,
    )
    code, problems = push.exit_code, push.problems
    for head in push.wip:
        print(
            f"ci-lint local-gate: WIP push of an unattested head ({WIP_PUSH_ENV}={(wip_raw or '').strip()!r}): {head}",
            file=sys.stderr,
        )
    if push.mode_defaulted:
        print(
            "ci-lint local-gate: notice: this repository's gate policy sets no `mode`, so it defaults to "
            "shadow and this hook only warns about unattested heads (client-side attestation is optional)",
            file=sys.stderr,
        )
    for head in push.shadow:
        print(
            f"ci-lint local-gate: warning: unattested head pushed (mode = shadow; hosted CI runs the "
            f"full suite): {head}",
            file=sys.stderr,
        )
    for head in push.inert:
        print(
            f"ci-lint local-gate: unattested head needs no gate (the gate would execute nothing here; "
            f"hosted CI still runs the full suite): {head}",
            file=sys.stderr,
        )
    if code:
        print("ci-lint local-gate: push refused (GATE-003):", file=sys.stderr)
        for problem in problems:
            print(f"  {problem}", file=sys.stderr)
        print(
            "  fix: resolve the invalid gate policy or tampered/expired attestation trailer, then push again",
            file=sys.stderr,
        )
    return code


def _cmd_install_hook(args: argparse.Namespace) -> int:
    from ci_lint.local_gate import default_launcher, install_hook  # noqa: PLC0415

    result = install_hook(Path(args.repo).resolve(), args.launcher or default_launcher(), force=args.force)
    print(result.message, file=sys.stderr if result.exit_code else sys.stdout)
    return result.exit_code


def _cmd_lint(args: argparse.Namespace) -> int:
    from ci_lint.act_static import check_act_002, check_act_003  # noqa: PLC0415
    from ci_lint.exceptions import apply_exceptions  # noqa: PLC0415
    from ci_lint.finding import Status  # noqa: PLC0415
    from ci_lint.gate_bare_tools import check_no_bare_rust  # noqa: PLC0415
    from ci_lint.gate_lint_host import check_gate_016, gate_replay_jobs, gate_replay_lanes  # noqa: PLC0415
    from ci_lint.gate_push_prooft import check_push_prooft  # noqa: PLC0415
    from ci_lint.gate_trust import check_gate_008_repo  # noqa: PLC0415
    from ci_lint.local_gate import check_gate_static, load_gate_config  # noqa: PLC0415
    from ci_lint.remote_only import check_gate_012  # noqa: PLC0415
    from ci_lint.rules.build_parallelism import check_gen_012  # noqa: PLC0415
    from ci_lint.rules.cache_static import check_cache_010  # noqa: PLC0415
    from ci_lint.rules.cpp_ctest import check_cpp_001  # noqa: PLC0415
    from ci_lint.rules.host_sweeps import check_gen_030  # noqa: PLC0415
    from ci_lint.rules.int_groups import check_gen_049  # noqa: PLC0415
    from ci_lint.rules.lint_entrypoint import check_gen_039  # noqa: PLC0415
    from ci_lint.rules.pkg_sdist_hygiene import check_pkg_011  # noqa: PLC0415
    from ci_lint.rules.pkg_sdist_pax import check_pkg_012  # noqa: PLC0415
    from ci_lint.rules.platform_runners import check_gen_050  # noqa: PLC0415
    from ci_lint.rules.pool_select_faults import check_gen_040  # noqa: PLC0415
    from ci_lint.rules.pool_select_policy import check_gen_034  # noqa: PLC0415
    from ci_lint.rules.product_builds import check_gen_047  # noqa: PLC0415
    from ci_lint.rules.release_forge_cache import check_rel_012  # noqa: PLC0415
    from ci_lint.rules.release_order import check_rel_016  # noqa: PLC0415
    from ci_lint.rules.release_sdist_gate import check_rel_011  # noqa: PLC0415
    from ci_lint.rules.rust_nocapture import check_rust_017  # noqa: PLC0415
    from ci_lint.rules.script_tests import check_gate_018  # noqa: PLC0415
    from ci_lint.rules.setup_soldr_pins import check_rust_045  # noqa: PLC0415
    from ci_lint.rules.soldr_cache import check_gen_048  # noqa: PLC0415
    from ci_lint.rules.soldr_settings import consumer_scan  # noqa: PLC0415
    from ci_lint.rules.swatinem_ban import check_cache_025  # noqa: PLC0415
    from ci_lint.rules.tools import CI_SCRIPT_RE  # noqa: PLC0415
    from ci_lint.rules.version_published import check_rel_014  # noqa: PLC0415
    from ci_lint.rules.workflow_gates import check_gen_043  # noqa: PLC0415
    from ci_lint.schema import load_ci_toml  # noqa: PLC0415

    repo = Path(args.repo).resolve()
    loaded = load_gate_config(repo)
    config, findings = loaded.config, loaded.findings
    if config is None and not findings:
        print(
            "ci-lint local-gate lint: no local gate declared (ci.toml [local.gate] or local-gate.toml [gate])",
            file=sys.stderr,
        )
        return 1
    if config is not None:
        findings = (
            findings + check_gate_static(config, repo) + check_no_bare_rust(repo, config.run) + check_gate_012(repo)
        )
        consumer = consumer_scan(repo)
        findings += check_gen_012(repo, consumer)
        findings += check_rust_017(repo, consumer)
        findings = findings + check_gen_039(repo) + check_gen_047(repo) + check_gen_048(repo, consumer)
        findings = findings + check_gen_050(repo)
        # check_gate_static already checks declared trust. Standalone
        # ci-attestations.yml can also declare skippable jobs.
        if config.trust is None:
            findings = findings + check_gate_008_repo(repo)
        findings = findings + check_cache_025(repo)
        findings = findings + check_act_002(repo, (config.run, *(lane.run for lane in config.lanes)))
        findings = findings + check_act_003(repo)
        findings = findings + check_gate_016(
            repo,
            config.run,
            config.lanes,
            gate_replay_jobs(config.replay),
            gate_replay_lanes(config.replay),
            full_run=config.full_run is not None,
        )
        findings = findings + check_push_prooft(repo)
        gate_scripts = tuple(
            tok
            for argv in (config.run, *(lane.run for lane in config.lanes))
            for tok in argv
            if CI_SCRIPT_RE.match(tok)
        )
        findings = findings + check_cpp_001(repo, extra_scripts=gate_scripts)
        findings = findings + check_gen_030(repo)
        findings = findings + check_gen_034(repo)
        findings = findings + check_gen_040(repo)
        findings = findings + check_gen_043(repo)
        findings = findings + check_gen_049(repo)
        findings = findings + check_pkg_011(repo)
        findings = findings + check_pkg_012(repo)
        findings = findings + check_rel_016(repo)
        findings = findings + check_rel_011(repo)
        findings = findings + check_rel_012(repo)
        findings = findings + check_rust_045(repo)
        ci = load_ci_toml(repo).ci
        if ci is not None:
            findings += check_cache_010(ci, repo, consumer)
            findings = findings + check_rel_014(repo, ci.publish.release)
        findings = findings + check_gate_018(repo, (config.run, *(lane.run for lane in config.lanes)), True)
        # The same dated `[[exceptions]]` that `precheck` honours (soldr runs this
        # command, not precheck, for a repository with a local gate).
        if ci is not None:
            findings = apply_exceptions(ci, findings).findings
    for finding in findings:
        print(finding.render())
    violations = [f for f in findings if f.status == Status.VIOLATION]
    print(f"local-gate lint: {len(violations)} violation(s), {len(findings) - len(violations)} other finding(s)")
    return 1 if violations else 0


def _cmd_first_pass(args: argparse.Namespace) -> int:
    from ci_lint.first_pass import collect, render_text  # noqa: PLC0415
    from ci_lint.github_api import GitHubApiError, default_fetch  # noqa: PLC0415

    token = _env.get_first(EnvKey.GITHUB_TOKEN, EnvKey.GH_TOKEN)
    if not token:
        print("ci-lint local-gate first-pass: GITHUB_TOKEN (or GH_TOKEN) is required", file=sys.stderr)
        return 2
    try:
        since = datetime.fromisoformat(args.since)
    except ValueError:
        print(f"ci-lint local-gate first-pass: --since {args.since!r} is not an ISO date", file=sys.stderr)
        return 2
    if since.tzinfo is None:
        since = since.replace(tzinfo=timezone.utc)
    try:
        report = collect(
            args.slug,
            args.workflow,
            since,
            default_fetch,
            token,
            target=args.target,
            min_prs=args.min_prs,
            limit=args.limit,
        )
    except GitHubApiError as exc:
        print(f"ci-lint local-gate first-pass: {exc}", file=sys.stderr)
        return 2
    print(json.dumps(report.to_json_dict(), indent=2) if args.json else render_text(report))
    return 0


def register(sub: argparse._SubParsersAction) -> None:  # type: ignore[type-arg]
    p = sub.add_parser("local-gate", help="local gate first: run, attest, verify, hook (GATE-001..004, ci.yml#166)")
    lg = p.add_subparsers(dest="local_gate_command", required=True)

    run = lg.add_parser(
        "run", help="run the declared gate and stamp HEAD with a tree-bound Local-Gate trailer", description=REMOTE_HELP
    )
    run.add_argument("--repo", default=".")
    run.add_argument("--no-stamp", action="store_true", help="run only; do not amend HEAD")
    run.add_argument("--force", action="store_true", help="run even when HEAD is already attested")
    run.add_argument("--no-cache", action="store_true", help="GATE-007: run every lane, ignoring cached passes")
    run.add_argument(
        "--serial-heavy", action="store_true", help="run heavy lane groups sequentially; requires declared lanes"
    )
    run.set_defaults(func=_cmd_run)

    push = lg.add_parser("push", help="validate and publish an exact stamped head; updates its existing PR")
    push.add_argument("--repo", default=".")
    push.add_argument("--sha", required=True, help="full commit id returned by local-gate run")
    push.add_argument("--remote", default="origin", help="configured Git remote (default: origin)")
    push.set_defaults(func=_cmd_push)

    ver = lg.add_parser("verify", help="CI side (GATE-003): fail when the PR head is not attested")
    ver.add_argument("--repo", default=".")
    ver.add_argument("--sha", help="commit to verify (default: the PR head from GITHUB_EVENT_PATH)")
    ver.add_argument("--event", help="event name (default: GITHUB_EVENT_NAME)")
    ver.add_argument("--author", help="PR author login (default: from the event payload)")
    ver.add_argument("--github-output", action="store_true", help="append attested=/state= to $GITHUB_OUTPUT")
    ver.add_argument(
        "--trust",
        action="store_true",
        help="GATE-008: also decide whether the attested head may skip [gate.trust].skip jobs "
        "(outputs trusted / would_trust / trust_reason)",
    )
    ver.add_argument(
        "--base-sha", help="PR base commit (default: from GITHUB_EVENT_PATH); its declaration is the policy"
    )
    ver.add_argument("--author-association", help="PR author association (default: from GITHUB_EVENT_PATH)")
    ver.add_argument("--label", action="append", help="PR label (repeatable; default: from GITHUB_EVENT_PATH)")
    ver.set_defaults(func=_cmd_verify)

    hook = lg.add_parser("check-push", help="pre-push hook body: refuse unattested branch heads")
    hook.add_argument("--repo", default=".")
    hook.add_argument("hook_args", nargs="*", help="git's <remote> <url>")
    hook.set_defaults(func=_cmd_check_push)

    def add_install_args(parser: argparse.ArgumentParser) -> None:
        parser.add_argument("--repo", default=".")
        parser.add_argument("--launcher", help="command that runs ci-lint (default: this interpreter + this checkout)")
        parser.add_argument(
            "--force",
            action="store_true",
            help="replace an edited or custom pre-push hook (kept as pre-push.pre-ci-lint); "
            "an unedited ci-lint hook is always refreshed",
        )
        parser.set_defaults(func=_cmd_install_hook)

    add_install_args(lg.add_parser("install-hook", help="install or refresh the pre-push hook"))
    hook_grp = lg.add_parser("hook", help="manage the pre-push hook").add_subparsers(dest="hook_cmd", required=True)
    add_install_args(hook_grp.add_parser("install", help="same as install-hook"))

    lanes = lg.add_parser("lanes", help="GATE-007: each lane's cache key and hit/miss for HEAD")
    lanes.add_argument("--repo", default=".")
    lanes.add_argument(
        "--simulate",
        type=int,
        metavar="N",
        help="replay the last N first-parent commits: how often would each lane's inputs be unchanged?",
    )
    lanes.add_argument(
        "--audit", metavar="LANE", help="run LANE under strace and fail if it reads a file its exclusions drop (Linux)"
    )
    lanes.set_defaults(func=_cmd_lanes)

    lint = lg.add_parser("lint", help="static GATE-001/002 for a repository with or without ci.toml")
    lint.add_argument("--repo", default=".")
    lint.set_defaults(func=_cmd_lint)

    fp = lg.add_parser("first-pass", help="live first-push pass rate of merged PRs (GATE-004)")
    fp.add_argument("--slug", required=True, help="owner/name")
    fp.add_argument(
        "--workflow",
        default="ci.yml",
        help="workflow file name (default: ci.yml); only PRs with a pull_request run of it are sampled",
    )
    fp.add_argument(
        "--limit",
        type=int,
        default=0,
        help="keep only the newest N merged PRs (default 0: all, paginated); the total is always printed",
    )
    fp.add_argument("--since", required=True, help="ISO date/time; PRs merged at or after it")
    fp.add_argument("--target", type=float, default=_DEFAULT_FIRST_PASS_TARGET)
    fp.add_argument("--min-prs", type=int, default=_DEFAULT_FIRST_PASS_MIN_PRS)
    fp.add_argument("--json", action="store_true")
    fp.set_defaults(func=_cmd_first_pass)
