"""GATE-023: a repository that can skip lint on a proof lints every default-branch push.

A client proof can let both the pull request and the merge queue skip lint. If
the push to the default branch can skip it too (directly, or by reusing the
same proof), a change lands with no real lint anywhere (forge-ci/soldr#5958,
talos-hq/clud#3703).

Whether an arbitrary condition can be false on a push is not decidable here, so
one form is provable and everything else is a violation: a `soldr lint` step
that runs on every default-branch push. That means a `push` trigger that filters out
at most prose paths; a job and step whose `if:` is absent or provably true on that push
(plan and step outputs are unknown, so not provable); every `needs:` job
provably run as well (a job with a status function needs only those whose
`.result` it reads); no `continue-on-error`; and a plain command with no
narrowing flag and no shell logic around it. Two facts about a push count: it has
no `pull_request` payload, and `ci-lint local-gate verify` never answers `true`
to a `skip_*` output there (GATE-008: `not-pull-request`). Rust needs `soldr lint` or
`soldr lint rust`; Python needs `soldr lint` or `soldr lint python`, because the
`rust` suite skips the built-in ruff step.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from enum import Enum
from pathlib import Path

from ci_lint import gha_ast as gha
from ci_lint.cargo_messages import JsonValue
from ci_lint.finding import Finding, Status
from ci_lint.rules.default_branch_skip import push_reaches_default
from ci_lint.rules.product_builds import Reach, condition_reach, local_path
from ci_lint.workflow_scan import (
    ParsedYamlFile,
    as_dict,
    as_list,
    get_on_section,
    jobs_of,
    load_workflows,
    steps_of,
)

RULE = "GATE-023"

# What says this repository can skip work on a proof.
_PROOF_FILES = ("local-gate.toml", "ci-attestations.yml")
_PROOF_COMMANDS = ("local-gate verify", "reuse-check", "verified_job_proofs")


class _Suite(Enum):
    RUST = "rust"
    PYTHON = "python"


class _Selector(Enum):
    ALL = "all"


_ENV = r"(?:env(?:\s+-u\s+\w+)+\s+)?(?:[A-Za-z_]\w*=(?:\"[^\"]*\"|'[^']*'|\S*)\s+)*"
_LINT_RE = re.compile(rf"^{_ENV}soldr\s+lint(?P<args>(?:\s.*)?)$")
_SETUP_RE = re.compile(r"^(?:set\s+-[\w ]+|export\s+\w+=\S*)$")
_SHELL_LOGIC = ("||", "&&", ";", "|", "&")
_NARROWING = ("--only", "--host-only", "--target", "--help")
_SKIP = "--skip"
# `--skip` of a repository's own check narrows no lint; of one of these it does.
_BUILTIN_STEPS = frozenset({"fmt", "clippy", "dylint", "python", "shell", "rust", "ci", "ci-lint"})
_VALUE_FLAGS = frozenset({"--features", "--jobs", "--manifest-path", "--skip"})
_NEEDS_SUCCESS = re.compile(r"needs\.[\w-]+\.result\s*==\s*'success'")
_DEFAULT_REF_EQ = re.compile(r"github\.ref\s*==\s*'refs/heads/(?:main|master)'")
_DEFAULT_REF_NE = re.compile(r"github\.ref\s*!=\s*'refs/heads/(?:main|master)'")
# A push event carries neither, so both are empty strings there.
_NOT_ACTION = re.compile(r"github\.event\.action\s*!=\s*'[\w-]+'")
_NO_PULL_REQUEST = re.compile(r"!\s*github\.event\.pull_request(?:\.\w+)+(?!\s*[=!<>.])")
_OUTPUT_READ = re.compile(
    r"needs\.(?P<job>[\w-]+)\.outputs(?:\.(?P<dot>[\w-]+)|\['(?P<key>[\w-]+)'\])\s*(?P<op>!=|==)\s*'true'"
)
_STEP_OUTPUT = re.compile(
    r"^\$\{\{\s*steps\.(?P<step>[\w-]+)\.outputs(?:\.(?P<dot>[\w-]+)|\['(?P<key>[\w-]+)'\])\s*\}\}$"
)
# `paths-ignore` entries that can name no code.
_PROSE = re.compile(r"\.md$|^(?:\*\*/)?(?:LICENSE|NOTICE)[^/]*$")
_VERIFY_RE = re.compile(r"\bci[-_]lint\s+local-gate\s+verify\b")


def _suites(run: str) -> frozenset[_Suite]:
    """The suites a `run:` block lints whenever its step runs."""

    text = re.sub(r"\\\s*\n\s*", " ", run)
    lines = [line.strip() for line in text.splitlines()]
    body = [line for line in lines if line and not line.startswith("#") and not _SETUP_RE.match(line)]
    match = _LINT_RE.match(body[0]) if body else None
    if match is None:
        return frozenset()
    args = match["args"]
    if any(token in args for token in _SHELL_LOGIC):
        return frozenset()
    words = args.split()
    flags = [word.split("=", 1) for word in words]
    if any(flag[0] in _NARROWING for flag in flags):
        return frozenset()
    skipped = [
        flag[1] if len(flag) > 1 else next(iter(words[index + 1 :]), "")
        for index, flag in enumerate(flags)
        if flag[0] == _SKIP
    ]
    if any(name in _BUILTIN_STEPS for name in skipped):
        return frozenset()
    selectors = [
        word
        for index, word in enumerate(words)
        if not word.startswith("-") and (index == 0 or words[index - 1] not in _VALUE_FLAGS)
    ]
    if not selectors or selectors[0] in {selector.value for selector in _Selector}:
        return frozenset(_Suite)
    return frozenset(suite for suite in _Suite if suite.value == selectors[0])


def _expression(condition: JsonValue) -> str:
    return str(condition).strip().removeprefix("${{").removesuffix("}}").strip()


def _verify_output(doc: dict[str, JsonValue], job_id: str, name: str) -> bool:
    """`needs.<job_id>.outputs.<name>` comes straight from `local-gate verify`."""

    job = jobs_of(doc).get(job_id, {})
    source = _STEP_OUTPUT.match(str(as_dict(job.get("outputs")).get(name, "")))
    if source is None:
        return False
    written = source["dot"] or source["key"]
    run = next((str(step.get("run", "")) for step in steps_of(job) if step.get("id") == source["step"]), "")
    can_write_true = re.search(rf"{re.escape(written)}=(?!false\b)", run) is not None
    return written.startswith("skip_") and bool(_VERIFY_RE.search(run)) and not can_write_true


def _runs_on_push(doc: dict[str, JsonValue], condition: JsonValue) -> bool:
    if condition is None:
        return True

    def _known(read: re.Match[str]) -> str:
        if not _verify_output(doc, read["job"], read["dot"] or read["key"]):
            return read[0]
        return "true" if read["op"] == "!=" else "false"  # stringly-ok: expression operator text

    text = _OUTPUT_READ.sub(_known, _expression(condition))
    text = _NO_PULL_REQUEST.sub("true", _NOT_ACTION.sub("true", text))
    text = _DEFAULT_REF_NE.sub("false", _DEFAULT_REF_EQ.sub("true", _NEEDS_SUCCESS.sub("true", text)))
    parsed = gha.parse_expression(text)
    return parsed.node is not None and condition_reach(parsed.node, "push") is Reach.YES


def _required_needs(job: dict[str, JsonValue]) -> list[str]:
    """The prerequisites that must run for this job to run."""

    needs = job.get("needs")
    names = [needs] if isinstance(needs, str) else [str(name) for name in as_list(needs)]
    if job.get("if") is None:
        return names
    text = _expression(job.get("if"))
    parsed = gha.parse_expression(text)
    if parsed.node is None or not gha.expr_calls_status_override(parsed.node):
        return names
    return [name for name in names if f"needs.{name}.result" in text]


@dataclass(frozen=True)
class _Workflows:
    """Every readable workflow of one repository."""

    sources: tuple[ParsedYamlFile, ...]

    def find(self, path: str) -> ParsedYamlFile | None:
        return next((source for source in self.sources if source.path == path), None)


@dataclass
class _Proof:
    """Suites proven linted on push, and why other `soldr lint` steps do not count."""

    suites: set[_Suite]
    rejected: list[str]


def _job_runs(doc: dict[str, JsonValue], job_id: str, seen: frozenset[str]) -> bool:
    job = jobs_of(doc).get(job_id)
    if job is None or job_id in seen or not _runs_on_push(doc, job.get("if")):
        return False
    return all(_job_runs(doc, name, seen | {job_id}) for name in _required_needs(job))


def _scan(workflows: _Workflows, source: ParsedYamlFile, caller_runs: bool, proof: _Proof, depth: int = 0) -> None:
    doc = as_dict(source.document)
    for job_id, job in jobs_of(doc).items():
        runs = caller_runs and _job_runs(doc, job_id, frozenset()) and not job.get("continue-on-error")
        uses = job.get("uses")
        if isinstance(uses, str):
            callee = workflows.find(local_path(uses.split("@", 1)[0]))
            if callee is not None and depth < 3:
                _scan(workflows, callee, runs, proof, depth + 1)
            continue
        for step in steps_of(job):
            run = step.get("run")
            if not isinstance(run, str) or "soldr lint" not in run:
                continue
            suites = _suites(run)
            if runs and suites and _runs_on_push(doc, step.get("if")) and not step.get("continue-on-error"):
                proof.suites |= suites
            else:
                proof.rejected.append(f"{source.path}:{job_id}")


def _push_is_unfiltered(doc: dict[str, JsonValue]) -> bool:
    """No push that changes code is filtered out."""

    on = get_on_section(doc)
    push = as_dict(on.get("push"))
    ignored = as_list(push.get("paths-ignore"))
    return push_reaches_default(on) and "paths" not in push and all(_PROSE.search(str(path)) for path in ignored)


def _can_skip_on_proof(repo_root: Path, workflows: _Workflows) -> bool:
    if any((repo_root / name).is_file() for name in _PROOF_FILES):
        return True
    return any(
        command in str(step.get("run", ""))
        for source in workflows.sources
        for job in jobs_of(as_dict(source.document)).values()
        for step in steps_of(job)
        for command in _PROOF_COMMANDS
    )


def check_gate_023(repo_root: Path) -> list[Finding]:
    workflows = _Workflows(tuple(load_workflows(repo_root)))
    if not _can_skip_on_proof(repo_root, workflows):
        return []
    wanted = {
        suite
        for suite, manifest in ((_Suite.RUST, "Cargo.toml"), (_Suite.PYTHON, "pyproject.toml"))
        if (repo_root / manifest).is_file()
    }
    proof = _Proof(set(), [])
    for source in workflows.sources:
        if _push_is_unfiltered(as_dict(source.document)):
            _scan(workflows, source, True, proof)
    missing = sorted(suite.value for suite in wanted - proof.suites)
    if not missing:
        return []
    seen = sorted(set(proof.rejected))
    found = f"; `soldr lint` steps not provable on push: {', '.join(seen)}" if seen else ""
    return [
        Finding(
            rule=RULE,
            status=Status.VIOLATION,
            path=".github/workflows",
            message=(
                f"lint can be skipped on a proof, but no {' or '.join(missing)} lint provably runs on "
                f"every default-branch push{found}"
            ),
            fix="add a job that runs plain `soldr lint` on push to the default branch with no `if:`",
        )
    ]
