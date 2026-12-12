"""RUST-039: nightly-first toolchain with an `app` | `library` stable-check switch
(static precheck, docs/policy-rust.md; forge-ci/soldr#4781, forge-ci/soldr#4772).

Owner decision (2026-12-10, forge-ci/soldr#4772): every fleet Rust repository
runs build, Clippy, Dylint, tests and release on one pinned *dated* nightly, so
the compiler frontend can run multi-threaded and every tool shares one cache
partition. Stable rustc survives only as a compile-compatibility check:

* ``project_kind = "app"`` ships a binary it compiles itself, so it runs **no**
  stable check at all.
* ``project_kind = "library"`` protects downstream stable consumers with a
  stable ``check`` that runs **only** on the scheduled nightly job and at
  release -- never on pull requests, merge queues or branch pushes.

Each repository declares its kind once, in root ``Cargo.toml``::

    [workspace.metadata.soldr]
    project_kind = "library"     # or "app"
    allow_features = []          # workspace-scoped -Zallow-features= list

Checks:

(a) ``project_kind`` is missing (needs review: adoption) or not ``app``/``library``
    (violation).
(b) ``rust-toolchain.toml`` is not pinned to a dated ``nightly-YYYY-MM-DD``.
(c) An ``app`` runs a stable ``check`` job anywhere.
(d) A ``library`` has no stable ``check`` job, or runs one on a trigger other
    than ``schedule`` / ``release`` / ``workflow_dispatch`` / ``workflow_call`` /
    a tag-only ``push``.
(e) A workspace member enables ``#![feature(...)]`` for a feature not in
    ``allow_features`` (violation for a library, needs review for an app).
(f) A repository script keeps its own ``SOLDR_LINT_PARALLELISM`` concurrency
    copy instead of delegating to ``soldr lint`` (needs review).
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from pathlib import Path

from ci_lint.finding import Finding, Status
from ci_lint.rules.rust_async_guards import _load_toml, _member_dirs, _table
from ci_lint.toml_cursor import TomlValue
from ci_lint.workflow_scan import ParsedYamlFile, as_dict, as_list, get_on_section, load_workflows
from ci_lint.yaml_io import YamlValue

RUST039_RULE = "RUST-039"
PROJECT_KINDS: tuple[str, ...] = ("app", "library")
DATED_NIGHTLY = re.compile(r"^nightly-\d{4}-\d{2}-\d{2}$")
FEATURE_ATTR = re.compile(r"^\s*#!\[\s*feature\s*\(([^)]*)\)\s*\]", re.MULTILINE)
CHECK_COMMAND = re.compile(r"\bsoldr\s+(?:cargo\s+)?(?:\+stable\s+)?check\b")
STABLE_MARKER = re.compile(
    r"(?:\+stable\b|\bRUSTUP_TOOLCHAIN\b\s*[:=]\s*['\"]?stable\b|\btoolchain\b\s*:\s*['\"]?stable\b)"
)
LIBRARY_STABLE_TRIGGERS = frozenset({"schedule", "release", "workflow_dispatch", "workflow_call"})
LINT_CONCURRENCY_COPY = "SOLDR_LINT_PARALLELISM"

_FIX_KIND = (
    'declare `project_kind = "app"` or `project_kind = "library"` once under '
    "[workspace.metadata.soldr] in root Cargo.toml"
)
_FIX_PIN = "pin `[toolchain].channel` in rust-toolchain.toml to the fleet's dated nightly (`nightly-YYYY-MM-DD`)"
_FIX_APP_STABLE = (
    "an `app` runs no stable check: delete the stable `check` job (build, lint, test and release use the nightly pin)"
)
_FIX_LIB_STABLE = (
    "add one stable `soldr cargo +stable check --workspace` job triggered only by `schedule` and "
    "`release` (or `workflow_dispatch`); never on pull_request, merge_group or branch push"
)
_FIX_FEATURE = (
    "remove the `#![feature(...)]`, or record an explicit owner decision by adding the feature to "
    "`allow_features` under [workspace.metadata.soldr] (soldr passes it as workspace-scoped `-Zallow-features=`)"
)
_FIX_LINT_COPY = (
    "delete the local lint-concurrency computation and run `soldr lint`, which owns lint scheduling through "
    "daemon admission (forge-ci/soldr#4778)"
)


def _project_kind(root_doc: dict[str, TomlValue]) -> TomlValue:
    return _table(root_doc, "workspace", "metadata", "soldr").get("project_kind")


def _allowed_features(root_doc: dict[str, TomlValue]) -> set[str]:
    raw = _table(root_doc, "workspace", "metadata", "soldr").get("allow_features")
    return {f for f in raw if isinstance(f, str)} if isinstance(raw, list) else set()


def _check_toolchain_pin(repo_root: Path) -> list[Finding]:
    for name in ("rust-toolchain.toml", "rust-toolchain"):
        path = repo_root / name
        if not path.is_file():
            continue
        if name == "rust-toolchain":
            channel = path.read_text(encoding="utf-8", errors="replace").strip()
        else:
            doc = _load_toml(path) or {}
            raw = _table(doc, "toolchain").get("channel")
            channel = raw if isinstance(raw, str) else ""
        if DATED_NIGHTLY.match(channel):
            return []
        return [
            Finding(
                rule=RUST039_RULE,
                path=name,
                message=f"toolchain channel `{channel or 'unset'}` is not a dated nightly pin",
                fix=_FIX_PIN,
            )
        ]
    return [
        Finding(
            rule=RUST039_RULE,
            path="rust-toolchain.toml",
            message="no rust-toolchain.toml: the nightly pin is undeclared",
            fix=_FIX_PIN,
        )
    ]


def _yaml_text(value: YamlValue) -> str:
    if isinstance(value, dict):
        return "\n".join(f"{k}: {_yaml_text(v)}" for k, v in value.items())
    if isinstance(value, list):
        return "\n".join(_yaml_text(v) for v in value)
    return "" if value is None else str(value)


def _is_stable_check_job(workflow: dict[str, YamlValue], job: dict[str, YamlValue]) -> bool:
    runs = [_yaml_text(as_dict(step).get("run")) for step in as_list(job.get("steps"))]
    if not any(CHECK_COMMAND.search(run) for run in runs):
        return False
    context = "\n".join([_yaml_text(workflow.get("env")), _yaml_text(job)])
    return bool(STABLE_MARKER.search(context))


def _disallowed_triggers(workflow: dict[str, YamlValue]) -> list[str]:
    bad: list[str] = []
    for key, value in get_on_section(workflow).items():
        name = str(key)
        if name in LIBRARY_STABLE_TRIGGERS:
            continue
        if name == "push":
            spec = as_dict(value)
            if spec.get("tags") and not spec.get("branches") and not spec.get("branches-ignore"):
                continue
        bad.append(name)
    return bad


@dataclass(frozen=True)
class StableCheckJob:
    """A workflow job that runs a stable `check`."""

    workflow: ParsedYamlFile
    job_id: str
    document: dict[str, YamlValue]


def _stable_check_jobs(workflows: list[ParsedYamlFile]) -> list[StableCheckJob]:
    found: list[StableCheckJob] = []
    for wf in workflows:
        doc = as_dict(wf.document)
        for job_id, job in as_dict(doc.get("jobs")).items():
            if _is_stable_check_job(doc, as_dict(job)):
                found.append(StableCheckJob(wf, str(job_id), doc))
    return found


def _check_stable_jobs(kind: str, workflows: list[ParsedYamlFile]) -> list[Finding]:
    jobs = _stable_check_jobs(workflows)
    if kind == "app":
        return [
            Finding(
                rule=RUST039_RULE,
                path=job.workflow.path,
                message=f"job `{job.job_id}` runs a stable `check` in an `app` repository",
                fix=_FIX_APP_STABLE,
            )
            for job in jobs
        ]
    if not jobs:
        return [
            Finding(
                rule=RUST039_RULE,
                path=".github/workflows",
                message="`library` repository has no scheduled/release stable `check` job",
                fix=_FIX_LIB_STABLE,
            )
        ]
    findings = []
    for job in jobs:
        bad = _disallowed_triggers(job.document)
        if bad:
            findings.append(
                Finding(
                    rule=RUST039_RULE,
                    path=job.workflow.path,
                    message=(
                        f"stable `check` job `{job.job_id}` also runs on {', '.join(sorted(bad))}; "
                        "a library's stable check is scheduled/release-only"
                    ),
                    fix=_FIX_LIB_STABLE,
                )
            )
    return findings


def _source_roots(repo_root: Path, root_doc: dict[str, TomlValue]) -> list[Path]:
    workspace = _table(root_doc, "workspace")
    roots = [repo_root] if "package" in root_doc else []
    roots.extend(m for m in _member_dirs(repo_root, workspace) if m.resolve() != repo_root.resolve())
    return roots


def _check_features(repo_root: Path, root_doc: dict[str, TomlValue], kind: str) -> list[Finding]:
    allowed = _allowed_features(root_doc)
    findings: list[Finding] = []
    for root in _source_roots(repo_root, root_doc):
        src = root / "src"
        if not src.is_dir():
            continue
        for path in sorted(src.rglob("*.rs")):
            text = path.read_text(encoding="utf-8", errors="replace")
            for match in FEATURE_ATTR.finditer(text):
                names = [n.strip() for n in match.group(1).split(",") if n.strip()]
                extra = [n for n in names if n not in allowed]
                if not extra:
                    continue
                findings.append(
                    Finding(
                        rule=RUST039_RULE,
                        path=path.relative_to(repo_root).as_posix(),
                        line=text.count("\n", 0, match.start()) + 1,
                        status=Status.VIOLATION if kind == "library" else Status.NEEDS_REVIEW,
                        message=f"enables unstable feature(s) {', '.join(extra)} outside `allow_features`",
                        fix=_FIX_FEATURE,
                    )
                )
    return findings


def _check_lint_copies(repo_root: Path) -> list[Finding]:
    candidates: list[Path] = []
    for pattern in ("ci/**/*.py", "scripts/**/*.py", "_vender/*/ci/**/*.py"):
        candidates.extend(repo_root.glob(pattern))
    findings = []
    for path in sorted(set(candidates)):
        if "tests" in path.relative_to(repo_root).parts:
            continue
        if LINT_CONCURRENCY_COPY in path.read_text(encoding="utf-8", errors="replace"):
            findings.append(
                Finding(
                    rule=RUST039_RULE,
                    path=path.relative_to(repo_root).as_posix(),
                    status=Status.NEEDS_REVIEW,
                    message=f"keeps a local `{LINT_CONCURRENCY_COPY}` lint-concurrency copy",
                    fix=_FIX_LINT_COPY,
                )
            )
    return findings


def check_rust_039(repo_root: Path, workflows: list[ParsedYamlFile] | None = None) -> list[Finding]:
    """RUST-039: nightly-first toolchain plus the app/library stable-check switch."""

    if not (repo_root / "Cargo.toml").is_file():
        return []
    root_doc = _load_toml(repo_root / "Cargo.toml")
    if root_doc is None:
        return []
    kind = _project_kind(root_doc)
    if kind is None:
        return [
            Finding(
                rule=RUST039_RULE,
                path="Cargo.toml",
                status=Status.NEEDS_REVIEW,
                message="no `project_kind` under [workspace.metadata.soldr]; the nightly-first policy cannot be applied",
                fix=_FIX_KIND,
            )
        ]
    if kind not in PROJECT_KINDS:
        return [
            Finding(
                rule=RUST039_RULE,
                path="Cargo.toml",
                message=f"`project_kind = {kind!r}` must be one of {', '.join(PROJECT_KINDS)}",
                fix=_FIX_KIND,
            )
        ]
    assert isinstance(kind, str)
    if workflows is None:
        workflows = load_workflows(repo_root)
    findings = _check_toolchain_pin(repo_root)
    findings.extend(_check_stable_jobs(kind, workflows))
    findings.extend(_check_features(repo_root, root_doc, kind))
    findings.extend(_check_lint_copies(repo_root))
    return findings
