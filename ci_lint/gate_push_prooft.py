"""GATE-014: `./push` delegates to the prooft runner. GATE-017: nothing is built
before lint passed (owner directive 2026-11-22, docs/policy-general.md).
GATE-019: the local attestation covers lint for every target; tests run in CI
(owner directives 2026-11-28 and 2026-11-29).

The prooft runner owns the publishing sequence so every repository gets the
same order and the same refusals: lint (`soldr lint` for Rust: rustfmt, plus
Clippy and Dylint for the host and every shipped cross target), then
`git push --force-with-lease` and the PR. Tests are not part of the push: the
self-hosted CI pool (the Dell runners) runs them on every PR (GATE-019). `./push` is a thin delegation to it; a repository that re-implements the
sequence drifts (tests before lint, a second push path, a bypass flag).

Static clauses, checked by `precheck` (group 17) and `local-gate lint`:

GATE-014
1. a repository with `ci-attestations.yml` ships a root `./push`
   (`needs_review` for a `local-gate.toml`-only repository, which needs a
   `ci-attestations.yml` before it can move to prooft);
2. `./push` invokes `prooft` (the runner, `prooft --push`);
3. `./push` does not publish or attest by itself: no `git push`,
   `gh pr create`, `gh pr ready`, `ci-lint local-gate run`, `prooft run`
   or `prooft soldr` (the runner calls those);
4. `./push` does not pass `--no-lint`.

GATE-017
5. a repository with `./push` declares a runnable lint lane in
   `ci-attestations.yml`: a lane with `run:` whose stage is lint (declared
   `stage: lint`, or every gate of the lane is a lint check). That lane is
   what `prooft` runs first and what `prooft check-build` keys its build
   permission on. It is also the lane that stamps the `Local-Gate:` trailer
   (e.g. `ci-lint local-gate run` over a lint-only `local-gate.toml`); no
   test lane is needed or allowed (GATE-019).

GATE-019
6. `ci-attestations.yml` maps no test-class gate to a local lane: a gate whose
   check is a test (`test`, `unit`, `nextest`, `doctest`, `wine`, `vm`,
   `replay`, `e2e`, `integration`, `cross-run`, ..., any `-`/`_` word of it)
   or whose `fidelity` is `vm`/`emulation`. CI must run those, so no remote
   test job can skip on a local attestation;
7. no prooft lane declares `stage: test`;
8. `./push` does not pass `--test`;
9. (review) a Rust repository whose `ci.toml [platforms]` declares targets
   attests Clippy and Dylint locally for each of them
   (`rust/<target>/clippy`, `rust/<target>/dylint`, or `rust/all/<check>`).
Lint for a cross target (`rust/x86_64-pc-windows-msvc/clippy`,
`rust/aarch64-apple-darwin/dylint`) is local lint, never test-class: the rule
keys on the gate's check segment, never on its platform or lane name.
CI-mode therefore skips only jobs whose every gate is a lint gate.
"""

from __future__ import annotations

import re
import tomllib
from dataclasses import dataclass
from pathlib import Path

from ci_lint.finding import Finding, Status
from ci_lint.input_audit import check_gate_022
from ci_lint.mini_yaml import MiniYamlError, parse
from ci_lint.python_attestation import check_gate_020
from ci_lint.shell_lint import check_gate_021
from ci_lint.yaml_io import YamlValue

RULE_PUSH = "GATE-014"
RULE_LINT_FIRST = "GATE-017"
RULE_TESTS_REMOTE = "GATE-019"
PUSH = "push"
DEFINITION = "ci-attestations.yml"
LOCAL_GATE = "local-gate.toml"
# A delegating `./push` is a few lines; past this it is probably re-implementing the runner.
THIN_LINES = 25
LINT_CHECKS = frozenset({"fmt", "lint", "clippy", "dylint", "types", "check", "static"})
# A check whose name has one of these `-`/`_` words is a test: CI runs it (GATE-019).
TEST_WORDS = frozenset(
    {
        "test",
        "tests",
        "unit",
        "nextest",
        "doctest",
        "doctests",
        "wine",
        "vm",
        "winvm",
        "replay",
        "replays",
        "e2e",
        "integration",
        "run",
        "tier2",
        "tier3",
        "smoke",
    }
)
LOCAL_FIDELITIES = frozenset({"vm", "emulation"})
DELEGATE = 'os.execvp("prooft", ["prooft", "--push", *sys.argv[1:]])'
FIX_DELEGATE = (
    f"make `./push` a thin Python delegation to the prooft runner (GEN-005 bans an extensionless shell "
    f"script): `#!/usr/bin/env python`, then `{DELEGATE}` "
    "(resolve `prooft` from the repository's single prooft pin, GATE-014 item 5); prooft runs the lint "
    "lanes, then pushes with a lease and opens or reuses the PR (tests run in CI, GATE-019)"
)
FIX_LINT_LANE = (
    "declare the lint lane's command in ci-attestations.yml so the runner can run it first: "
    "`lanes: {rust: {run: soldr}}` for a Rust repository (`soldr lint` in porcelain mode), or "
    "`lanes:` / `lint:` / `run: [./lint]` (block style), adding `stage: lint` when its gates are not lint checks"
)
_PUBLISH = re.compile(
    r"\bgit\s+(?:-C\s+\S+\s+)?push\b"
    r"|\bgh\s+pr\s+(?:create|ready|merge)\b"
    r"|\bci-lint\s+local-gate\s+run\b"
    r"|\bprooft\s+(?:-C\s+\S+\s+)?(?:run|soldr|apply)\b"
)
_PROOFT = re.compile(r"\bprooft\b")
_PASSES_TEST = re.compile(r"""(?:^|[\s'"])--test(?:[\s'",\]]|$)""")
# `["git", "push"]` and `"git push"` read the same: drop quotes, brackets and commas.
_ARGV_PUNCT = re.compile(r"[\'\"\[\](),]")


@dataclass(frozen=True)
class CodeLine:
    number: int
    text: str


def _code_lines(text: str) -> list[CodeLine]:
    """Lines that are code: comments and Python docstring blocks are prose."""
    lines: list[CodeLine] = []
    quote: str | None = None  # the open docstring delimiter
    for number, raw in enumerate(text.splitlines(), 1):
        line = raw.strip()
        if quote is not None:
            if quote in line:
                quote = None
            continue
        if line.startswith(('"""', "'''")):
            delim = line[:3]
            if delim not in line[3:]:
                quote = delim
            continue
        if not line or line.startswith(("#", "//", "rem ", "REM ", "::")):
            continue
        lines.append(CodeLine(number, line))
    return lines


def _finding(
    rule: str, message: str, fix: str, line: int | None = None, status: Status = Status.VIOLATION, path: str = PUSH
) -> Finding:
    return Finding(rule=rule, path=path, line=line, message=message, fix=fix, status=status)


def check_gate_014(repo_root: Path) -> list[Finding]:
    """`./push` is optional (ci.yml#597); validate its hygiene only when present."""
    push = repo_root / PUSH
    if not push.is_file():
        return []
    try:
        text = push.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError) as exc:
        return [_finding(RULE_PUSH, f"`./push` is unreadable ({exc})", FIX_DELEGATE, status=Status.NEEDS_REVIEW)]
    code = _code_lines(text)
    findings: list[Finding] = []
    if not any(_PROOFT.search(c.text) for c in code):
        findings.append(_finding(RULE_PUSH, "`./push` does not delegate to the prooft runner", FIX_DELEGATE))
    for c in code:
        number, line = c.number, c.text
        match = _PUBLISH.search(" ".join(_ARGV_PUNCT.sub(" ", line).split()))
        if match:
            findings.append(
                _finding(
                    RULE_PUSH,
                    f"`./push` runs `{match.group(0)}` itself instead of leaving publishing to `prooft --push`",
                    FIX_DELEGATE,
                    number,
                )
            )
        if "--no-lint" in line:
            findings.append(
                _finding(
                    RULE_PUSH,
                    "`./push` skips lint (`--no-lint`); lint is the first stage of every push",
                    "drop `--no-lint`; a contributor who must skip lint runs `prooft --no-lint` by hand (discouraged)",
                    number,
                )
            )
    if len(code) > THIN_LINES and not findings:
        findings.append(
            _finding(
                RULE_PUSH,
                f"`./push` has {len(code)} lines of code; a delegation to `prooft --push` needs a few",
                FIX_DELEGATE,
                status=Status.NEEDS_REVIEW,
            )
        )
    return findings


def _lane_checks(gates: object, lane: str) -> list[str]:
    """The check names (last path segment) of every gate `lane` proves."""
    if not isinstance(gates, dict):
        return []
    return [
        str(path).rsplit("/", 1)[-1]
        for path, body in gates.items()
        if isinstance(body, dict) and body.get("lane") == lane
    ]


def runnable_lint_lanes(doc: object) -> list[str]:
    """Lanes the prooft runner runs first: a `run`, and stage lint (declared or inferred)."""

    if not isinstance(doc, dict):
        return []
    lanes = doc.get("lanes")
    found: list[str] = []
    for lane, spec in lanes.items() if isinstance(lanes, dict) else ():
        if not isinstance(spec, dict) or "run" not in spec:
            continue
        stage = spec.get("stage")
        if stage is None:
            gate_checks = _lane_checks(doc.get("gates"), str(lane))
            stage = "lint" if gate_checks and all(c in LINT_CHECKS for c in gate_checks) else "test"
        if stage == "lint":
            found.append(str(lane))
    return found


def check_gate_017(repo_root: Path) -> list[Finding]:
    if not (repo_root / PUSH).is_file():
        return []
    path = repo_root / DEFINITION
    if not path.is_file():
        return [
            _finding(
                RULE_LINT_FIRST,
                "`./push` exists but there is no ci-attestations.yml to name its lint lane",
                FIX_LINT_LANE,
                path=DEFINITION,
            )
        ]
    try:
        doc = parse(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, MiniYamlError) as exc:
        return [
            _finding(
                RULE_LINT_FIRST,
                f"ci-attestations.yml is unreadable ({exc})",
                FIX_LINT_LANE,
                status=Status.NEEDS_REVIEW,
                path=DEFINITION,
            )
        ]
    if not runnable_lint_lanes(doc):
        return [
            _finding(
                RULE_LINT_FIRST,
                "ci-attestations.yml declares no runnable lint lane, so `prooft` cannot "
                "lint first and `prooft check-build` refuses every build",
                FIX_LINT_LANE,
                path=DEFINITION,
            )
        ]
    return []


FIX_TESTS_REMOTE = (
    "attest lint (every target) only: drop the test-class gate (and its lane) from ci-attestations.yml and from `jobs:`, and "
    "take its job out of `[gate.trust].skip`, so the self-hosted CI pool runs it on every PR; "
    "`./push` runs no tests (owner directive 2026-11-28)"
)


def is_test_check(check: str) -> bool:
    """Whether a gate's check segment names a test (any `-`/`_` word in TEST_WORDS)."""
    return any(word in TEST_WORDS for word in re.split(r"[-_]", check.lower()))


def _push_passes_test(repo_root: Path) -> list[Finding]:
    try:
        code = _code_lines((repo_root / PUSH).read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError):
        return []
    return [
        _finding(
            RULE_TESTS_REMOTE,
            "`./push` passes `--test`; tests run in CI, not on the pushing host",
            "drop `--test` from `./push`",
            c.number,
        )
        for c in code
        if _PASSES_TEST.search(c.text)
    ]


def _test_stage_lanes(doc: dict[str, YamlValue]) -> list[Finding]:
    lanes = doc.get("lanes")
    return [
        _finding(
            RULE_TESTS_REMOTE,
            f"prooft lane '{lane}' is `stage: test`; the push attests lint only",
            FIX_TESTS_REMOTE,
            path=DEFINITION,
        )
        for lane, spec in (lanes.items() if isinstance(lanes, dict) else ())
        if isinstance(spec, dict) and spec.get("stage") == "test"
    ]


def _local_test_gates(doc: dict[str, YamlValue]) -> list[Finding]:
    gates = doc.get("gates")
    findings: list[Finding] = []
    for gate, body in gates.items() if isinstance(gates, dict) else ():
        if not isinstance(body, dict) or "lane" not in body:
            continue
        check = str(gate).rsplit("/", 1)[-1]
        fidelity = body.get("fidelity")
        if not (is_test_check(check) or fidelity in LOCAL_FIDELITIES):
            continue
        why = f"fidelity {fidelity}" if fidelity in LOCAL_FIDELITIES else f"check `{check}`"
        findings.append(
            _finding(
                RULE_TESTS_REMOTE,
                f"test-class gate '{gate}' ({why}) is attested by local lane '{body.get('lane')}'; CI must run it",
                FIX_TESTS_REMOTE,
                path=DEFINITION,
            )
        )
    return findings


FIX_ALL_TARGETS = (
    "lint every shipped target locally: map `rust/<target>/clippy` and `rust/<target>/dylint` for each "
    "`ci.toml [platforms]` target to the lint lane (prooft runs `soldr lint`, which lints the host and every "
    "declared cross target), so CI skips the attested lint jobs and runs only tests"
)


def _ci_toml_targets(repo_root: Path) -> list[str]:
    try:
        data = tomllib.loads((repo_root / "ci.toml").read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, tomllib.TOMLDecodeError):
        return []
    platforms = data.get("platforms")
    targets = [
        str(spec["target"])
        for spec in (platforms.values() if isinstance(platforms, dict) else ())
        if isinstance(spec, dict) and spec.get("target")
    ]
    return list(dict.fromkeys(targets))


def _cargo_soldr_targets(repo_root: Path) -> list[str]:
    try:
        data = tomllib.loads((repo_root / "Cargo.toml").read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, tomllib.TOMLDecodeError):
        return []
    workspace = data.get("workspace")
    metadata = workspace.get("metadata") if isinstance(workspace, dict) else None
    soldr = metadata.get("soldr") if isinstance(metadata, dict) else None
    raw = soldr.get("targets") if isinstance(soldr, dict) else None
    if not isinstance(raw, list):
        return []
    return list(dict.fromkeys(str(t) for t in raw if isinstance(t, str) and t))


def _lane_runs_soldr(doc: dict[str, YamlValue], lane: object) -> bool:
    lanes = doc.get("lanes")
    if not isinstance(lanes, dict) or not isinstance(lane, str):
        return False
    spec = lanes.get(lane)
    if not isinstance(spec, dict):
        return False
    run = spec.get("run")
    if isinstance(run, str):
        stripped = run.strip()
        return stripped == "soldr" or stripped.startswith("soldr ")
    return isinstance(run, list) and bool(run) and str(run[0]) == "soldr"


def _rust_all_lint_soldr(doc: dict[str, YamlValue], gates: dict[str, YamlValue]) -> bool:
    body = gates.get("rust/all/lint")
    return isinstance(body, dict) and _lane_runs_soldr(doc, body.get("lane"))


def _missing_target_lint(repo_root: Path, doc: dict[str, YamlValue]) -> list[Finding]:
    """Clause 9 (review): every declared target has local Clippy and Dylint gates.

    Recognizes `rust/all/lint` backed by `run: soldr` (PR #590) and targets
    declared in both `ci.toml [platforms]` and `Cargo.toml`
    `[workspace.metadata.soldr].targets`.
    """
    gates = doc.get("gates")
    if not isinstance(gates, dict):
        return []
    local = {str(g) for g, b in gates.items() if isinstance(b, dict) and "lane" in b}
    if not any(g.startswith("rust/") for g in local):
        return []
    ci_targets = _ci_toml_targets(repo_root)
    soldr_targets = _cargo_soldr_targets(repo_root)
    targets = list(dict.fromkeys([*ci_targets, *soldr_targets]))
    soldr_all_lint = _rust_all_lint_soldr(doc, gates)
    findings: list[Finding] = []
    for target in targets:
        if soldr_all_lint and (not soldr_targets or target in soldr_targets):
            continue
        missing = [
            c for c in ("clippy", "dylint") if f"rust/{target}/{c}" not in local and f"rust/all/{c}" not in local
        ]
        if missing:
            source = "ci.toml" if target in ci_targets else "Cargo.toml"
            findings.append(
                _finding(
                    RULE_TESTS_REMOTE,
                    f"{source} target `{target}` has no locally attested "
                    f"{' or '.join(missing)} gate; the push lints every shipped target",
                    FIX_ALL_TARGETS,
                    status=Status.NEEDS_REVIEW,
                    path=DEFINITION,
                )
            )
    return findings


def check_gate_019(repo_root: Path) -> list[Finding]:
    findings = _push_passes_test(repo_root) if (repo_root / PUSH).is_file() else []
    path = repo_root / DEFINITION
    if not path.is_file():
        return findings
    try:
        doc = parse(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, MiniYamlError):
        return findings  # GATE-010/017 report the unreadable file
    if isinstance(doc, dict):
        findings += [*_test_stage_lanes(doc), *_local_test_gates(doc), *_missing_target_lint(repo_root, doc)]
    return findings


def check_push_prooft(repo_root: Path) -> list[Finding]:
    return [
        *check_gate_014(repo_root),
        *check_gate_017(repo_root),
        *check_gate_019(repo_root),
        *check_gate_020(repo_root),
        *check_gate_021(repo_root),
        *check_gate_022(repo_root),
    ]
