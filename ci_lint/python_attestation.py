# pyright: strict
"""GATE-020: exact-tree Python lint evidence and local-to-CI parity for prooft pushes."""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path, PurePosixPath

from ci_lint.attestations import VERSION, Definition, GateDef, load_definition, verify_commit
from ci_lint.finding import Finding
from ci_lint.proc import run_captured
from ci_lint.python_toolchain import (
    LEGACY_TOOLS,
    commands,
    has_basedpyright_config,
    lint_surface,
    ruff_config,
    ruff_import_check,
    selects_imports,
    surface_pins_soldr_below,
)
from ci_lint.soldr_lint_steps import (
    BASEDPYRIGHT,
    PYRIGHTER,
    PYTHON_SINCE,
    RUFF_CHECK,
    RUFF_FORMAT,
    SOLDR_TOOLS,
    active_checks,
    surface_command,
)
from ci_lint.toml_cursor import TomlValue

RULE = "GATE-020"
SOLDR_FIX = (
    'run `soldr lint` with "python" in [workspace.metadata.soldr.lint] steps and the tool left on '
    "(`--only`/`--skip` must not leave it out)"
)
PYTHON_LINT = tuple(
    GateDef(f"python/all/{check}", "py-static") for check in ("basedpyright", "ruff-check", "ruff-format")
)
PYTHON_LINT_PYRIGHTER = tuple(
    GateDef(f"python/all/{check}", "py-static") for check in ("pyrighter", "ruff-check", "ruff-format")
)
PYTHON_LINT_ALL = (*PYTHON_LINT_PYRIGHTER, GateDef("python/all/basedpyright", "py-static"))
SOLDR_CHECKS: dict[str, str] = {
    BASEDPYRIGHT: "basedpyright",
    PYRIGHTER: "basedpyright",
    RUFF_CHECK: "Ruff check with I",
    RUFF_FORMAT: "Ruff format --check",
}
PYTHON_UNCHANGED = GateDef("python/all/unchanged", "py-static")
CONFIG_NAMES: frozenset[str] = frozenset(
    {
        "pyproject.toml",
        "pyrightconfig.json",
        "ruff.toml",
        ".ruff.toml",
        "py-lint-baseline.json",
        "py_lint_baseline.json",
        "python-stringly-baseline.json",
    }
)


@dataclass(frozen=True)
class PythonParitySurface:
    """Eagerly parsed Python local-to-CI attestation parity signals."""

    has_py_lint_baseline: bool
    py_lint_wired: bool
    has_stringly_baseline: bool
    stringly_wired: bool


def python_input(path: str) -> bool:
    name = PurePosixPath(path)
    return (
        name.suffix in {".py", ".pyi"}
        or name.name in CONFIG_NAMES
        or name.as_posix().endswith((".basedpyright/baseline.json", ".pyrighter/baseline.json"))
    )


def python_changed(repo: Path, base: str, head: str) -> bool:
    diff = run_captured(["git", "diff", "--name-only", "-z", "--no-renames", f"{base}...{head}", "--"], cwd=repo)
    if not diff.ok:
        raise ValueError(f"[{RULE}] cannot compare the PR head with its merge base: {diff.stderr.strip()}")
    return any(python_input(path) for path in diff.stdout.split("\0") if path)


def require_python_attestation(repo: Path, base: str, head: str) -> str | None:
    """Return an unattested notice if Python changed and lacks valid client proof."""
    if not python_changed(repo, base, head):
        return None
    definition = Definition(VERSION, PYTHON_LINT_ALL, (), RULE)
    result = verify_commit(repo, head, definition, max_age_hours={})
    valid = set(result.valid)
    has_typecheck = "python/all/pyrighter" in valid or "python/all/basedpyright" in valid
    has_ruff = {"python/all/ruff-check", "python/all/ruff-format"} <= valid
    if has_typecheck and has_ruff and not result.malformed:
        return None
    return (
        f"[{RULE}] Python inputs changed without valid client attestations for "
        "pyrighter (or basedpyright), Ruff check (with I), and Ruff format; CI will run Python lint"
    )


def _soldr_checks(repo: Path, surface: list[str], ruff_options: dict[str, TomlValue]) -> set[str]:
    """The primary checks `soldr lint` runs itself (GEN-039's only lint entry point)."""
    checks = {
        SOLDR_CHECKS[label]
        for path in surface
        for command in commands(repo / path, SOLDR_TOOLS)
        for label in active_checks(surface_command(command, path), repo, sorts_imports=selects_imports(ruff_options))
        if label in SOLDR_CHECKS
    }
    return set() if checks and surface_pins_soldr_below(repo, surface, PYTHON_SINCE) else checks


def _toolchain_findings(repo: Path, paths: list[str]) -> list[Finding]:
    findings: list[Finding] = []
    if not has_basedpyright_config(repo):
        findings.append(
            Finding(
                RULE,
                "missing basedpyright configuration",
                path="pyproject.toml",
                fix="configure [tool.pyrighter], [tool.basedpyright], or pyrightconfig.json",
            )
        )
    ruff_options = ruff_config(repo)
    surface = sorted(filter(lint_surface, paths))
    seen = _soldr_checks(repo, surface, ruff_options)
    for path in surface:
        for command in commands(repo / path):
            tool = command[0]
            if tool in LEGACY_TOOLS and tool not in seen:
                findings.append(
                    Finding(
                        RULE,
                        f"primary Python lint uses {tool}",
                        path=path,
                        fix="use basedpyright, Ruff check with I, and Ruff format --check",
                    )
                )
            seen.add("basedpyright" if tool == "pyrighter" else tool)
            if command[:2] == ("ruff", "check") and ruff_import_check(command, ruff_options):
                seen.add("Ruff check with I")
            if command[:2] == ("ruff", "format") and "--check" in command:
                seen.add("Ruff format --check")
    for check in ("basedpyright", "Ruff check with I", "Ruff format --check"):
        if check not in seen:
            findings.append(
                Finding(
                    RULE,
                    f"missing primary lint command: {check}",
                    path="",
                    fix=f"wire this check into the repository's lint entry point: {SOLDR_FIX}",
                )
            )
    return findings


def _local_lint_texts(repo: Path, paths: list[str]) -> tuple[str, ...]:
    local_surfaces = [
        p for p in paths if p in ("lint", "push", "ci/local_gate.py", "Cargo.toml") or p.startswith("ci/push_")
    ]
    texts: list[str] = []
    for rel in local_surfaces:
        try:
            texts.append((repo / rel).read_text(encoding="utf-8"))
        except (OSError, UnicodeDecodeError):
            continue
    return tuple(texts)


def _scan_parity_surface(repo: Path, paths: list[str]) -> PythonParitySurface:
    texts = _local_lint_texts(repo, paths)
    has_py_lint = "ci/py-lint-baseline.json" in paths or "ci/py_lint_baseline.json" in paths
    py_lint_wired = any(
        ("py-lint-baseline.json" in t or "py_lint_baseline.json" in t) and ("ci-lint" in t or "ci_lint" in t)
        for t in texts
    )
    has_stringly = "ci/python-stringly-baseline.json" in paths
    stringly_wired = any("lint_stringly" in t or "python-stringly-baseline.json" in t for t in texts)
    return PythonParitySurface(
        has_py_lint_baseline=has_py_lint,
        py_lint_wired=py_lint_wired,
        has_stringly_baseline=has_stringly,
        stringly_wired=stringly_wired,
    )


def evaluate_python_parity(surface: PythonParitySurface) -> tuple[Finding, ...]:
    """Pure decision logic for local-to-CI Python ratchet parity (soldr#5431/#5432)."""

    findings: list[Finding] = []
    if surface.has_py_lint_baseline and not surface.py_lint_wired:
        findings.append(
            Finding(
                rule=RULE,
                path="ci/py-lint-baseline.json",
                message=(
                    "repository tracks ci/py-lint-baseline.json (PY-002/PY-003) without wiring "
                    "`ci-lint py lint` into its local Python lint / `./push` attestation surface"
                ),
                fix=(
                    "run `ci-lint py lint --root . --baseline ci/py-lint-baseline.json` in the local "
                    "Python lint (`py-static`) / `./push` preflight so PY-002/PY-003 fail locally "
                    "before pushing to CI (see docs/case-studies/push-python-attestation-py002-gap.md)"
                ),
            )
        )
    if surface.has_stringly_baseline and not surface.stringly_wired:
        findings.append(
            Finding(
                rule=RULE,
                path="ci/python-stringly-baseline.json",
                message=(
                    "repository tracks ci/python-stringly-baseline.json without wiring "
                    "`lint_stringly.py` into its local Python lint / `./push` attestation surface"
                ),
                fix=(
                    "wire `lint_stringly.py` into the local Python lint (`py-static`) / `./push` "
                    "preflight so stringly-typed Python regressions fail locally before CI (soldr#5432)"
                ),
            )
        )
    return tuple(findings)


def check_gate_020(repo: Path) -> list[Finding]:
    tracked = run_captured(["git", "ls-files", "-z", "--cached", "--others", "--exclude-standard"], cwd=repo)
    if not tracked.ok:
        return []
    paths = sorted({path for path in tracked.stdout.split("\0") if path and (repo / path).is_file()})
    if not any(PurePosixPath(path).suffix in {".py", ".pyi"} for path in paths):
        return []
    findings = _toolchain_findings(repo, paths)
    findings.extend(evaluate_python_parity(_scan_parity_surface(repo, paths)))
    loaded = load_definition(repo)
    if loaded is None:
        return findings
    has_valid_gates = loaded.definition is not None and (
        all(loaded.definition.gate(gate.path) == gate for gate in PYTHON_LINT_PYRIGHTER)
        or all(loaded.definition.gate(gate.path) == gate for gate in PYTHON_LINT)
    )
    if not has_valid_gates:
        findings.append(
            Finding(
                rule=RULE,
                path="ci-attestations.yml",
                message="ci-attestations.yml with tracked Python sources must declare all three Python lint gates",
                fix="declare python/all/pyrighter (or python/all/basedpyright), python/all/ruff-check, and python/all/ruff-format for lane py-static and record all three after the checks pass",
            )
        )
    return findings
