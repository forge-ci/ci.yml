"""GATE-020: exact-tree Python lint evidence for prooft pushes."""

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
    PYTHON_SINCE,
    RUFF_CHECK,
    RUFF_FORMAT,
    SOLDR_TOOLS,
    active_checks,
    surface_command,
)

RULE = "GATE-020"
SOLDR_FIX = (
    'run `soldr lint` with "python" in [workspace.metadata.soldr.lint] steps and the tool left on '
    "(`--only`/`--skip` must not leave it out)"
)
PYTHON_LINT = tuple(
    GateDef(f"python/all/{check}", "py-static") for check in ("basedpyright", "ruff-check", "ruff-format")
)
SOLDR_CHECKS = {
    BASEDPYRIGHT: "basedpyright",
    RUFF_CHECK: "Ruff check with I",
    RUFF_FORMAT: "Ruff format --check",
}
PYTHON_UNCHANGED = GateDef("python/all/unchanged", "py-static")
CONFIG_NAMES = frozenset(
    {
        "pyproject.toml",
        "pyrightconfig.json",
        "ruff.toml",
        ".ruff.toml",
        "py-lint-baseline.json",
    }
)


def python_input(path: str) -> bool:
    name = PurePosixPath(path)
    return (
        name.suffix in {".py", ".pyi"}
        or name.name in CONFIG_NAMES
        or name.as_posix().endswith(".basedpyright/baseline.json")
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
    definition = Definition(VERSION, PYTHON_LINT, (), RULE)
    result = verify_commit(repo, head, definition, max_age_hours={})
    required = {gate.path for gate in PYTHON_LINT}
    if required <= set(result.valid) and not result.malformed:
        return None
    return (
        f"[{RULE}] Python inputs changed without valid client attestations for "
        "basedpyright, Ruff check (with I), and Ruff format; CI will run Python lint"
    )


def _soldr_checks(repo: Path, surface: list[str], ruff_options: dict) -> set[str]:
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
    findings = []
    if not has_basedpyright_config(repo):
        findings.append(
            Finding(
                RULE,
                "missing basedpyright configuration",
                path="pyproject.toml",
                fix="configure [tool.basedpyright] or pyrightconfig.json",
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
            seen.add(tool)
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


def _py_lint_ratchet_wired(repo: Path, paths: list[str]) -> bool:
    """True when `ci-lint py lint` (PY-002/PY-003) is wired into a local Python lint/push surface."""
    local_surfaces = [
        p for p in paths if p in ("lint", "push", "ci/local_gate.py", "Cargo.toml") or p.startswith("ci/push_")
    ]
    for rel in local_surfaces:
        try:
            text = (repo / rel).read_text(encoding="utf-8")
        except (OSError, UnicodeDecodeError):
            continue
        if "py-lint-baseline.json" in text and ("ci-lint" in text or "ci_lint" in text):
            return True
    return False


def check_gate_020(repo: Path) -> list[Finding]:
    tracked = run_captured(["git", "ls-files", "-z"], cwd=repo)
    if not tracked.ok:
        return []
    paths = tracked.stdout.strip("\0").split("\0")
    if not any(PurePosixPath(path).suffix in {".py", ".pyi"} for path in paths):
        return []
    findings = _toolchain_findings(repo, paths)
    if "ci/py-lint-baseline.json" in paths and not _py_lint_ratchet_wired(repo, paths):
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
    loaded = load_definition(repo)
    if loaded is None:
        return findings
    if not (loaded.definition and all(loaded.definition.gate(gate.path) == gate for gate in PYTHON_LINT)):
        findings.append(
            Finding(
                rule=RULE,
                path="ci-attestations.yml",
                message="ci-attestations.yml with tracked Python sources must declare all three Python lint gates",
                fix="declare python/all/basedpyright, python/all/ruff-check, and python/all/ruff-format for lane py-static and record all three after the checks pass",
            )
        )
    return findings
