"""GATE-020: exact-tree Python lint evidence for prooft pushes."""

from pathlib import Path, PurePosixPath

from ci_lint.attestations import VALID, VERSION, Definition, GateDef, load_definition, verify_commit
from ci_lint.finding import Finding
from ci_lint.proc import run_captured
from ci_lint.python_toolchain import (
    LEGACY_TOOLS,
    commands,
    has_basedpyright_config,
    lint_surface,
    ruff_config,
    ruff_import_check,
)

RULE = "GATE-020"
PYTHON_LINT = tuple(
    GateDef(f"python/all/{check}", "py-static") for check in ("basedpyright", "ruff-check", "ruff-format")
)
PYTHON_UNCHANGED = GateDef("python/all/unchanged", "py-static")
CONFIG_NAMES = frozenset(
    {
        "pyproject.toml",
        "pyrightconfig.json",
        "ruff.toml",
        ".ruff.toml",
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
    valid = {status.gate for status in result.statuses if status.state == VALID}
    if required <= valid and not result.malformed:
        return None
    return (
        f"[{RULE}] Python inputs changed without valid client attestations for "
        "basedpyright, Ruff check (with I), and Ruff format; CI will run Python lint"
    )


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
    seen: set[str] = set()
    ruff_options = ruff_config(repo)
    for path in sorted(filter(lint_surface, paths)):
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
                    fix="wire this check into the repository's lint entry point",
                )
            )
    return findings


def check_gate_020(repo: Path) -> list[Finding]:
    tracked = run_captured(["git", "ls-files", "-z"], cwd=repo)
    if not tracked.ok:
        return []
    paths = tracked.stdout.strip("\0").split("\0")
    if not any(PurePosixPath(path).suffix in {".py", ".pyi"} for path in paths):
        return []
    findings = _toolchain_findings(repo, paths)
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
