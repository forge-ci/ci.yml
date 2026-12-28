# pyright: strict
"""GATE-022: audit lint lane input-globs and Rust `include_str!` lane parity (#532, soldr#5468).

prooft keys a non-Rust lane's proof on `lanes.<id>.inputs` in `ci-attestations.yml`,
so a file the checker reads but no glob matches can change while the old proof
stays valid (prooft's retrospective: `ruff format` also checks Python blocks in
Markdown). This compares the tracked files of each file class the lane's gates
read with those globs. It also delegates to `ci_lint.rust_attestation` to verify
that `local-gate.toml` / `ci.toml` Rust lane `exclude` globs never drop tracked
files embedded via `include_str!`/`include_bytes!` in `crates/`. All findings
report `needs_review`, which never fails a run.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path, PurePosixPath

from ci_lint.finding import Finding, Status
from ci_lint.globs import glob_to_regex
from ci_lint.mini_yaml import MiniYamlError, parse
from ci_lint.repo_files import list_repo_files
from ci_lint.rust_attestation import check_rust_include_str_parity
from ci_lint.yaml_io import YamlValue

RULE = "GATE-022"
DEFINITION = "ci-attestations.yml"
VENDORED = frozenset({"vendor", "_vender", "node_modules"})
MAX_EXAMPLES = 5


@dataclass(frozen=True)
class FileClass:
    """Files a checker reads, by suffix or exact basename."""

    suffixes: frozenset[str] = frozenset()
    names: frozenset[str] = frozenset()

    def __or__(self, other: FileClass) -> FileClass:
        return FileClass(self.suffixes | other.suffixes, self.names | other.names)

    def holds(self, path: PurePosixPath) -> bool:
        return path.suffix in self.suffixes or path.name in self.names


PYTHON = FileClass(frozenset({".py", ".pyi"}), frozenset({"pyproject.toml", "uv.lock"}))
RUFF = FileClass(frozenset({".ipynb"}), frozenset({"ruff.toml", ".ruff.toml"}))
CPP = FileClass(
    frozenset({".c", ".cc", ".cpp", ".cxx", ".h", ".hh", ".hpp", ".hxx", ".inl", ".ipp", ".cmake"}),
    frozenset({"CMakeLists.txt", "CMakePresets.json"}),
)
# What each (ecosystem, check) reads; an unlisted check of the ecosystem reads its base class.
EXTRA = {
    ("python", "fmt"): RUFF | FileClass(frozenset({".md"})),
    ("python", "lint"): RUFF,
    ("python", "types"): FileClass(names=frozenset({"mypy.ini", "pyrightconfig.json", "baseline.json"})),
    ("python", "pyrighter"): FileClass(names=frozenset({"pyrightconfig.json", "baseline.json"})),
    ("python", "basedpyright"): FileClass(names=frozenset({"pyrightconfig.json", "baseline.json"})),
    ("cpp", "fmt"): FileClass(names=frozenset({".clang-format"})),
    ("cpp", "lint"): FileClass(names=frozenset({".clang-tidy"})),
}
BASE = {"python": PYTHON, "cpp": CPP}


@dataclass
class LaneReads:
    gates: list[str] = field(default_factory=list)
    reads: FileClass = field(default_factory=FileClass)


def _lane_reads(gates: dict[str, YamlValue]) -> dict[str, LaneReads]:
    out: dict[str, LaneReads] = {}
    for gate, body in gates.items():
        parts = gate.split("/")
        lane = body.get("lane") if isinstance(body, dict) else None
        if len(parts) != 3 or parts[0] not in BASE or not isinstance(lane, str):
            continue
        entry = out.setdefault(lane, LaneReads())
        entry.gates.append(str(gate))
        entry.reads |= BASE[parts[0]] | EXTRA.get((parts[0], parts[2]), FileClass())
    return out


def _strings(value: YamlValue) -> tuple[str, ...]:
    return tuple(x for x in value if isinstance(x, str)) if isinstance(value, list) else ()


def _check_attestation_inputs(repo_root: Path) -> list[Finding]:
    try:
        doc = parse((repo_root / DEFINITION).read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, MiniYamlError):
        return []  # absent, or GATE-010/017 report the unreadable file
    if not isinstance(doc, dict):
        return []
    lanes, gates = doc.get("lanes"), doc.get("gates")
    if not isinstance(lanes, dict) or not isinstance(gates, dict):
        return []
    reads = _lane_reads(gates)
    files: list[str] | None = None
    findings: list[Finding] = []
    for name, lane in lanes.items():
        if name not in reads or not isinstance(lane, dict):
            continue
        patterns = tuple(glob_to_regex(p) for p in _strings(lane.get("inputs")))
        if not patterns:
            continue  # no key, so the proof is bound to the exact tree
        if files is None:
            files = sorted(list_repo_files(repo_root))
        # The lane's own command is an input too (`./lint` has no suffix).
        run = {token.removeprefix("./") for token in _strings(lane.get("run"))}
        missed = [
            rel
            for rel in files
            if (rel in run or reads[name].reads.holds(PurePosixPath(rel)))
            and not VENDORED & set(PurePosixPath(rel).parts[:-1])
            and not any(p.match(rel) for p in patterns)
        ]
        if missed:
            shown = ", ".join(missed[:MAX_EXAMPLES]) + (", ..." if len(missed) > MAX_EXAMPLES else "")
            findings.append(
                Finding(
                    rule=RULE,
                    path=DEFINITION,
                    status=Status.NEEDS_REVIEW,
                    message=f"lane '{name}' ({', '.join(reads[name].gates)}) keys its proof on `inputs` that miss "
                    f"{len(missed)} tracked file(s) its checkers read: {shown}",
                    fix="add globs covering them to the lane's `inputs`, or drop `inputs` so the proof stays bound "
                    "to the exact tree",
                )
            )
    return findings


def check_gate_022(repo_root: Path) -> list[Finding]:
    findings = _check_attestation_inputs(repo_root)
    findings.extend(check_rust_include_str_parity(repo_root))
    return findings
