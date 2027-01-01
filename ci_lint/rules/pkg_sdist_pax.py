"""PKG-012: PyPI PAX-format source distribution (`.tar.gz`) enforcement.

Motivating incident: `talos-hq/clud` upload of `clud-2.8.86.tar.gz` (2026-12-23)
received PyPI's GNU-tar deprecation warning (`pypi/warehouse#21139`, tracking
hard rejection in `pypi/warehouse#21012`). Direct inspection showed 1,142/1,142
tar headers carried GNU magic `b"ustar  \\x00"` (plus 4 GNU `'L'` `@LongLink`
blocks) because `uv.lock` pinned `maturin == 1.13.1`, predating
`PyO3/maturin#3203` (`v1.14.0`, PAX headers) and `#3241` (`v1.15.0`, PAX
UID/GID headers).

Static precheck & `ci-lint local-gate lint`:
  1. `uv.lock` pinning `maturin < 1.14.0`.
  2. `pyproject.toml` pinning or capping `maturin` below `1.14.0`.
  3. Non-test `ci/*.py` / `.github/scripts/*.py` sdist builders passing
     `tarfile.GNU_FORMAT` or `tarfile.USTAR_FORMAT`.
  4. Workflow `run:` steps creating an sdist `.tar.gz` via CLI `tar` with a
     non-PAX `--format` or omitting `--format=pax`.

Runtime (`ci-lint wheel check --sdist` and `ci-lint release verify`):
  Validates every tar member of the staged `.tar.gz` against PyPI Warehouse's
  `_is_valid_sdist_tar` rules (`TAR_PAX_IDENTITY = b"ustar\\x0000"`, rejecting
  `TAR_GNU_IDENTITY = b"ustar  \\x00"`, V7/unknown headers, GNU `'L'`/`'K'`/`'S'`
  blocks, sparse members, and `CONTTYPE` `'7'` members).

A same-line `# ci-lint: allow PKG-012 <reason>` excuses a deliberate static
exception during an active migration.
"""

from __future__ import annotations

import ast
import gzip
import io
import posixpath
import re
import tarfile
import tomllib
from dataclasses import dataclass
from pathlib import Path

from ci_lint.finding import Finding, Status
from ci_lint.repo_files import list_repo_files
from ci_lint.rules.test_invocations import allowed, iter_run_lines, split_commands
from ci_lint.run_cache import parse_module, walk
from ci_lint.toml_cursor import TomlValue

RULE = "PKG-012"
POLICY = "docs/policy-rust.md#pypi-pax-format-source-distributions-pkg-012"


@dataclass(frozen=True, order=True)
class SemVer:
    """Typed `(major, minor, patch)` version for `maturin` comparisons."""

    major: int
    minor: int
    patch: int


MIN_MATURIN_PAX_VERSION = SemVer(1, 14, 0)
TAR_PAX_IDENTITY = b"ustar\x0000"
TAR_GNU_IDENTITY = b"ustar  \x00"
_GNU_EXT_TYPEFLAGS = frozenset((b"L", b"K", b"S"))

_PY_SCRIPT_RE = re.compile(r"^(?:ci|\.github/scripts)/.*\.py$")
_VERSION_RE = re.compile(r"^(\d+)(?:\.(\d+))?(?:\.(\d+))?")
_MATURIN_REQ_RE = re.compile(r"^\s*maturin(?:\[[^\]]*\])?\s*(.*)$", re.IGNORECASE)
_CLAUSE_RE = re.compile(r"(==|~=|<|<=)\s*([0-9][0-9A-Za-z._*-]*)")
_SDIST_TAR_HINT_RE = re.compile(r"(?:\bsdist\b|dist/[^\s'\"]*\.tar\.gz)", re.IGNORECASE)
_BAD_TAR_FORMATS = frozenset(("gnu", "oldgnu", "v7", "ustar"))
_BAD_TARFILE_CONSTS = frozenset(("GNU_FORMAT", "USTAR_FORMAT"))


@dataclass(frozen=True)
class SdistTarSummary:
    """Header classification counts for a `.tar.gz` source distribution."""

    member_count: int
    gnu_headers: int
    gnu_ext_blocks: int
    non_pax_headers: int
    sparse_members: int
    contiguous_members: int

    @property
    def has_violations(self) -> bool:
        return any(
            (
                self.gnu_headers,
                self.gnu_ext_blocks,
                self.non_pax_headers,
                self.sparse_members,
                self.contiguous_members,
            )
        )


def _parse_version(raw: str) -> SemVer | None:
    cleaned = raw.strip().rstrip(".*")
    match = _VERSION_RE.match(cleaned)
    if not match:
        return None
    major = int(match.group(1))
    minor = int(match.group(2) or 0)
    patch = int(match.group(3) or 0)
    return SemVer(major, minor, patch)


def _load_toml(path: Path) -> dict[str, TomlValue] | None:
    try:
        with path.open("rb") as fh:
            data = tomllib.load(fh)
    except (OSError, tomllib.TOMLDecodeError):
        return None
    return data if isinstance(data, dict) else None


def _find_lock_maturin_version_line(lock_lines: list[str], version: str) -> int | None:
    in_maturin = False
    for idx, line in enumerate(lock_lines, start=1):
        stripped = line.strip()
        if stripped == "[[package]]":
            in_maturin = False
        elif stripped in ('name = "maturin"', "name = 'maturin'"):
            in_maturin = True
        elif in_maturin and stripped.startswith("version") and version in stripped:
            return idx
    return None


def _check_uv_lock_maturin(repo_root: Path) -> list[Finding]:
    lock_path = repo_root / "uv.lock"
    if not lock_path.is_file():
        return []
    doc = _load_toml(lock_path)
    if doc is None:
        return []
    packages = doc.get("package")
    if not isinstance(packages, list):
        return []
    lock_lines = lock_path.read_text(encoding="utf-8", errors="replace").splitlines()
    findings: list[Finding] = []
    for pkg in packages:
        if not isinstance(pkg, dict) or pkg.get("name") != "maturin":
            continue
        raw_ver = pkg.get("version")
        if not isinstance(raw_ver, str):
            continue
        parsed = _parse_version(raw_ver)
        if parsed is None or parsed >= MIN_MATURIN_PAX_VERSION:
            continue
        line_no = _find_lock_maturin_version_line(lock_lines, raw_ver)
        if line_no is not None and allowed(lock_lines[line_no - 1], RULE):
            continue
        findings.append(
            Finding(
                rule=RULE,
                path="uv.lock",
                line=line_no,
                message=(
                    f"`uv.lock` pins `maturin == {raw_ver}` (< 1.14.0), which emits GNU-style "
                    'tar headers (`b"ustar  \\x00"` / `@LongLink`) in `.tar.gz` sdists that '
                    "PyPI deprecates and plans to reject (`pypi/warehouse#21012`)"
                ),
                fix=(
                    "upgrade maturin to `>=1.15,<2` in `pyproject.toml` and run "
                    "`uv lock --upgrade-package maturin` (maturin >= 1.14 emits PAX headers "
                    "per PyO3/maturin#3203; >= 1.15 adds PAX UID/GID per #3241), or excuse "
                    f"with `# ci-lint: allow {RULE} <reason>` ({POLICY})"
                ),
            )
        )
    return findings


def _iter_pyproject_requirements(doc: dict[str, TomlValue]) -> list[str]:
    reqs: list[str] = []
    build_sys = doc.get("build-system")
    if isinstance(build_sys, dict) and isinstance(requires := build_sys.get("requires"), list):
        reqs.extend(r for r in requires if isinstance(r, str))
    project = doc.get("project")
    if isinstance(project, dict):
        if isinstance(dependencies := project.get("dependencies"), list):
            reqs.extend(r for r in dependencies if isinstance(r, str))
        opt = project.get("optional-dependencies")
        if isinstance(opt, dict):
            for entries in opt.values():
                if isinstance(entries, list):
                    reqs.extend(r for r in entries if isinstance(r, str))
    dep_groups = doc.get("dependency-groups")
    if isinstance(dep_groups, dict):
        for entries in dep_groups.values():
            if isinstance(entries, list):
                reqs.extend(r for r in entries if isinstance(r, str))
    return reqs


def _is_below_pax_clause(op: str, version: SemVer) -> bool:
    if op == "<":
        return version <= MIN_MATURIN_PAX_VERSION
    return version < MIN_MATURIN_PAX_VERSION


def _find_line_containing(lines: list[str], needle: str) -> int | None:
    for idx, line in enumerate(lines, start=1):
        if needle in line:
            return idx
    return None


def _check_pyproject_maturin(repo_root: Path) -> list[Finding]:
    pyproject_path = repo_root / "pyproject.toml"
    if not pyproject_path.is_file():
        return []
    doc = _load_toml(pyproject_path)
    if doc is None:
        return []
    lines = pyproject_path.read_text(encoding="utf-8", errors="replace").splitlines()
    findings: list[Finding] = []
    for req in _iter_pyproject_requirements(doc):
        match = _MATURIN_REQ_RE.match(req)
        if not match:
            continue
        spec_str = match.group(1).split(";", 1)[0]
        bad_clause = next(
            (
                f"{op}{ver}"
                for op, ver in _CLAUSE_RE.findall(spec_str)
                if (parsed := _parse_version(ver)) is not None and _is_below_pax_clause(op, parsed)
            ),
            None,
        )
        if bad_clause is None:
            continue
        line_no = _find_line_containing(lines, req)
        if line_no is not None and allowed(lines[line_no - 1], RULE):
            continue
        findings.append(
            Finding(
                rule=RULE,
                path="pyproject.toml",
                line=line_no,
                message=(
                    f"`pyproject.toml` constrains `{req}` ({bad_clause}), keeping `maturin` "
                    "below 1.14.0 where sdists are packed with GNU tar headers instead of PAX"
                ),
                fix=(
                    "raise the maturin requirement to `maturin>=1.15,<2` and refresh `uv.lock`, "
                    f"or excuse with `# ci-lint: allow {RULE} <reason>` ({POLICY})"
                ),
            )
        )
    return findings


def _is_tarfile_open_call(node: ast.Call) -> bool:
    func = node.func
    if isinstance(func, ast.Attribute) and func.attr == "open":
        if isinstance(func.value, ast.Name) and func.value.id in ("tarfile", "TarFile"):
            return True
    return False


def _bad_tarfile_format_name(node: ast.AST) -> str | None:
    if isinstance(node, ast.Attribute) and node.attr in _BAD_TARFILE_CONSTS:
        return node.attr
    if isinstance(node, ast.Name) and node.id in _BAD_TARFILE_CONSTS:
        return node.id
    return None


def _scan_tarfile_calls_in_source(rel: str, text: str) -> list[Finding]:
    try:
        tree = parse_module(text, filename=rel)
    except SyntaxError:
        return []
    lines = text.splitlines()
    findings: list[Finding] = []
    for node in walk(tree):
        if not isinstance(node, ast.Call) or not _is_tarfile_open_call(node):
            continue
        bad_fmt = next(
            (
                fmt
                for kw in node.keywords
                if kw.arg == "format" and (fmt := _bad_tarfile_format_name(kw.value)) is not None
            ),
            None,
        )
        if bad_fmt is None:
            continue
        line_no = getattr(node, "lineno", None)
        if line_no is not None and 1 <= line_no <= len(lines) and allowed(lines[line_no - 1], RULE):
            continue
        findings.append(
            Finding(
                rule=RULE,
                path=rel,
                line=line_no,
                message=(
                    f"`{rel}:{line_no}` passes `format={bad_fmt}` to `tarfile.open()` "
                    "in an sdist script; PyPI requires POSIX.1-2001 `tarfile.PAX_FORMAT`"
                ),
                fix=(
                    "switch to `format=tarfile.PAX_FORMAT` (or omit `format`, since "
                    "Python 3.8+ defaults to PAX_FORMAT), or excuse with "
                    f"`# ci-lint: allow {RULE} <reason>` ({POLICY})"
                ),
            )
        )
    return findings


def _check_python_tarfile_formats(repo_root: Path) -> list[Finding]:
    findings: list[Finding] = []
    for rel in list_repo_files(repo_root):
        if not _PY_SCRIPT_RE.match(rel):
            continue
        base = posixpath.basename(rel)
        if base.startswith("test_") or base.endswith("_test.py"):
            continue
        try:
            text = (repo_root / rel).read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        if "tarfile" not in text or ("sdist" not in text.lower() and ".tar.gz" not in text):
            continue
        findings.extend(_scan_tarfile_calls_in_source(rel, text))
    return findings


def _tar_create_format_issue(tokens: tuple[str, ...]) -> str | None:
    if not tokens or posixpath.basename(tokens[0]) not in ("tar", "gtar"):
        return None
    creating = False
    fmt: str | None = None
    idx = 1
    while idx < len(tokens):
        tok = tokens[idx]
        if tok == "--create" or (tok.startswith("-") and not tok.startswith("--") and "c" in tok[1:]):
            creating = True
        if tok.startswith("--format="):
            fmt = tok.split("=", 1)[1].strip().lower()
        elif tok in ("--format", "-H") and idx + 1 < len(tokens):
            fmt = tokens[idx + 1].strip().lower()
            idx += 1
        idx += 1
    if not creating:
        return None
    if fmt == "pax" or fmt == "posix":
        return None
    if fmt in _BAD_TAR_FORMATS:
        return f"passes `--format={fmt}`"
    if fmt is None:
        return "omits `--format=pax` (GNU tar defaults to GNU headers)"
    return None


def _check_workflow_tar_sdist(repo_root: Path) -> list[Finding]:
    findings: list[Finding] = []
    for run in iter_run_lines(repo_root):
        if allowed(run.line, RULE):
            continue
        if ".tar.gz" not in run.line or not _SDIST_TAR_HINT_RE.search(run.line):
            continue
        for tokens in split_commands(run.line):
            issue = _tar_create_format_issue(tuple(tokens))
            if issue is None:
                continue
            findings.append(
                Finding(
                    rule=RULE,
                    path=run.path,
                    message=(
                        f"{run.loc} builds an sdist `.tar.gz` with CLI `tar` that {issue}; "
                        "PyPI requires POSIX.1-2001 PAX headers (`pypi/warehouse#21012`)"
                    ),
                    fix=(
                        "pass `--format=pax` to `tar` (or build the sdist with `maturin >= 1.15` "
                        "or Python's `tarfile.PAX_FORMAT`), or excuse with "
                        f"`# ci-lint: allow {RULE} <reason>` ({POLICY})"
                    ),
                )
            )
    return findings


def check_pkg_012(repo_root: Path) -> list[Finding]:
    """Static precheck for `PKG-012` (PyPI PAX-format sdist hygiene)."""

    findings: list[Finding] = []
    findings.extend(_check_uv_lock_maturin(repo_root))
    findings.extend(_check_pyproject_maturin(repo_root))
    findings.extend(_check_python_tarfile_formats(repo_root))
    findings.extend(_check_workflow_tar_sdist(repo_root))
    return findings


def inspect_sdist_tar_bytes(raw_tar: bytes) -> SdistTarSummary:
    """Classify every member header in an uncompressed tar stream against
    PyPI Warehouse's `_is_valid_sdist_tar` policy."""

    gnu_headers = 0
    gnu_ext_blocks = 0
    non_pax_headers = 0
    sparse_members = 0
    contiguous_members = 0
    member_count = 0

    with tarfile.open(fileobj=io.BytesIO(raw_tar), mode="r:") as tf:
        for member in tf.getmembers():
            member_count += 1
            if member.issparse():
                sparse_members += 1
            if member.type == tarfile.CONTTYPE:
                contiguous_members += 1
            hdr_start = member.offset_data - tarfile.BLOCKSIZE
            if 0 <= hdr_start and hdr_start + tarfile.BLOCKSIZE <= len(raw_tar):
                identity = raw_tar[hdr_start + 257 : hdr_start + 265]
                if identity == TAR_GNU_IDENTITY:
                    gnu_headers += 1
                elif identity != TAR_PAX_IDENTITY:
                    non_pax_headers += 1
            block_pos = member.offset
            while 0 <= block_pos < hdr_start and block_pos + tarfile.BLOCKSIZE <= len(raw_tar):
                if raw_tar[block_pos + 156 : block_pos + 157] in _GNU_EXT_TYPEFLAGS:
                    gnu_ext_blocks += 1
                block_pos += tarfile.BLOCKSIZE

    return SdistTarSummary(
        member_count=member_count,
        gnu_headers=gnu_headers,
        gnu_ext_blocks=gnu_ext_blocks,
        non_pax_headers=non_pax_headers,
        sparse_members=sparse_members,
        contiguous_members=contiguous_members,
    )


def _format_summary_issues(summary: SdistTarSummary) -> str:
    parts: list[str] = []
    if summary.gnu_headers:
        parts.append(f"{summary.gnu_headers}/{summary.member_count} GNU-style tar header(s) (magic b'ustar  \\x00')")
    if summary.gnu_ext_blocks:
        parts.append(f"{summary.gnu_ext_blocks} GNU extension block(s) (typeflag L/K/S)")
    if summary.non_pax_headers:
        parts.append(f"{summary.non_pax_headers}/{summary.member_count} non-PAX/V7 header(s)")
    if summary.sparse_members:
        parts.append(f"{summary.sparse_members} sparse member(s)")
    if summary.contiguous_members:
        parts.append(f"{summary.contiguous_members} contiguous (CONTTYPE '7') member(s)")
    return ", ".join(parts)


def check_sdist_pax_archive(sdist_path: Path) -> list[Finding]:
    """Runtime check for `PKG-012`: prove a staged `.tar.gz` sdist uses
    PyPI-compliant POSIX.1-2001 PAX tar headers with no GNU/V7/sparse/CONTTYPE
    entries."""

    try:
        with gzip.open(sdist_path, "rb") as gz:
            raw_tar = gz.read()
        summary = inspect_sdist_tar_bytes(raw_tar)
    except (OSError, tarfile.TarError, EOFError) as exc:
        return [
            Finding(
                rule=RULE,
                status=Status.NEEDS_REVIEW,
                path=sdist_path.name,
                message=f"cannot inspect sdist tar headers: {exc}",
                fix="ensure --sdist points at a valid gzipped tar archive (.tar.gz)",
            )
        ]

    if not summary.has_violations:
        return []

    detail = _format_summary_issues(summary)
    return [
        Finding(
            rule=RULE,
            path=sdist_path.name,
            message=(
                f"sdist `{sdist_path.name}` is not PyPI PAX-compliant: found {detail} (PEP 625 / pypi/warehouse#21012)"
            ),
            fix=(
                "rebuild the sdist in POSIX.1-2001 PAX format: upgrade `maturin >= 1.15` "
                "(PyO3/maturin#3203/#3241), pass `format=tarfile.PAX_FORMAT` in Python, "
                f"or pass `tar --format=pax` ({POLICY})"
            ),
        )
    ]
