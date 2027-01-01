"""PKG-011: self-dogfooding PEP 517 `--no-binary` deadlock & nested Cargo
workspace sdist manifest completeness.

Motivating incident: forge-ci/soldr Auto Release 48209124151 (soldr#4202):

1. Self-dogfooding PEP 517 `--no-binary` deadlock:
   When `pyproject.toml` lists its own `[project].name` in
   `[build-system].requires` (e.g. `soldr` requiring `soldr>=0.9.22`), passing
   `--no-binary <name>` or `--no-binary :all:` to `pip`/`uv pip install` in a
   workflow or CI/release script also forces PEP 517 build-environment
   resolution to reject prebuilt wheels for `<name>`, deadlocking whenever PyPI
   has no sdist. Installing an explicit local `.tar.gz` archive path already
   builds `<name>` from source without `--no-binary`.

2. Nested Cargo `[workspace]` root missing from `[tool.maturin].include`:
   When `pyproject.toml` configures `[tool.maturin].include` and `Cargo.toml`
   (root or workspace members) references a local path dependency or `[patch]`
   crate whose ancestor directory contains a nested Cargo `[workspace]`
   `Cargo.toml` (e.g. `_vender/zccache/Cargo.toml`), omitting that nested
   workspace root `Cargo.toml` from `[tool.maturin].include` for `sdist` breaks
   offline `cargo metadata` / workspace inheritance (`version.workspace = true`)
   inside the extracted sdist.

Static precheck & `ci-lint local-gate lint`. A same-line
`# ci-lint: allow PKG-011 <reason>` excuses a specific `--no-binary` site.
"""

from __future__ import annotations

import ast
import posixpath
import re
import shlex
import tomllib
from dataclasses import dataclass
from pathlib import Path
from types import MappingProxyType

from ci_lint.finding import Finding
from ci_lint.repo_files import list_repo_files
from ci_lint.rules.rust_async_guards import _member_dirs, _table
from ci_lint.rules.test_invocations import allowed, iter_run_lines, source_line, split_commands
from ci_lint.rules.tools import SUBPROCESS_METHODS
from ci_lint.run_cache import parse_module, walk
from ci_lint.toml_cursor import TomlValue

RULE = "PKG-011"
POLICY = "docs/policy-rust.md#self-dogfooding-sdist-smoke-and-nested-cargo-workspaces-pkg-011"

_PEP503_RE = re.compile(r"[-_.]+")
_REQ_NAME_RE = re.compile(r"^\s*([A-Za-z0-9][A-Za-z0-9._-]*)")
_PY_SCRIPT_TOK_RE = re.compile(r"^(?:ci|\.github/scripts)/.*\.py$")


@dataclass(frozen=True)
class _NestedWorkspace:
    manifest: str  # repo-relative posix path, e.g. "_vender/zccache/Cargo.toml"
    dep_path: str  # repo-relative local path dep referencing inside it


@dataclass(frozen=True)
class _NoBinaryHit:
    target: str
    line: int | None


@dataclass(frozen=True)
class _ConstTable:
    values: MappingProxyType[str, str]


def _norm_pkg(name: str) -> str:
    return _PEP503_RE.sub("-", name.strip()).lower()


def _load_toml(path: Path) -> dict[str, TomlValue] | None:
    try:
        with path.open("rb") as fh:
            data = tomllib.load(fh)
    except (OSError, tomllib.TOMLDecodeError):
        return None
    return data if isinstance(data, dict) else None


def _self_dogfooding_name(pyproject: dict[str, TomlValue]) -> str | None:
    """Return `[project].name` when it also appears in `[build-system].requires`."""

    project = pyproject.get("project")
    raw_name = project.get("name") if isinstance(project, dict) else None
    if not isinstance(raw_name, str) or not raw_name.strip():
        return None
    pkg_norm = _norm_pkg(raw_name)
    build_sys = pyproject.get("build-system")
    reqs = build_sys.get("requires") if isinstance(build_sys, dict) else None
    if not isinstance(reqs, list):
        return None
    for req in reqs:
        if not isinstance(req, str):
            continue
        match = _REQ_NAME_RE.match(req)
        if match and _norm_pkg(match.group(1)) == pkg_norm:
            return raw_name.strip()
    return None


def _no_binary_target_matches(raw_value: str, pkg_norm: str) -> str | None:
    for item in raw_value.split(","):
        cleaned = item.strip()
        if not cleaned:
            continue
        if cleaned.lower() == ":all:" or _norm_pkg(cleaned) == pkg_norm:
            return cleaned
    return None


def _find_no_binary_in_tokens(tokens: tuple[str, ...], pkg_norm: str) -> str | None:
    for i, tok in enumerate(tokens):
        if tok == "--no-binary" and i + 1 < len(tokens):
            hit = _no_binary_target_matches(tokens[i + 1], pkg_norm)
            if hit is not None:
                return hit
        elif tok.startswith("--no-binary="):
            hit = _no_binary_target_matches(tok.split("=", 1)[1], pkg_norm)
            if hit is not None:
                return hit
    return None


def _no_binary_finding(path: str, line: int | None, where: str, pkg_name: str, target: str) -> Finding:
    return Finding(
        rule=RULE,
        path=path,
        line=line,
        message=(
            f"{where} passes `--no-binary {target}` in a self-dogfooding repository "
            f"(`pyproject.toml` lists `{pkg_name}` in `[build-system].requires`); PEP 517 "
            "build-env resolution also obeys `--no-binary` and deadlocks when PyPI has no sdist"
        ),
        fix=(
            f"drop `--no-binary {target}` and install the explicit local `.tar.gz` sdist path "
            f"(which already builds `{pkg_name}` from source while allowing PEP 517 to fetch the "
            f"build backend wheel); or excuse with `# ci-lint: allow {RULE} <reason>` ({POLICY})"
        ),
    )


def _is_test_script(rel: str) -> bool:
    base = posixpath.basename(rel)
    return base.startswith("test_") or base.endswith("_test.py")


def _candidate_scripts(repo_root: Path) -> list[str]:
    scripts: set[str] = set()
    for rel in list_repo_files(repo_root):
        if _PY_SCRIPT_TOK_RE.match(rel) and not _is_test_script(rel):
            scripts.add(rel)
    for run in iter_run_lines(repo_root):
        for tokens in split_commands(run.line):
            for tok in tokens:
                cleaned = tok.lstrip("./")
                if (
                    cleaned.endswith(".py")
                    and not _is_test_script(cleaned)
                    and not cleaned.startswith("tests/")
                    and (repo_root / cleaned).is_file()
                ):
                    scripts.add(cleaned)
    return sorted(scripts)


def _module_string_consts(tree: ast.Module) -> _ConstTable:
    consts: dict[str, str] = {}
    for stmt in tree.body:
        if isinstance(stmt, ast.Assign) and len(stmt.targets) == 1 and isinstance(stmt.targets[0], ast.Name):
            if isinstance(stmt.value, ast.Constant) and isinstance(stmt.value.value, str):
                consts[stmt.targets[0].id] = stmt.value.value
        elif isinstance(stmt, ast.AnnAssign) and isinstance(stmt.target, ast.Name):
            if isinstance(stmt.value, ast.Constant) and isinstance(stmt.value.value, str):
                consts[stmt.target.id] = stmt.value.value
    return _ConstTable(MappingProxyType(consts))


def _const_str(node: ast.AST, consts: _ConstTable) -> str | None:
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return node.value
    if isinstance(node, ast.Name):
        return consts.values.get(node.id)
    return None


def _script_no_binary_hits(script: Path, pkg_norm: str) -> list[_NoBinaryHit]:
    try:
        text = script.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError):
        return []
    if "--no-binary" not in text:
        return []
    try:
        tree = parse_module(text, filename=str(script))
    except SyntaxError:
        return []
    consts = _module_string_consts(tree)
    hits: list[_NoBinaryHit] = []
    seen_lines: set[int] = set()

    for node in walk(tree):
        if isinstance(node, (ast.List, ast.Tuple)):
            _scan_seq_node(node, consts, pkg_norm, script, hits, seen_lines)
        elif isinstance(node, ast.Call):
            _scan_subprocess_str_call(node, pkg_norm, script, hits, seen_lines)
    return hits


def _scan_seq_node(
    node: ast.List | ast.Tuple,
    consts: _ConstTable,
    pkg_norm: str,
    script: Path,
    hits: list[_NoBinaryHit],
    seen_lines: set[int],
) -> None:
    elts = node.elts
    for idx, elt in enumerate(elts):
        val = _const_str(elt, consts)
        if val is None:
            continue
        hit: str | None = None
        line_no = elt.lineno
        if val == "--no-binary" and idx + 1 < len(elts):
            nxt = _const_str(elts[idx + 1], consts)
            if nxt is not None:
                hit = _no_binary_target_matches(nxt, pkg_norm)
                if hit is not None and allowed(source_line(script, elts[idx + 1].lineno), RULE):
                    hit = None
        elif val.startswith("--no-binary="):
            hit = _no_binary_target_matches(val.split("=", 1)[1], pkg_norm)
        if hit is not None and line_no not in seen_lines and not allowed(source_line(script, line_no), RULE):
            seen_lines.add(line_no)
            hits.append(_NoBinaryHit(hit, line_no))


def _scan_subprocess_str_call(
    node: ast.Call,
    pkg_norm: str,
    script: Path,
    hits: list[_NoBinaryHit],
    seen_lines: set[int],
) -> None:
    func = node.func
    if not (
        isinstance(func, ast.Attribute)
        and isinstance(func.value, ast.Name)
        and func.value.id == "subprocess"
        and func.attr in SUBPROCESS_METHODS
        and node.args
    ):
        return
    first = node.args[0]
    if not (isinstance(first, ast.Constant) and isinstance(first.value, str)):
        return
    try:
        tokens = tuple(shlex.split(first.value))
    except ValueError:
        return
    hit = _find_no_binary_in_tokens(tokens, pkg_norm)
    if hit is not None and node.lineno not in seen_lines and not allowed(source_line(script, node.lineno), RULE):
        seen_lines.add(node.lineno)
        hits.append(_NoBinaryHit(hit, node.lineno))


def _check_self_dogfood_no_binary(repo_root: Path, pyproject: dict[str, TomlValue]) -> list[Finding]:
    pkg_name = _self_dogfooding_name(pyproject)
    if pkg_name is None:
        return []
    pkg_norm = _norm_pkg(pkg_name)
    findings: list[Finding] = []
    for run in iter_run_lines(repo_root):
        if allowed(run.line, RULE):
            continue
        for tokens in split_commands(run.line):
            hit = _find_no_binary_in_tokens(tuple(tokens), pkg_norm)
            if hit is not None:
                findings.append(_no_binary_finding(run.path, None, run.loc, pkg_name, hit))
    for rel in _candidate_scripts(repo_root):
        script = repo_root / rel
        for item in _script_no_binary_hits(script, pkg_norm):
            findings.append(_no_binary_finding(rel, item.line, f"line {item.line}", pkg_name, item.target))
    return findings


def _sdist_include_patterns(pyproject: dict[str, TomlValue]) -> list[str] | None:
    """Return sdist patterns from `[tool.maturin].include`, or None if unconfigured."""

    maturin = _table(pyproject, "tool", "maturin")
    raw_include = maturin.get("include")
    if not isinstance(raw_include, list):
        return None
    patterns: list[str] = []
    for entry in raw_include:
        if isinstance(entry, str) and entry.strip():
            patterns.append(entry.strip().lstrip("./"))
        elif isinstance(entry, dict):
            path = entry.get("path")
            if not isinstance(path, str) or not path.strip():
                continue
            fmt = entry.get("format")
            applies = fmt is None or fmt == "sdist" or (isinstance(fmt, list) and "sdist" in fmt)
            if applies:
                patterns.append(path.strip().lstrip("./"))
    return patterns


def _glob_to_regex(pattern: str) -> re.Pattern[str]:
    """Translate a maturin posix glob (supporting `**`, `*`, `?`) to a regex."""

    parts: list[str] = ["^"]
    i = 0
    n = len(pattern)
    while i < n:
        if pattern[i : i + 3] == "**/":
            parts.append("(?:.*/)?")
            i += 3
        elif pattern[i : i + 2] == "**":
            parts.append(".*")
            i += 2
        elif pattern[i] == "*":
            parts.append("[^/]*")
            i += 1
        elif pattern[i] == "?":
            parts.append("[^/]")
            i += 1
        else:
            parts.append(re.escape(pattern[i]))
            i += 1
    parts.append("$")
    return re.compile("".join(parts))


def _matches_any_glob(rel_path: str, patterns: list[str]) -> bool:
    norm = posixpath.normpath(rel_path).lstrip("./")
    for pat in patterns:
        if pat == norm or _glob_to_regex(pat).match(norm) is not None:
            return True
    return False


def _dep_tables(doc: dict[str, TomlValue]) -> list[dict[str, TomlValue]]:
    tables: list[dict[str, TomlValue]] = [
        _table(doc, "workspace", "dependencies"),
        _table(doc, "dependencies"),
        _table(doc, "dev-dependencies"),
        _table(doc, "build-dependencies"),
    ]
    for section in _table(doc, "patch").values():
        if isinstance(section, dict):
            tables.append(section)
    for cfg_val in _table(doc, "target").values():
        if not isinstance(cfg_val, dict):
            continue
        for key in ("dependencies", "build-dependencies", "dev-dependencies"):
            sub = cfg_val.get(key)
            if isinstance(sub, dict):
                tables.append(sub)
    return tables


def _extract_path_deps(doc: dict[str, TomlValue], base_dir: Path, resolved_root: Path) -> list[Path]:
    out: list[Path] = []
    for table in _dep_tables(doc):
        for spec in table.values():
            rel = spec.get("path") if isinstance(spec, dict) else None
            if not isinstance(rel, str) or not rel.strip():
                continue
            candidate = (base_dir / rel.strip()).resolve()
            if candidate == resolved_root or resolved_root in candidate.parents:
                out.append(candidate)
    return out


def _nested_workspaces_for_deps(repo_root: Path, root_cargo: dict[str, TomlValue]) -> list[_NestedWorkspace]:
    resolved_root = repo_root.resolve()
    dep_dirs = _extract_path_deps(root_cargo, repo_root, resolved_root)
    workspace = _table(root_cargo, "workspace")
    for member in _member_dirs(repo_root, workspace) if workspace else []:
        if member.resolve() == resolved_root:
            continue
        mdoc = _load_toml(member / "Cargo.toml")
        if mdoc is not None:
            dep_dirs.extend(_extract_path_deps(mdoc, member, resolved_root))

    found: dict[str, _NestedWorkspace] = {}
    for dep_dir in dep_dirs:
        if not dep_dir.exists():
            continue
        dep_rel = dep_dir.relative_to(resolved_root).as_posix()
        cur = dep_dir
        while cur != resolved_root and resolved_root in cur.parents:
            manifest = cur / "Cargo.toml"
            if manifest.is_file():
                doc = _load_toml(manifest)
                if doc is not None and isinstance(doc.get("workspace"), dict):
                    rel_manifest = manifest.relative_to(resolved_root).as_posix()
                    found.setdefault(rel_manifest, _NestedWorkspace(rel_manifest, dep_rel))
                    break
            cur = cur.parent
    return [found[key] for key in sorted(found)]


def _check_nested_workspace_sdist_include(repo_root: Path, pyproject: dict[str, TomlValue]) -> list[Finding]:
    patterns = _sdist_include_patterns(pyproject)
    if patterns is None:
        return []
    root_cargo = _load_toml(repo_root / "Cargo.toml")
    if root_cargo is None:
        return []
    findings: list[Finding] = []
    for nested in _nested_workspaces_for_deps(repo_root, root_cargo):
        if _matches_any_glob(nested.manifest, patterns):
            continue
        ws_dir = posixpath.dirname(nested.manifest)
        findings.append(
            Finding(
                rule=RULE,
                path="pyproject.toml",
                message=(
                    f"Cargo.toml references local path dependency `{nested.dep_path}` inside nested "
                    f"Cargo workspace `{nested.manifest}`, but `[tool.maturin].include` omits "
                    f'`{nested.manifest}` for `format = "sdist"`; offline builds from the sdist '
                    "cannot resolve workspace inheritance"
                ),
                fix=(
                    f'add `{{ path = "{nested.manifest}", format = "sdist" }}` (and any referenced '
                    f"crate sources under `{ws_dir}/`) to `[tool.maturin].include` in "
                    f"pyproject.toml ({POLICY})"
                ),
            )
        )
    return findings


def check_pkg_011(repo_root: Path) -> list[Finding]:
    """PKG-011: self-dogfooding `--no-binary` deadlock & nested Cargo workspace sdist includes."""

    pyproject = _load_toml(repo_root / "pyproject.toml")
    if pyproject is None:
        return []
    findings = _check_self_dogfood_no_binary(repo_root, pyproject)
    findings.extend(_check_nested_workspace_sdist_include(repo_root, pyproject))
    return findings
