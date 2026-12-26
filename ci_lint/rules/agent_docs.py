"""GEN-044: decentralized agent instructions and OKF knowledge bundle
(docs/policy-general.md#decentralized-agent-instructions-and-okf-knowledge-bundle-gen-044).

Oversized root `AGENTS.md` / `CLAUDE.md` files silently truncate in agent
harnesses (Antigravity ~22 KB, Codex 32 KiB, Claude ~40 KB), dropping rules at
the bottom at turn 0. Repositories must keep root instructions thin and route
deep architecture, runbooks, and traps into linked topic docs and an optional
Open Knowledge Format (OKF) wiki-style store under `docs/knowledge/` (pioneered
by `obs-rust/obs-studio`, `TechWatchProject/twp`, and `zackees/zachvorhies_com`).

Five static clauses are enforced with merge-base ratchet semantics:

- GEN-044a (`agent-doc-budget`): canonical root `AGENTS.md` / `CLAUDE.md`
  must stay within 16,384 bytes (16 KiB) and 300 lines. Newly exceeding the
  budget, or growing an already-oversized file relative to the merge base, is a
  `violation`; holding steady or shrinking stays `needs_review`.
- GEN-044b (`agent-doc-single-source`): when both `AGENTS.md` and `CLAUDE.md`
  exist in the same directory and neither symlinks to the other, one must be a
  1-line `@AGENTS.md` / `@CLAUDE.md` include or a short pointer (<= 10
  non-empty lines and <= 1,024 bytes naming the sibling).
- GEN-044c (`agent-doc-broken-link`): relative Markdown links in `AGENTS.md`,
  `CLAUDE.md`, and `docs/knowledge/**/*.md` must resolve to existing files, and
  no link may hardcode a local machine path (`C:/...`, `/home/...`, `/Users/...`,
  `file://...`).
- GEN-044d (`knowledge-bundle-okf`): when `docs/knowledge/` exists, it must
  hold `docs/knowledge/index.md` linked from root `AGENTS.md`/`CLAUDE.md`, flat
  YAML frontmatter (`type`, `description`, plus `title` for non-index files,
  quoting values containing ` #`) on every markdown file, and an up-to-date
  generated concept list between marker lines (`ci-lint agent-docs --fix`).
- GEN-044e (`subtree-agent-doc-budget`): nested `AGENTS.md` / `CLAUDE.md` files
  must stay within 8,192 bytes (8 KiB) and 150 lines (same growth ratchet).
"""

from __future__ import annotations

import argparse
import json
import os
import re
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, replace
from pathlib import Path

from ci_lint.finding import Finding, Status
from ci_lint.rules.env_registry import _git_renames
from ci_lint.rules.new_since_base import (
    Base,
    BaseUnreadable,
    Hit,
    _base_commit,
    _base_texts,
    _is_repo_root,
    is_pull_request,
    mark_new,
)

RULE = "GEN-044"
ROOT_MAX_BYTES = 16_384
ROOT_MAX_LINES = 300
SUBTREE_MAX_BYTES = 8_192
SUBTREE_MAX_LINES = 150
POINTER_MAX_LINES = 10
POINTER_MAX_BYTES = 1_024

_DOC_NAMES: tuple[str, ...] = ("AGENTS.md", "CLAUDE.md")
_SKIP_DIRS: frozenset[str] = frozenset(
    {
        ".git",
        ".hg",
        ".svn",
        ".venv",
        "venv",
        "node_modules",
        "target",
        "build",
        "dist",
        "vendor",
        "_vender",
        "third_party",
        "fixtures",
        ".pytest_cache",
        ".ruff_cache",
        "__pycache__",
    }
)
_ALLOW_RE = re.compile(rf"ci-lint:\s*allow\s+{RULE}\s+(?P<reason>[^->\n]+)")
_FENCE_RE = re.compile(r"^\s*(`{3,}|~{3,})")
_INLINE_CODE_RE = re.compile(r"`[^`\n]*`")
_LINK_RE = re.compile(r"(?<!!)\[[^\]]*\]\((?P<target>[^)\n]+)\)")
_WIN_PATH_RE = re.compile(r"^[A-Za-z]:[/\\]")
_FRONTMATTER_KV_RE = re.compile(r"^([A-Za-z_][\w-]*):\s*(.*?)\s*$")
_CONCEPT_START_RE = re.compile(r"^<!--\s*concepts:\s*generated\b[^>]*-->$", re.MULTILINE)
_CONCEPT_END = "<!-- /concepts -->"
_DEFAULT_CONCEPT_START = "<!-- concepts: generated, `ci-lint agent-docs --fix` writes this list -->"
_CONCEPT_BLOCK_RE = re.compile(
    r"(?P<start><!--\s*concepts:\s*generated\b[^>]*-->)\n.*?" + re.escape(_CONCEPT_END),
    re.DOTALL,
)
_EXTERNAL_SCHEMES: tuple[str, ...] = ("http://", "https://", "mailto:", "conversation://", "tel:")
_LOCAL_PREFIXES: tuple[str, ...] = ("/home/", "/Users/", "/tmp/", "/var/", "/etc/", "/opt/", "file://")

_FIX_DECENTRALIZE = (
    "keep only hard invariants, commands, and a task-routing table in AGENTS.md (<= 16 KiB / 300 lines), "
    "point CLAUDE.md to `@AGENTS.md`, and move deep architecture/runbooks into docs/ and an OKF "
    "`docs/knowledge/` wiki bundle with `docs/knowledge/index.md` "
    f"(or add `<!-- ci-lint: allow {RULE} <reason> -->` in the top 5 lines)"
)
_FIX_SINGLE_SOURCE = (
    "keep one canonical `AGENTS.md` (or `CLAUDE.md`) and make the sibling either a symlink, "
    "a 1-line `@AGENTS.md` include, or a <= 10-line pointer file"
)
_FIX_BROKEN_LINK = (
    "fix or remove the broken relative link (and never hardcode local machine paths); "
    f"or add a same-line `<!-- ci-lint: allow {RULE} <reason> -->`"
)
_FIX_KNOWLEDGE = (
    "add flat YAML frontmatter (`type`, `description`, plus `title` on concept files), "
    "link `docs/knowledge/index.md` from root `AGENTS.md`, and run `ci-lint agent-docs --fix`"
)


@dataclass(frozen=True)
class DocSize:
    byte_count: int
    line_count: int


@dataclass(frozen=True)
class SizeViolation:
    clause: str
    rel_path: str
    current: DocSize
    max_bytes: int
    max_lines: int
    finding: Finding


@dataclass(frozen=True)
class FrontmatterEntry:
    key: str
    value: str


@dataclass(frozen=True)
class Frontmatter:
    entries: tuple[FrontmatterEntry, ...]

    def get(self, key: str) -> str:
        for entry in self.entries:
            if entry.key == key:
                return entry.value
        return ""


@dataclass(frozen=True)
class LinkHit:
    line: int
    target: str
    reason: str


@dataclass(frozen=True)
class KnowledgeConcept:
    rel_path: str
    title: str
    description: str


@dataclass(frozen=True)
class DirDocPair:
    canonical_docs: tuple[Path, ...]
    pair_hits: tuple[Hit, ...]


@dataclass(frozen=True)
class KnowledgeScan:
    ratcheted_hits: tuple[Hit, ...]
    index_hits: tuple[Hit, ...]


@dataclass(frozen=True)
class BaseSnapshot:
    commit: str
    old_paths: tuple[FrontmatterEntry, ...]
    texts: tuple[FrontmatterEntry, ...]

    def text_for(self, rel_path: str) -> str | None:
        old_path = rel_path
        for entry in self.old_paths:
            if entry.key == rel_path:
                old_path = entry.value
                break
        for entry in self.texts:
            if entry.key == old_path:
                return entry.value
        return None


def _has_allow(text: str) -> bool:
    return any(re.search(r"\w", m.group("reason")) for m in _ALLOW_RE.finditer(text))


def _has_header_allow(text: str) -> bool:
    return _has_allow("\n".join(text.splitlines()[:5]))


def _measure(text: str) -> DocSize:
    return DocSize(byte_count=len(text.encode("utf-8")), line_count=len(text.splitlines()))


def _is_include_or_pointer(text: str, sibling_name: str) -> bool:
    stripped = text.strip()
    if stripped == f"@{sibling_name}":
        return True
    if len(text.encode("utf-8")) > POINTER_MAX_BYTES:
        return False
    non_empty = [line for line in text.splitlines() if line.strip()]
    return len(non_empty) <= POINTER_MAX_LINES and sibling_name in text


def _symlinks_to(path: Path, sibling: Path) -> bool:
    if not path.is_symlink():
        return False
    try:
        return path.resolve() == sibling.resolve()
    except OSError:
        return False


def _discover_doc_dirs(repo_root: Path) -> list[Path]:
    """Return directories containing `AGENTS.md` or `CLAUDE.md`, skipping vendored trees and submodules."""
    dirs: list[Path] = []
    for cur_raw, subdirs, files in os.walk(repo_root):
        cur = Path(cur_raw)
        is_root = cur == repo_root
        if not is_root and (cur / ".git").exists():
            subdirs.clear()
            continue
        subdirs[:] = sorted(d for d in subdirs if d not in _SKIP_DIRS)
        if any(name in files for name in _DOC_NAMES):
            dirs.append(cur)
    return sorted(dirs)


def _pair_docs_in_dir(repo_root: Path, directory: Path) -> DirDocPair:
    """Return canonical docs to budget-check in `directory`, plus any GEN-044b single-source hits."""
    agents = directory / "AGENTS.md"
    claude = directory / "CLAUDE.md"
    has_agents = agents.is_file() or agents.is_symlink()
    has_claude = claude.is_file() or claude.is_symlink()
    if not (has_agents and has_claude):
        docs = (agents,) if has_agents else (claude,) if has_claude else ()
        return DirDocPair(canonical_docs=docs, pair_hits=())
    if _symlinks_to(claude, agents):
        return DirDocPair(canonical_docs=(agents,), pair_hits=())
    if _symlinks_to(agents, claude):
        return DirDocPair(canonical_docs=(claude,), pair_hits=())

    agents_text = _read_text(agents)
    claude_text = _read_text(claude)
    if _is_include_or_pointer(claude_text, "AGENTS.md"):
        return DirDocPair(canonical_docs=(agents,), pair_hits=())
    if _is_include_or_pointer(agents_text, "CLAUDE.md"):
        return DirDocPair(canonical_docs=(claude,), pair_hits=())
    if _has_header_allow(agents_text) or _has_header_allow(claude_text):
        return DirDocPair(canonical_docs=(agents, claude), pair_hits=())

    rel_dir = directory.relative_to(repo_root).as_posix()
    rel_claude = claude.relative_to(repo_root).as_posix()
    loc_label = "repository root" if rel_dir == "." else f"directory `{rel_dir}`"
    msg = (
        f"GEN-044b (agent-doc-single-source): {loc_label} has divergent `AGENTS.md` and `CLAUDE.md`; "
        "neither is a symlink, `@AGENTS.md` include, or <= 10-line pointer"
    )
    hit = Hit(
        kind=f"GEN-044b:{rel_dir}",
        finding=Finding(RULE, msg, _FIX_SINGLE_SOURCE, path=rel_claude, line=1),
    )
    return DirDocPair(canonical_docs=(agents, claude), pair_hits=(hit,))


def _read_text(path: Path) -> str:
    try:
        return path.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError):
        return ""


def _size_violation(repo_root: Path, doc_path: Path, is_root: bool) -> SizeViolation | None:
    text = _read_text(doc_path)
    if _has_header_allow(text):
        return None
    size = _measure(text)
    max_bytes = ROOT_MAX_BYTES if is_root else SUBTREE_MAX_BYTES
    max_lines = ROOT_MAX_LINES if is_root else SUBTREE_MAX_LINES
    if size.byte_count <= max_bytes and size.line_count <= max_lines:
        return None
    clause = "GEN-044a" if is_root else "GEN-044e"
    label = "agent-doc-budget" if is_root else "subtree-agent-doc-budget"
    rel = doc_path.relative_to(repo_root).as_posix()
    reasons: list[str] = []
    if size.byte_count > max_bytes:
        reasons.append(f"{size.byte_count:,} B > {max_bytes:,} B")
    if size.line_count > max_lines:
        reasons.append(f"{size.line_count} lines > {max_lines} lines")
    msg = f"{clause} ({label}): `{rel}` exceeds budget ({', '.join(reasons)}); risk of silent prompt truncation"
    finding = Finding(RULE, msg, _FIX_DECENTRALIZE, path=rel, line=1)
    return SizeViolation(clause, rel, size, max_bytes, max_lines, finding)


def _load_base_snapshot(repo_root: Path, rels: Sequence[str], base: Base, env: Mapping[str, str]) -> BaseSnapshot:
    commit = _base_commit(repo_root, base, env)
    renames = _git_renames(repo_root, commit)
    old_entries: list[FrontmatterEntry] = []
    old_paths: set[str] = set()
    for rel in sorted(set(rels)):
        old_path = rel
        for rename in renames:
            if rename.new_path == rel:
                old_path = rename.old_path
                break
        old_entries.append(FrontmatterEntry(rel, old_path))
        old_paths.add(old_path)
    texts = tuple(FrontmatterEntry(bt.path, bt.text) for bt in _base_texts(repo_root, commit, sorted(old_paths)))
    return BaseSnapshot(commit=commit, old_paths=tuple(old_entries), texts=texts)


def _classify_size_violations(
    repo_root: Path,
    violations: Sequence[SizeViolation],
    base: Base,
    env: Mapping[str, str],
) -> list[Finding]:
    if not violations:
        return []
    if not _is_repo_root(repo_root):
        return [replace(v.finding, status=Status.NEEDS_REVIEW) for v in violations]
    try:
        snap = _load_base_snapshot(repo_root, [v.rel_path for v in violations], base, env)
    except BaseUnreadable as exc:
        blind = Finding(
            rule=RULE,
            status=Status.VIOLATION if is_pull_request(env) else Status.NEEDS_REVIEW,
            message=f"cannot tell new findings from existing ones: {exc}",
            fix="check out with `fetch-depth: 0` or pass `--base-sha <sha>` of a fetched commit",
        )
        return [blind, *(replace(v.finding, status=Status.NEEDS_REVIEW) for v in violations)]
    return [_rate_one_size_violation(v, snap) for v in violations]


def _rate_one_size_violation(v: SizeViolation, snap: BaseSnapshot) -> Finding:
    base_text = snap.text_for(v.rel_path)
    if base_text is None:
        return replace(v.finding, status=Status.VIOLATION)
    base_size = _measure(base_text)
    was_over = base_size.byte_count > v.max_bytes or base_size.line_count > v.max_lines
    if not was_over:
        return replace(v.finding, status=Status.VIOLATION)
    grew = v.current.byte_count > base_size.byte_count or v.current.line_count > base_size.line_count
    if grew:
        detail = (
            f" (grew from {base_size.byte_count:,} B / {base_size.line_count} lines "
            f"to {v.current.byte_count:,} B / {v.current.line_count} lines)"
        )
        return replace(v.finding, status=Status.VIOLATION, message=v.finding.message + detail)
    return replace(v.finding, status=Status.NEEDS_REVIEW)


def _strip_target(raw_target: str) -> str:
    cleaned = raw_target.strip()
    if cleaned.startswith("<") and cleaned.endswith(">"):
        cleaned = cleaned[1:-1].strip()
    if " " in cleaned:
        cleaned = cleaned.split(" ", 1)[0].strip()
    return cleaned


def _classify_link_target(target: str, doc_dir: Path, repo_root: Path) -> str | None:
    if not target or target.startswith("#") or target.startswith(_EXTERNAL_SCHEMES):
        return None
    if _WIN_PATH_RE.match(target) or target.startswith(_LOCAL_PREFIXES):
        return f"hardcodes local machine path `{target}`"
    path_only = target.split("#", 1)[0].split("?", 1)[0].strip()
    if not path_only:
        return None
    candidate = (repo_root / path_only.lstrip("/")) if path_only.startswith("/") else (doc_dir / path_only)
    if not candidate.exists():
        return f"broken relative link `{target}`"
    return None


def _scan_links_in_text(text: str, doc_dir: Path, repo_root: Path) -> list[LinkHit]:
    hits: list[LinkHit] = []
    in_fence = False
    fence_char = ""
    for line_no, raw in enumerate(text.splitlines(), start=1):
        fence_match = _FENCE_RE.match(raw)
        if fence_match:
            marker = fence_match.group(1)[0]
            if not in_fence:
                in_fence, fence_char = True, marker
            elif marker == fence_char:
                in_fence, fence_char = False, ""
            continue
        if in_fence or _has_allow(raw):
            continue
        stripped = _INLINE_CODE_RE.sub("", raw)
        for match in _LINK_RE.finditer(stripped):
            target = _strip_target(match.group("target"))
            reason = _classify_link_target(target, doc_dir, repo_root)
            if reason is not None:
                hits.append(LinkHit(line=line_no, target=target, reason=reason))
    return hits


def _link_hits_for_file(repo_root: Path, doc_path: Path) -> list[Hit]:
    rel = doc_path.relative_to(repo_root).as_posix()
    text = _read_text(doc_path)
    out: list[Hit] = []
    for hit in _scan_links_in_text(text, doc_path.parent, repo_root):
        msg = f"GEN-044c (agent-doc-broken-link): `{rel}` {hit.reason}"
        out.append(
            Hit(
                kind=f"GEN-044c:{hit.target}",
                finding=Finding(RULE, msg, _FIX_BROKEN_LINK, path=rel, line=hit.line),
            )
        )
    return out


# --- OKF `docs/knowledge/` wiki bundle (GEN-044d) -----------------------------


def parse_frontmatter(text: str) -> Frontmatter | None:
    lines = text.splitlines()
    if not lines or lines[0].strip() != "---":
        return None
    entries: list[FrontmatterEntry] = []
    for line in lines[1:]:
        if line.strip() == "---":
            return Frontmatter(entries=tuple(entries))
        match = _FRONTMATTER_KV_RE.match(line)
        if match:
            entries.append(FrontmatterEntry(key=match.group(1), value=match.group(2)))
    return None


def _unquote(value: str) -> str:
    if len(value) > 1 and value[0] == value[-1] and value[0] in ("'", '"'):
        return value[1:-1]
    return value


def _is_comment_cut(value: str) -> bool:
    return value[:1] not in ("'", '"') and re.search(r"\s#", value) is not None


def _collect_knowledge_concepts(bundle_dir: Path) -> list[KnowledgeConcept]:
    concepts: list[KnowledgeConcept] = []
    for path in sorted(bundle_dir.rglob("*.md")):
        rel = path.relative_to(bundle_dir).as_posix()
        if rel == "index.md":
            continue
        fm = parse_frontmatter(_read_text(path))
        if fm is None:
            continue
        concepts.append(
            KnowledgeConcept(
                rel_path=rel,
                title=_unquote(fm.get("title")),
                description=_unquote(fm.get("description")),
            )
        )
    return concepts


def render_concept_list(bundle_dir: Path, start_marker: str = _DEFAULT_CONCEPT_START) -> str:
    lines = [start_marker]
    for concept in _collect_knowledge_concepts(bundle_dir):
        lines.append(f"- [{concept.title}]({concept.rel_path}) — {concept.description}")
    lines.append(_CONCEPT_END)
    return "\n".join(lines)


def _frontmatter_hits_for_text(rel_path: str, text: str) -> list[Hit]:
    fm = parse_frontmatter(text)
    if fm is None:
        msg = f"GEN-044d (knowledge-bundle-okf): `{rel_path}` is missing YAML frontmatter (`--- ... ---`) at top"
        return [
            Hit(kind="GEN-044d:missing-frontmatter", finding=Finding(RULE, msg, _FIX_KNOWLEDGE, path=rel_path, line=1))
        ]
    is_index = rel_path.endswith("/index.md")
    required = ("type", "description") if is_index else ("type", "title", "description")
    hits: list[Hit] = []
    for key in required:
        if not _unquote(fm.get(key)).strip():
            msg = f"GEN-044d (knowledge-bundle-okf): `{rel_path}` frontmatter has no non-empty `{key}`"
            hits.append(
                Hit(kind=f"GEN-044d:missing-{key}", finding=Finding(RULE, msg, _FIX_KNOWLEDGE, path=rel_path, line=1))
            )
    for key in ("title", "description"):
        if _is_comment_cut(fm.get(key)):
            msg = f"GEN-044d (knowledge-bundle-okf): `{rel_path}` frontmatter `{key}` contains unquoted ` #` (YAML comment cut)"
            hits.append(
                Hit(
                    kind=f"GEN-044d:comment-cut-{key}",
                    finding=Finding(RULE, msg, _FIX_KNOWLEDGE, path=rel_path, line=1),
                )
            )
    return hits


def _index_sync_hits(repo_root: Path, bundle_dir: Path) -> list[Hit]:
    index_path = bundle_dir / "index.md"
    rel_index = index_path.relative_to(repo_root).as_posix()
    if not index_path.is_file():
        msg = f"GEN-044d (knowledge-bundle-okf): `{rel_index}` is missing"
        return [Hit(kind="GEN-044d:missing-index", finding=Finding(RULE, msg, _FIX_KNOWLEDGE, path=rel_index, line=1))]
    text = _read_text(index_path)
    match = _CONCEPT_BLOCK_RE.search(text)
    if match is None:
        msg = (
            f"GEN-044d (knowledge-bundle-okf): `{rel_index}` has no generated concept list between "
            f"`{_DEFAULT_CONCEPT_START}` and `{_CONCEPT_END}`"
        )
        return [
            Hit(kind="GEN-044d:missing-markers", finding=Finding(RULE, msg, _FIX_KNOWLEDGE, path=rel_index, line=1))
        ]
    expected = render_concept_list(bundle_dir, start_marker=match.group("start"))
    if match.group(0) != expected:
        msg = (
            f"GEN-044d (knowledge-bundle-okf): `{rel_index}` concept list is out of sync with `docs/knowledge/`; "
            "run `ci-lint agent-docs --fix`"
        )
        return [Hit(kind="GEN-044d:index-drift", finding=Finding(RULE, msg, _FIX_KNOWLEDGE, path=rel_index, line=1))]
    return []


def _root_links_knowledge_hit(repo_root: Path, root_docs: Sequence[Path]) -> list[Hit]:
    if not root_docs:
        return []
    for doc in root_docs:
        text = _read_text(doc)
        if "docs/knowledge" in text or _has_header_allow(text):
            return []
    primary = root_docs[0].relative_to(repo_root).as_posix()
    msg = (
        f"GEN-044d (knowledge-bundle-okf): `docs/knowledge/` exists but `{primary}` does not link to "
        "`docs/knowledge/index.md`"
    )
    return [Hit(kind="GEN-044d:unlinked-knowledge", finding=Finding(RULE, msg, _FIX_KNOWLEDGE, path=primary, line=1))]


def _scan_knowledge_bundle(repo_root: Path, root_docs: Sequence[Path]) -> KnowledgeScan:
    """Return ratcheted and index-sync hits for `docs/knowledge/` if present."""
    bundle_dir = repo_root / "docs" / "knowledge"
    if not bundle_dir.is_dir():
        return KnowledgeScan(ratcheted_hits=(), index_hits=())
    ratcheted: list[Hit] = []
    ratcheted.extend(_root_links_knowledge_hit(repo_root, root_docs))
    for md_path in sorted(bundle_dir.rglob("*.md")):
        rel = md_path.relative_to(repo_root).as_posix()
        ratcheted.extend(_frontmatter_hits_for_text(rel, _read_text(md_path)))
        ratcheted.extend(_link_hits_for_file(repo_root, md_path))
    index_hits = _index_sync_hits(repo_root, bundle_dir)
    return KnowledgeScan(ratcheted_hits=tuple(ratcheted), index_hits=tuple(index_hits))


def fix_knowledge_index(repo_root: Path) -> bool:
    """Regenerate the `docs/knowledge/index.md` concept list from OKF frontmatter. Returns True if modified."""
    bundle_dir = repo_root / "docs" / "knowledge"
    index_path = bundle_dir / "index.md"
    if not index_path.is_file():
        return False
    for md_path in sorted(bundle_dir.rglob("*.md")):
        rel = md_path.relative_to(repo_root).as_posix()
        if _frontmatter_hits_for_text(rel, _read_text(md_path)):
            return False
    text = _read_text(index_path)
    match = _CONCEPT_BLOCK_RE.search(text)
    if match is None:
        return False
    updated = _CONCEPT_BLOCK_RE.sub(
        lambda m: render_concept_list(bundle_dir, start_marker=m.group("start")),
        text,
        count=1,
    )
    if updated == text:
        return False
    index_path.write_text(updated, encoding="utf-8")
    return True


def _kinds_in_text_for_repo(repo_root: Path, rel: str, text: str) -> list[str]:
    kinds: list[str] = []
    doc_path = repo_root / rel
    if rel.startswith("docs/knowledge/") and rel.endswith(".md"):
        kinds.extend(h.kind for h in _frontmatter_hits_for_text(rel, text))
    if rel in _DOC_NAMES and (repo_root / "docs" / "knowledge").is_dir():
        if "docs/knowledge" not in text and not _has_header_allow(text):
            kinds.append("GEN-044d:unlinked-knowledge")
    for link_hit in _scan_links_in_text(text, doc_path.parent, repo_root):
        kinds.append(f"GEN-044c:{link_hit.target}")
    return kinds


def _classify_pair_and_index_hits(
    repo_root: Path,
    hits: Sequence[Hit],
    base: Base,
    env: Mapping[str, str],
) -> list[Finding]:
    if not hits:
        return []
    if not _is_repo_root(repo_root):
        return [replace(h.finding, status=Status.NEEDS_REVIEW) for h in hits]
    try:
        snap = _load_base_snapshot(repo_root, [h.finding.path or "" for h in hits], base, env)
    except BaseUnreadable:
        return [replace(h.finding, status=Status.NEEDS_REVIEW) for h in hits]
    findings: list[Finding] = []
    for hit in hits:
        rel = hit.finding.path or ""
        cur_text = _read_text(repo_root / rel) if rel else ""
        base_text = snap.text_for(rel)
        changed = base_text is None or base_text != cur_text
        findings.append(replace(hit.finding, status=Status.VIOLATION if changed else Status.NEEDS_REVIEW))
    return findings


def check_gen_044(
    repo_root: Path,
    *,
    base: Base | None = None,
    env: Mapping[str, str] | None = None,
) -> list[Finding]:
    """GEN-044: enforce decentralized agent docs and OKF `docs/knowledge/` bundle."""
    resolved_base = base or Base()
    resolved_env = os.environ if env is None else env
    size_violations: list[SizeViolation] = []
    pair_hits: list[Hit] = []
    ratcheted_hits: list[Hit] = []
    root_docs: list[Path] = []

    for directory in _discover_doc_dirs(repo_root):
        is_root = directory == repo_root
        pair = _pair_docs_in_dir(repo_root, directory)
        pair_hits.extend(pair.pair_hits)
        if is_root:
            root_docs.extend(pair.canonical_docs)
        for doc_path in pair.canonical_docs:
            sv = _size_violation(repo_root, doc_path, is_root=is_root)
            if sv is not None:
                size_violations.append(sv)
            ratcheted_hits.extend(_link_hits_for_file(repo_root, doc_path))

    kb_scan = _scan_knowledge_bundle(repo_root, root_docs)
    ratcheted_hits.extend(kb_scan.ratcheted_hits)

    findings: list[Finding] = []
    findings.extend(_classify_size_violations(repo_root, size_violations, resolved_base, resolved_env))
    findings.extend(
        _classify_pair_and_index_hits(repo_root, [*pair_hits, *kb_scan.index_hits], resolved_base, resolved_env)
    )
    findings.extend(
        mark_new(
            repo_root,
            ratcheted_hits,
            lambda rel, text: _kinds_in_text_for_repo(repo_root, rel, text),
            resolved_base,
            resolved_env,
        )
    )
    return findings


# --- `ci-lint agent-docs` -----------------------------------------------------


def _cmd_agent_docs(args: argparse.Namespace) -> int:
    repo = Path(args.repo).resolve()
    if args.fix:
        fixed = fix_knowledge_index(repo)
        if fixed:
            print("ci-lint agent-docs: regenerated docs/knowledge/index.md")
    findings = check_gen_044(repo, base=Base(args.base_ref, args.base_sha))
    if args.json:
        payload = [
            {
                "rule": f.rule,
                "status": f.status.value,
                "path": f.path,
                "line": f.line,
                "message": f.message,
                "fix": f.fix,
            }
            for f in findings
        ]
        print(json.dumps(payload, indent=2))
    else:
        for finding in findings:
            print(finding.render())
        new = sum(1 for f in findings if f.status == Status.VIOLATION)
        print(f"ci-lint agent-docs: {new} violation(s), {len(findings) - new} needs_review")
    return 1 if any(f.status == Status.VIOLATION for f in findings) else 0


def register(sub: argparse._SubParsersAction) -> None:  # type: ignore[type-arg]
    parser = sub.add_parser(
        "agent-docs",
        help="GEN-044: decentralized AGENTS.md/CLAUDE.md budgets and OKF docs/knowledge/ bundle",
    )
    parser.add_argument("--repo", default=".", help="repository root (default: .)")
    parser.add_argument("--base-ref", default=Base().ref, help="ref whose merge base counts as existing")
    parser.add_argument("--base-sha", default=None, help="explicit base commit, for a shallow checkout")
    parser.add_argument("--fix", action="store_true", help="regenerate docs/knowledge/index.md concept list")
    parser.add_argument("--json", action="store_true", help="emit machine-readable JSON findings")
    parser.set_defaults(func=_cmd_agent_docs)
