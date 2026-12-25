"""Which findings a change adds, by comparing with the git merge base.

The ratchet of GEN-035 (`ci_lint.rules.env_registry`) for a rule that scans
one file's text at a time: a file may not gain findings of one kind, a new
file starts at zero and a renamed file keeps its count. The base revision is
scanned by the same checker, so a stricter checker reports nothing old as new
and no repository carries a list of what it already had.
"""

from __future__ import annotations

import json
import os
import secrets
from collections import Counter
from collections.abc import Callable, Mapping
from dataclasses import dataclass, replace
from pathlib import Path

from ci_lint.finding import Finding, Status
from ci_lint.proc import run_captured
from ci_lint.rules.env_registry import _git_renames, _resolve_base_commit

_PR_EVENTS: frozenset[str] = frozenset({"pull_request", "pull_request_target", "merge_group"})
_EVENT_BASES: tuple[tuple[str, ...], ...] = (("pull_request", "base", "sha"), ("merge_group", "base_sha"))


class BaseUnreadable(Exception):
    """The base commit, or a file it holds, cannot be read from this clone."""


@dataclass(frozen=True)
class Hit:
    """One finding and what counts as "the same kind" across revisions."""

    kind: str
    finding: Finding


@dataclass(frozen=True)
class Base:
    ref: str = "origin/main"
    sha: str | None = None


@dataclass(frozen=True)
class BaseText:
    """One file as it was at the base commit."""

    path: str
    text: str


def is_pull_request(env: Mapping[str, str]) -> bool:
    return env.get("GITHUB_ACTIONS") == "true" and env.get("GITHUB_EVENT_NAME") in _PR_EVENTS


def _event_base(env: Mapping[str, str]) -> str | None:
    try:
        event = json.loads(Path(env.get("GITHUB_EVENT_PATH") or "").read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    for keys in _EVENT_BASES:
        node = event
        for key in keys:
            node = node.get(key) if isinstance(node, dict) else None
        if isinstance(node, str):
            return node
    return None


def _base_commit(repo_root: Path, base: Base, env: Mapping[str, str]) -> str:
    sha = base.sha or (_event_base(env) if is_pull_request(env) else None)
    # The merge base, so a branch behind main is not charged for what main
    # fixed since; an explicit base in a shallow clone has none.
    commit = _resolve_base_commit(repo_root, sha or base.ref, None)
    if commit is None and sha:
        commit = _resolve_base_commit(repo_root, base.ref, sha)
    if commit is None:
        raise BaseUnreadable(f"base commit `{sha or base.ref}` is not in this clone")
    return commit


def _base_texts(repo_root: Path, commit: str, rels: list[str]) -> list[BaseText]:
    """The text at `commit` of each of `rels` that existed there. Two git
    processes however many files there are."""

    listed = run_captured(["git", "ls-tree", "-z", "--name-only", commit, "--", *rels], cwd=repo_root, timeout=30)
    if not listed.ok:
        raise BaseUnreadable(f"base commit {commit[:12]} cannot be listed")
    existed = sorted(name for name in listed.stdout.split("\0") if name)
    # A header no file can contain: the output is decoded text, so the byte
    # sizes of `--batch`'s own header would not match it.
    header = f"base-text-{secrets.token_hex(16)}\n"
    wanted = "".join(f"{commit}:{name}\n" for name in existed)
    argv = ["git", "cat-file", f"--batch={header.strip()}"]
    blobs = run_captured(argv, cwd=repo_root, input_text=wanted, timeout=120)
    texts = blobs.stdout.split(header)[1:]
    if len(texts) != len(existed):
        raise BaseUnreadable(f"the files at base commit {commit[:12]} cannot be read")
    return [BaseText(path, text) for path, text in zip(existed, texts, strict=True)]


def _is_repo_root(repo_root: Path) -> bool:
    """A directory inside somebody else's work tree (a test fixture) and a
    plain directory have no base of their own."""

    return (repo_root / ".git").exists()


def mark_new(
    repo_root: Path,
    hits: list[Hit],
    kinds_in: Callable[[str, str], list[str]],
    base: Base | None = None,
    env: Mapping[str, str] | None = None,
) -> list[Finding]:
    """`hits` as findings: `violation` for the ones the change adds,
    `needs_review` for the ones the base already had. `kinds_in(rel, text)`
    lists the kinds one file's text holds. Without a readable base nothing is
    known to be new, which fails a pull request run and reports elsewhere."""

    env = os.environ if env is None else env
    if not hits or not _is_repo_root(repo_root):
        return [replace(h.finding, status=Status.NEEDS_REVIEW) for h in hits]
    try:
        return _compared(repo_root, hits, kinds_in, _base_commit(repo_root, base or Base(), env))
    except BaseUnreadable as exc:
        blind = Finding(
            rule=hits[0].finding.rule,
            status=Status.VIOLATION if is_pull_request(env) else Status.NEEDS_REVIEW,
            message=f"cannot tell new findings from existing ones: {exc}",
            fix="check out with `fetch-depth: 0` (`filter: blob:none` keeps it small; a private repository then "
            "needs `persist-credentials: true`), or pass `--base-sha <sha>` of a fetched commit",
        )
        return [blind, *(replace(h.finding, status=Status.NEEDS_REVIEW) for h in hits)]


def _compared(
    repo_root: Path, hits: list[Hit], kinds_in: Callable[[str, str], list[str]], commit: str
) -> list[Finding]:
    renames = {r.new_path: r.old_path for r in _git_renames(repo_root, commit)}
    rels = sorted({h.finding.path or "" for h in hits})
    old_paths = sorted({renames.get(rel, rel) for rel in rels})
    texts = {t.path: t.text for t in _base_texts(repo_root, commit, old_paths)}
    out: list[Finding] = []
    for rel in rels:
        old_path = renames.get(rel, rel)
        text = texts.get(old_path)
        known = Counter(kinds_in(old_path, text) if text is not None else [])
        here = [h for h in hits if (h.finding.path or "") == rel]
        totals = Counter(h.kind for h in here)
        for hit in here:
            # Every site of a kind that grew: the count says one is new, not which.
            grew = totals[hit.kind] > known[hit.kind]
            detail = f" (this file had {known[hit.kind]} at the merge base, now {totals[hit.kind]})" if grew else ""
            out.append(
                replace(
                    hit.finding,
                    status=Status.VIOLATION if grew else Status.NEEDS_REVIEW,
                    message=hit.finding.message + detail,
                )
            )
    return out
