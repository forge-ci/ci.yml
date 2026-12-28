"""Read-only typed Git operations, enabled only for selftest fixtures.

The legacy argv decoder is an input boundary. No raw command, flags or
executable cross into Rust. Neither unsupported requests nor native errors
are treated as a successful empty result: the real Git CLI handles them.
"""

from __future__ import annotations

import importlib.machinery
import importlib.util
import os
import re
import sys
import tempfile
from collections.abc import Callable, Iterator, Sequence
from contextlib import contextmanager
from contextvars import ContextVar
from dataclasses import dataclass
from enum import Enum, auto
from functools import lru_cache
from pathlib import Path
from typing import Protocol, cast


class GitBackend(Enum):
    AUTO = "auto"
    CLI = "cli"
    GIT2 = "git2"


class Operation(Enum):
    GIT_DIR = auto()
    COMMIT_ID = auto()
    TREE_ID = auto()
    MESSAGE = auto()
    PARENTS = auto()
    BLOB = auto()
    ENTRY = auto()
    TREE_NAMES = auto()
    TREE_RECORDS = auto()
    MERGE_BASE = auto()


_REV = re.compile(r"HEAD|[0-9a-f]{40}")
_PATH = re.compile(r"[A-Za-z0-9_.-]+(?:/[A-Za-z0-9_.-]+)*")


@dataclass(frozen=True)
class GitRead:
    root: Path
    operation: Operation
    revision: str = "HEAD"
    path: str | None = None
    other_revision: str | None = None

    def __post_init__(self) -> None:
        if not isinstance(self.operation, Operation) or not _REV.fullmatch(self.revision):
            raise ValueError("expected a Git read operation and HEAD or a full object ID")
        if (self.operation is Operation.MERGE_BASE) != (self.other_revision is not None):
            raise ValueError("only merge-base takes a second revision")
        if self.other_revision is not None and not _REV.fullmatch(self.other_revision):
            raise ValueError("invalid merge-base revision")
        if (self.operation in {Operation.BLOB, Operation.ENTRY}) != (self.path is not None):
            raise ValueError("only blob and entry reads take a path")
        if self.path is not None and (
            not _PATH.fullmatch(self.path) or any(p in {".", ".."} for p in self.path.split("/"))
        ):
            raise ValueError("expected a literal repository-relative path")


def parse_revision(root: Path, rev: str) -> GitRead:
    if rev.endswith("^{tree}"):
        return GitRead(root, Operation.TREE_ID, rev.removesuffix("^{tree}"))
    return GitRead(root, Operation.COMMIT_ID, rev)


def parse_operation(root: Path, args: Sequence[str]) -> GitRead | None:
    """Recognize only literal fixture queries with Git-equivalent output."""
    match args:
        case ["rev-parse", "--git-dir" | "--git-common-dir"]:
            return GitRead(root, Operation.GIT_DIR)
        case ["rev-parse", rev]:
            return parse_revision(root, rev)
        case ["log", "-1", "--format=%B", rev]:
            return GitRead(root, Operation.MESSAGE, rev)
        case ["log", "-1", "--format=%P", rev]:
            return GitRead(root, Operation.PARENTS, rev)
        case ["show", spec] if ":" in spec:
            rev, path = spec.split(":", 1)
            return GitRead(root, Operation.BLOB, rev, path=path)
        case ["ls-tree", rev, "--", path]:
            return GitRead(root, Operation.ENTRY, rev, path=path)
        case ["ls-tree", "-r", "--name-only", rev]:
            return GitRead(root, Operation.TREE_NAMES, rev)
        case ["ls-tree", "-r", "-z", rev] | ["ls-tree", "-r", "-z", "--full-tree", rev]:
            return GitRead(root, Operation.TREE_RECORDS, rev)
        case ["merge-base", rev, other]:
            return GitRead(root, Operation.MERGE_BASE, rev, other_revision=other)
    return None


Reader = Callable[[GitRead], str | None]
_NAME = "ci_lint_git2"
_FILE = {"win32": "ci_lint_git2.dll", "darwin": "libci_lint_git2.dylib"}.get(sys.platform, "libci_lint_git2.so")
LIBRARY = Path(__file__).resolve().parents[1] / "native" / "git2" / "target" / "release" / _FILE


class _Native(Protocol):
    Operation: type

    def read(self, operation: object, request: GitRead) -> str | None: ...


@lru_cache(maxsize=1)
def _load(path: Path) -> Reader:
    loader = importlib.machinery.ExtensionFileLoader(_NAME, str(path))
    spec = importlib.util.spec_from_file_location(_NAME, path, loader=loader)
    if spec is None:
        raise ImportError(str(path))
    module = importlib.util.module_from_spec(spec)
    loader.exec_module(module)
    native = cast(_Native, module)
    operations = {op: getattr(native.Operation, op.name) for op in Operation}

    def read(request: GitRead) -> str | None:
        return native.read(operations[request.operation], request)

    return read


def select_reader(backend: GitBackend) -> Reader | None:
    if backend is GitBackend.CLI:
        return None
    if LIBRARY.is_file():
        try:
            return _load(LIBRARY)
        except (ImportError, AttributeError, OSError) as error:
            if backend is GitBackend.GIT2:
                raise RuntimeError(f"cannot load {LIBRARY}: {error}") from error
    if backend is GitBackend.GIT2:
        raise RuntimeError("build the optional reader first: see native/git2/README.md")
    return None


@dataclass
class Session:
    reader: Reader
    temp_root: Path
    reads: int = 0


_session: ContextVar[Session | None] = ContextVar("selftest_git2", default=None)


@contextmanager
def using(reader: Reader | None) -> Iterator[Session | None]:
    """Isolate fixtures from other checkouts, even when the checkout is in /tmp.

    A selftest process runs one batch at a time. Restore both settings even
    when setup raises, or a nested parity check temporarily requests the CLI.
    """
    if reader is None:
        token = _session.set(None)
        try:
            yield None
        finally:
            _session.reset(token)
        return
    previous = tempfile.tempdir
    with tempfile.TemporaryDirectory(prefix="ci-") as private:
        session = Session(reader, Path(private).resolve())
        token = _session.set(session)
        tempfile.tempdir = private
        try:
            yield session
        finally:
            tempfile.tempdir = previous
            _session.reset(token)


def current_reader() -> Reader | None:
    session = _session.get()
    return session.reader if session else None


def read_count() -> int:
    session = _session.get()
    return session.reads if session else 0


_PROMPT_ENV = frozenset({"GIT_ASKPASS", "GIT_EDITOR", "GIT_TERMINAL_PROMPT"})


def parse_fixture_read(argv: Sequence[str], cwd: Path | str | None) -> str | None:
    session = _session.get()
    if not session or not argv or argv[0] != "git":
        return None
    root = Path(cwd) if cwd else Path.cwd()
    args = argv[1:]
    if len(args) >= 2 and args[0] == "-C":
        root /= args[1]
        args = args[2:]
    try:
        request = parse_operation(root, args)
        if request is None or not root.resolve().is_relative_to(session.temp_root):
            return None
        git_dir = root / ".git"
        if git_dir.is_symlink() or not git_dir.is_dir():
            return None
    except (ValueError, OSError):
        return None
    if any(key.startswith("GIT_") and key not in _PROMPT_ENV for key in os.environ):
        return None
    result = session.reader(request)
    if result is not None:
        session.reads += 1
    return result
