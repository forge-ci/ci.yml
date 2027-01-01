"""Per-run memo of data derived from the tree under check.

One precheck asks many rules the same questions about the same files: lex this
Rust source, parse this Python script, walk this tree. Inside `run_scope` each
answer is computed once. Outside it nothing is kept, so a long-lived process or
a test that edits files between calls never sees a stale answer.

Everything cached here is a pure function of its arguments, and every cached
value is shared: treat it as read-only.
"""

from __future__ import annotations

import ast
import gc
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from contextvars import ContextVar
from dataclasses import dataclass, field
from functools import wraps
from pathlib import Path
from typing import ParamSpec, TypeVar, cast

P = ParamSpec("P")
R = TypeVar("R")


@dataclass(frozen=True)
class _Key:
    """A question: which function, about what."""

    function: Callable[..., object]
    subject: tuple[str | Path | int, ...]


@dataclass(frozen=True)
class _Entry:
    """An answer. `held` keeps alive the objects the key names by identity."""

    held: tuple[object, ...]
    value: object


@dataclass
class _Store:
    entries: dict[_Key, _Entry] = field(default_factory=dict)


_store: ContextVar[_Store | None] = ContextVar("precheck_run_cache", default=None)


@contextmanager
def run_scope() -> Iterator[None]:
    """Share derived data for one read-only pass, never across passes.

    The cyclic collector is paused for the pass: the cached trees are millions of
    live objects that it would otherwise rescan again and again (a quarter of
    the run on a large repository), and the pass is short."""

    token = _store.set(_Store())
    collecting = gc.isenabled()
    gc.disable()
    try:
        yield
    finally:
        _store.reset(token)
        if collecting:
            gc.enable()


def per_run(function: Callable[P, R]) -> Callable[P, R]:
    """Memoize `function` inside `run_scope`. Strings and paths are compared by
    value; anything else by identity. Keyword calls are not memoized."""

    @wraps(function)
    def cached(*args: P.args, **kwargs: P.kwargs) -> R:
        store = _store.get()
        if store is None or kwargs:
            return function(*args, **kwargs)
        key = _Key(function, tuple(arg if isinstance(arg, (str, Path)) else id(arg) for arg in args))
        entry = store.entries.get(key)
        if entry is None:
            entry = store.entries[key] = _Entry(args, function(*args, **kwargs))
        return cast("R", entry.value)

    return cached


def parse_module(source: str, filename: str = "<unknown>") -> ast.Module:
    """`ast.parse(source)`, once per distinct source. A `SyntaxError` is raised
    afresh each time, with the caller's own `filename`."""

    store = _store.get()
    if store is None:
        return ast.parse(source, filename=filename)
    key = _Key(parse_module, (source,))
    entry = store.entries.get(key)
    if entry is None:
        entry = store.entries[key] = _Entry((), ast.parse(source, filename=filename))
    return cast("ast.Module", entry.value)


def walk(node: ast.AST) -> Iterator[ast.AST]:
    """`ast.walk`, with each node's descendant list computed once."""

    store = _store.get()
    if store is None:
        return ast.walk(node)
    key = _Key(walk, (id(node),))
    entry = store.entries.get(key)
    if entry is None:
        entry = store.entries[key] = _Entry((node,), tuple(ast.walk(node)))
    return iter(cast("tuple[ast.AST, ...]", entry.value))
