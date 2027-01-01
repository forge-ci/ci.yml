"""RUST-046: an `accept()` error must not end an accept loop
(report-only static precheck, docs/policy-rust.md).

soldr's daemon ran `loop { let stream = listener.accept().await?; ... }`. One
`EMFILE` ended the loop, the process lived on holding its lock, and every
build on the host failed until someone killed it.

The shape matched is an error from a listener's zero-argument `accept()` (or
`incoming()`) that leaves the enclosing `loop`, `while` or `for .. in incoming()`:

- `listener.accept()?`, also through `.await` and `.map_err(..)`;
- a value bound from it (`let r = ..accept().await;`, a `select!` arm) then `r?`;
- `let Ok(..) = ..accept() else { break }`;
- `match ..accept() { Err(_) => break, .. }` with no guard and no condition.

Deliberately not matched:

- `?` inside a closure or `async` block in the loop: it leaves only that block;
- a loop that hands its result out (`return Ok(conn)`, `break stream`): it is a
  helper that accepts one connection, and its caller decides about retrying;
- test code.

Not detected, so review still applies: an error carried through a future built
elsewhere, a retry with no delay (a spin), and a loop that never gives up.
"""

from __future__ import annotations

import re
from bisect import bisect_left
from collections.abc import Sequence
from dataclasses import dataclass
from enum import Enum
from pathlib import Path

from ci_lint.finding import Finding, Status
from ci_lint.repo_files import list_repo_files, read_source_text
from ci_lint.run_cache import per_run
from ci_lint.rust_lexer import cfg_test_ranges, strip_comments_and_strings

RUST046_RULE = "RUST-046"

_EXCLUDED_DIRS = frozenset({"tests", "benches", "examples", "testbins", "fixtures", "vendor", "_vender", "third_party"})
_TEST_FILE_RE = re.compile(r"(^|_)tests?\.rs$")
_ALLOW_RE = re.compile(r"//\s*ci-lint:\s*allow\s+RUST-046\s+\S")
_CALL_RE = re.compile(r"\.\s*(?:accept|incoming)\s*\(\s*\)")
_AWAIT_RE = re.compile(r"\s*\.\s*await\b")
_ADAPTER_RE = re.compile(r"\s*\.\s*(?:map_err|context|with_context)\s*\(")
_BINDING_RE = re.compile(r"(?<![=!<>+\-*/])\b([a-z_]\w*)\s*=\s*&?\s*(?:[\w]+\s*(?:\.|::)\s*)*[\w]+\s*$")
_FOR_NAME_RE = re.compile(r"\bfor\s+(?:mut\s+)?([a-z_]\w*)\s+in\b")
_MATCH_HEAD_RE = re.compile(r"\bmatch\b[^;{}]*$")
_LET_OK_RE = re.compile(r"\blet\s+Ok\s*\([^;{}]*$")
# `for` counts only over `incoming()`: a bounded `for _ in 0..n` is not a server loop.
_LOOP_RE = re.compile(r"(?:\bloop|\bwhile\b[^;]*|\bfor\b[^;]*\.\s*incoming\s*\(\s*\))\s*$", re.DOTALL)
_FN_RE = re.compile(r"\bfn\s+\w+")
_CLOSURE_OR_ASYNC_RE = re.compile(r"(?:\basync(?:\s+move)?|\|[^|;{}]*\|(?:\s*->\s*[^{|;]+)?)\s*$")
# A value leaving the loop that is neither `()` nor an error: the loop is a helper.
_NOT_A_RESULT = r"(?!Err\b)(?!Ok\s*\(\s*\(\s*\)\s*\))"
_HANDS_OUT_RE = re.compile(rf"\breturn\s+{_NOT_A_RESULT}(?=[\w(&])|\bbreak\s+(?!'){_NOT_A_RESULT}(?=[\w(&])")
_ERR_ARM_RE = re.compile(r"\bErr\s*\(\s*(?:mut\s+)?\w*\s*\)\s*=>\s*")
_ENDS_RE = re.compile(r"\bbreak\b|\breturn\s+Err\b")
_CONDITIONAL_RE = re.compile(r"\bif\b|\bmatch\b|\bcontinue\b")

_FIX = (
    "retry after a bounded delay and give up only when accept has stayed broken (then exit the process): "
    "use `kernal_api::accept::AcceptSupervisor`. A loop that may end this way takes "
    "`// ci-lint: allow RUST-046 <reason>` on the line (docs/policy-rust.md#RUST-046)"
)


class _Kind(Enum):
    LOOP = "loop"
    BOUNDARY = "boundary"  # fn, closure or async block: `?` leaves only this
    OTHER = "other"


@dataclass(frozen=True)
class _Open:
    index: int
    kind: _Kind


@dataclass(frozen=True)
class _Block:
    open: int
    close: int
    kind: _Kind


def _kind(header: str) -> _Kind:
    if _FN_RE.search(header) or _CLOSURE_OR_ASYNC_RE.search(header):
        return _Kind.BOUNDARY
    return _Kind.LOOP if _LOOP_RE.search(header) else _Kind.OTHER


@per_run
def _blocks(code: str) -> tuple[_Block, ...]:
    blocks: list[_Block] = []
    stack: list[_Open] = []
    start = 0
    for match in re.finditer(r"[{};]", code):
        index = match.start()
        char = code[index]
        if char == "{":
            stack.append(_Open(index, _kind(code[start:index])))
        elif char == "}" and stack:
            opened = stack.pop()
            blocks.append(_Block(opened.index, index, opened.kind))
        start = index + 1
    return tuple(sorted(blocks, key=lambda block: block.open))


def _enclosing_loop(blocks: tuple[_Block, ...], position: int) -> _Block | None:
    """The innermost loop `?` would leave from `position`, if any."""

    for block in reversed(blocks[: bisect_left(blocks, position, key=lambda b: b.open)]):
        if block.close < position:
            continue
        if block.kind is _Kind.BOUNDARY:
            return None
        if block.kind is _Kind.LOOP:
            return block
    return None


def _closing(code: str, index: int) -> int:
    """The index of the bracket closing the one at `index`."""

    opener, depth = code[index], 0
    closer = ")" if opener == "(" else "}"
    for match in re.compile(f"[{re.escape(opener + closer)}]").finditer(code, index):
        depth += 1 if match.group() == opener else -1
        if depth == 0:
            return match.start()
    return len(code) - 1


def _after_call(code: str, index: int) -> int:
    """Skip `.await` and error adapters that follow an accept call."""

    while True:
        awaited = _AWAIT_RE.match(code, index)
        if awaited:
            index = awaited.end()
            continue
        adapter = _ADAPTER_RE.match(code, index)
        if adapter is None:
            return index
        index = _closing(code, adapter.end() - 1) + 1


def _hands_out(code: str, blocks: tuple[_Block, ...], loop: _Block) -> bool:
    for match in _HANDS_OUT_RE.finditer(code, loop.open, loop.close):
        inner = _enclosing_loop(blocks, match.start())
        # A `break value` of a nested loop, or a `return` inside a closure, stays inside.
        if inner == loop or (inner is not None and match.group().startswith("return")):
            return True
    return False


def _arm_body(code: str, start: int) -> str:
    if code[start] == "{":
        return code[start : _closing(code, start) + 1]
    depth = 0
    for index in range(start, len(code)):
        char = code[index]
        if char in "({[":
            depth += 1
        elif char in ")}]":
            if depth == 0:
                return code[start:index]
            depth -= 1
        elif char == "," and depth == 0:
            return code[start:index]
    return code[start:]


def _error_arm_ends_loop(code: str, brace: int) -> bool:
    for arm in _ERR_ARM_RE.finditer(code, brace, _closing(code, brace)):
        body = _arm_body(code, arm.end())
        if _ENDS_RE.search(body) and not _CONDITIONAL_RE.search(body):
            return True
    return False


def _name_ends_loop(code: str, blocks: tuple[_Block, ...], name: str, start: int, loop: _Block) -> bool:
    """Is `name`, holding the accept result, propagated or broken on inside `loop`?"""

    tried = re.compile(rf"(?<![.\w]){name}\b")
    for use in tried.finditer(code, start, loop.close):
        after = _after_call(code, use.end())
        if code.startswith("?", after) and _enclosing_loop(blocks, use.start()) == loop:
            return True
        if _MATCH_HEAD_RE.search(code, max(loop.open, use.start() - 40), use.start()):
            brace = code.find("{", use.end())
            if brace != -1 and code[use.end() : brace].strip() == "" and _error_arm_ends_loop(code, brace):
                return True
    return False


def _ends_loop(code: str, blocks: tuple[_Block, ...], call: re.Match[str], loop: _Block) -> bool:
    after = _after_call(code, call.end())
    if code.startswith("?", after):
        return True
    statement = max(code.rfind(mark, 0, call.start()) for mark in (";", "{", "}", ",")) + 1
    head = code[statement : call.start()]
    rest = code[after:].lstrip()
    if _LET_OK_RE.search(head) and rest.startswith("else"):
        brace = code.find("{", after)
        return brace != -1 and _ENDS_RE.search(code[brace : _closing(code, brace)]) is not None
    if _MATCH_HEAD_RE.search(head) and rest.startswith("{"):
        return _error_arm_ends_loop(code, code.find("{", after))
    binding = _BINDING_RE.search(head)
    return binding is not None and _name_ends_loop(code, blocks, binding.group(1), after, loop)


def _for_header_hit(code: str, blocks: tuple[_Block, ...], call: re.Match[str]) -> bool:
    """`for stream in listener.incoming() { .. }`: judge what the body does with `stream`."""

    brace = code.find("{", call.end())
    if brace == -1 or code[call.end() : brace].strip():
        return False
    head = code[max(code.rfind(mark, 0, call.start()) for mark in (";", "{", "}")) + 1 : call.start()]
    name = _FOR_NAME_RE.search(head)
    if name is None:
        return False
    loop = next(block for block in blocks if block.open == brace)
    return not _hands_out(code, blocks, loop) and _name_ends_loop(code, blocks, name.group(1), brace, loop)


def scan_source(source: str) -> list[int]:
    """1-based lines of the accept calls whose error ends a loop."""

    code = strip_comments_and_strings(source)
    blocks = _blocks(code)
    tests = cfg_test_ranges(source)
    allowed = {number for number, line in enumerate(source.splitlines(), 1) if _ALLOW_RE.search(line)}
    lines: list[int] = []
    for call in _CALL_RE.finditer(code):
        if any(span.start <= call.start() < span.end for span in tests):
            continue
        if "incoming" in call.group() and _for_header_hit(code, blocks, call):
            hit = True
        else:
            loop = _enclosing_loop(blocks, call.start())
            hit = loop is not None and not _hands_out(code, blocks, loop) and _ends_loop(code, blocks, call, loop)
        line = code.count("\n", 0, call.start()) + 1
        if hit and line not in allowed:
            lines.append(line)
    return lines


def _is_production_rust(rel: str) -> bool:
    parts = rel.split("/")
    return rel.endswith(".rs") and not _EXCLUDED_DIRS.intersection(parts[:-1]) and not _TEST_FILE_RE.search(parts[-1])


def check_rust_046(repo_root: Path, repo_files: Sequence[str] | None = None) -> list[Finding]:
    """RUST-046: an accept error ends the accept loop (report-only)."""

    files = repo_files if repo_files is not None else list_repo_files(repo_root)
    findings: list[Finding] = []
    for rel in files:
        if not _is_production_rust(rel):
            continue
        source = read_source_text(repo_root / rel)
        if source is None or (".accept" not in source and ".incoming" not in source):
            continue
        findings.extend(
            Finding(
                rule=RUST046_RULE,
                path=rel,
                line=line,
                status=Status.NEEDS_REVIEW,
                message="an accept() error ends this loop, so one EMFILE can leave the process alive with no listener",
                fix=_FIX,
            )
            for line in scan_source(source)
        )
    return findings
