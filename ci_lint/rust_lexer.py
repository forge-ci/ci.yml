"""A small Rust lexer that blanks comments and string-literal content, and
finds attribute/macro spans across line breaks.

Round-2A brief, defect 2: `ci_lint.rules.layout`'s LAYOUT-001 scan and
`ci_lint.cargo_scan.has_cfg_feature` (RUST-011) matched on raw source
lines, so a doc comment merely *mentioning* a selector -- for example
`//! supports #[cfg(target_os = "linux")] per platform` or
`/// see cfg(feature = "json")` -- was flagged exactly like real code.

`strip_comments_and_strings` is not a full Rust tokenizer: it only needs to
turn the *content* of `//`, `//!`, `///` and `/* */` (nestable) comments,
plus `"..."`, `b"..."`, raw (`r"..."`, `r#"...Byte"#`, ...) and raw-byte
string literals, into blanks -- preserving every newline so line numbers of
the surviving code are unchanged, and leaving single-quoted lifetimes
(`'a`, `'static`) alone rather than misreading them as unterminated char
literals.

Round-6B, defect (template-python-rust-cmd, round 2F): LAYOUT-001 and
RUST-011's `cfg(feature` check both scanned line by line too, so an
attribute or macro call split across lines -- `#[cfg(\n    windows\n)]` --
evaded both. `find_attribute_and_macro_spans` matches bracket nesting to
find whole `#[...]` / `#![...]` attributes, `cfg!(...)` macro calls, and
`cfg_select! { ... }` blocks regardless of internal line breaks, returning
each as one whitespace-normalized span anchored at the line it starts on.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from functools import lru_cache

from ci_lint.run_cache import per_run


def _is_blank(ch: str) -> str:
    return ch if ch == "\n" else " "


def _char_literal_len(source: str, i: int) -> int | None:
    """If `source[i] == \"'\"` starts a char literal (`'x'`, `'\\n'`,
    `'\\u{1F600}'`, ...), return its length including both quotes; else
    None (it is a lifetime like `'a` or `'static`, or a lone `'`)."""

    n = len(source)
    j = i + 1
    if j >= n:
        return None
    if source[j] == "\\":
        k = j + 1
        if k >= n:
            return None
        if source[k] == "u" and k + 1 < n and source[k + 1] == "{":
            end_brace = source.find("}", k)
            if end_brace == -1:
                return None
            k = end_brace + 1
        else:
            k += 1
        if k < n and source[k] == "'":
            return k + 1 - i
        return None
    if source[j] != "'" and j + 1 < n and source[j + 1] == "'":
        return j + 2 - i
    return None


@dataclass(frozen=True)
class _RawPrefix:
    prefix_len: int
    hashes: int


def _raw_string_prefix_len(source: str, i: int) -> _RawPrefix | None:
    """If a raw (byte) string literal starts at `i` (`r"`, `r#"`, `br##"`,
    ...), return `(prefix_len, hash_count)` where `prefix_len` covers
    everything up to and including the opening quote; else None."""

    n = len(source)
    j = i
    if j < n and source[j] == "b":
        j += 1
    if j >= n or source[j] != "r":
        return None
    j += 1
    hashes = 0
    while j < n and source[j] == "#":
        hashes += 1
        j += 1
    if j >= n or source[j] != '"':
        return None
    return _RawPrefix(j + 1 - i, hashes)


# Every position where a comment, string or char literal can start. The scanners
# below copy the code between two such positions in one slice, so their cost
# follows the number of literals, not the number of characters.
_LITERAL_START_RE = re.compile(r"""//|/\*|b?r#*"|b"|"|'""")


@per_run
def strip_comments_and_strings(source: str) -> str:
    out: list[str] = []
    i = 0
    n = len(source)
    while i < n:
        match = _LITERAL_START_RE.search(source, i)
        if match is None:
            out.append(source[i:])
            break
        start = match.start()
        out.append(source[i:start])
        i = _blank_literal(source, start, out)
    return "".join(out)


_NOT_NEWLINE_RE = re.compile(r"[^\n]")


def _blank(text: str) -> str:
    """`text` with everything but its newlines turned into spaces."""

    return _NOT_NEWLINE_RE.sub(" ", text)


def _blank_literal(source: str, i: int, out: list[str]) -> int:
    """Blank the comment or literal at `i` (keep a lifetime's quote) and return
    the index after it."""

    pair = source[i : i + 2]
    if pair == "//":
        end = source.find("\n", i)
        end = len(source) if end == -1 else end
        out.append(" " * (end - i))
        return end
    if pair == "/*":
        return _blank_block_comment(source, i, out)
    raw = _raw_string_prefix_len(source, i)
    if raw is not None:
        return _blank_raw_string(source, i, raw, out)
    if source[i] != "'":
        return _blank_quoted_string(source, i, out)
    length = _char_literal_len(source, i)
    if length is None:
        out.append("'")
        return i + 1
    out.append(" " * length)
    return i + length


def _blank_raw_string(source: str, i: int, raw: _RawPrefix, out: list[str]) -> int:
    out.append(" " * raw.prefix_len)
    body_start = i + raw.prefix_len
    closer = '"' + "#" * raw.hashes
    end = source.find(closer, body_start)
    if end == -1:
        out.append(_blank(source[body_start:]))
        return len(source)
    out.append(_blank(source[body_start:end]))
    out.append(" " * len(closer))
    return end + len(closer)


def _blank_quoted_string(source: str, i: int, out: list[str]) -> int:
    n = len(source)
    body_start = i + (1 if source[i] == '"' else 2)
    out.append(" " * (body_start - i))
    end = body_start
    while end < n and source[end] != '"':
        end += 2 if source[end] == "\\" and end + 1 < n else 1
    out.append(_blank(source[body_start:end]))
    if end >= n:
        return end
    out.append(" ")
    return end + 1


def _blank_line_comment(source: str, i: int, out: list[str]) -> int:
    n = len(source)
    while i < n and source[i] != "\n":
        out.append(" ")
        i += 1
    return i


def _blank_block_comment(source: str, i: int, out: list[str]) -> int:
    n = len(source)
    depth = 1
    out.append("  ")
    i += 2
    while i < n and depth > 0:
        pair = source[i : i + 2]
        if pair == "/*":
            depth += 1
            out.append("  ")
            i += 2
        elif pair == "*/":
            depth -= 1
            out.append("  ")
            i += 2
        else:
            out.append(_is_blank(source[i]))
            i += 1
    return i


def _copy_raw_string(source: str, i: int, raw: _RawPrefix, out: list[str]) -> int:
    body_start = i + raw.prefix_len
    closer = '"' + "#" * raw.hashes
    end = source.find(closer, body_start)
    stop = len(source) if end == -1 else end + len(closer)
    out.append(source[i:stop])
    return stop


def _copy_quoted_string(source: str, i: int, out: list[str]) -> int:
    n = len(source)
    start = i
    i += 1 if source[i] == '"' else 2
    while i < n and source[i] != '"':
        i += 2 if source[i] == "\\" and i + 1 < n else 1
    if i < n:
        i += 1
    out.append(source[start:i])
    return i


def _advance_non_comment_literal(source: str, i: int, out: list[str]) -> int | None:
    raw = _raw_string_prefix_len(source, i)
    if raw is not None:
        return _copy_raw_string(source, i, raw, out)
    ch = source[i]
    if ch == '"' or (ch == "b" and i + 1 < len(source) and source[i + 1] == '"'):
        return _copy_quoted_string(source, i, out)
    if ch == "'":
        length = _char_literal_len(source, i)
        if length is not None:
            out.append(source[i : i + length])
            return i + length
    return None


@per_run
def strip_comments(source: str) -> str:
    """Blank Rust `//`/`//!`/`///` and nestable `/* ... */` comments while
    preserving string literals and newlines verbatim."""

    out: list[str] = []
    i = 0
    n = len(source)
    while i < n:
        match = _LITERAL_START_RE.search(source, i)
        if match is None:
            out.append(source[i:])
            break
        start = match.start()
        out.append(source[i:start])
        pair = source[start : start + 2]
        if pair == "//":
            i = _blank_line_comment(source, start, out)
            continue
        if pair == "/*":
            i = _blank_block_comment(source, start, out)
            continue
        next_i = _advance_non_comment_literal(source, start, out)
        if next_i is None:
            out.append(source[start])
            next_i = start + 1
        i = next_i
    return "".join(out)


@dataclass(frozen=True)
class CharRange:
    """Half-open character offset range `[start, end)` inside a source string."""

    start: int
    end: int


_CFG_TEST_RE = re.compile(r"^#\[\s*cfg\s*\((?P<inner>.*)\)\s*\]$")
_NOT_TEST_RE = re.compile(r"\bnot\s*\(\s*test\s*\)")
_WORD_TEST_RE = re.compile(r"\btest\b")


def _is_cfg_test_attr(text: str) -> bool:
    match = _CFG_TEST_RE.match(text)
    if match is None:
        return False
    inner = match.group("inner")
    if _NOT_TEST_RE.search(inner):
        return False
    return _WORD_TEST_RE.search(inner) is not None


def _item_body_brace(code: str, start: int) -> int | None:
    """Starting just after a `#[cfg(test)]` attribute in `code` (already passed
    through `strip_comments_and_strings`), return the index of the `{` that
    opens the annotated item's body, or None for a `;`-terminated item such as
    `#[cfg(test)] mod tests;`."""

    i = start
    n = len(code)
    while i < n:
        ch = code[i]
        if ch == "{":
            return i
        if ch == ";":
            return None
        if ch == "#" and i + 1 < n and code[i + 1] == "[":
            close_attr = _match_bracket(code, i + 1, "[", "]")
            if close_attr is None:
                return None
            i = close_attr + 1
            continue
        i += 1
    return None


@per_run
def cfg_test_ranges(source: str) -> tuple[CharRange, ...]:
    """Return character offset ranges of `#[cfg(test)]` item blocks in Rust
    source, so rules can exempt inline unit-test modules cleanly."""

    code = strip_comments_and_strings(source)
    ranges: list[CharRange] = []
    for span in find_attribute_and_macro_spans(code):
        if not _is_cfg_test_attr(span.text):
            continue
        brace = _item_body_brace(code, span.end)
        if brace is None:
            continue
        close = _match_bracket(code, brace, "{", "}")
        if close is None:
            continue
        ranges.append(CharRange(start=span.start, end=close + 1))
    return tuple(ranges)


@dataclass(frozen=True)
class AttrSpan:
    """One `#[...]` / `#![...]` attribute, `cfg!(...)` macro call, or
    `cfg_select! { ... }` block, found by matching bracket depth rather
    than scanning line by line -- so a form split across source lines,
    e.g. `#[cfg(\n    windows\n)]` or
    `#[cfg_attr(\n    unix,\n    derive(Debug)\n)]`, is returned as ONE
    span. `text` is the span's source with internal whitespace/newlines
    collapsed to single spaces; `line` is the 1-based source line the span
    STARTS on, for reporting."""

    line: int
    text: str
    start: int = 0
    end: int = 0


_ATTR_START_RE = re.compile(r"#!?\[")
_CFG_MACRO_START_RE = re.compile(r"\bcfg!\s*\(")
_CFG_SELECT_START_RE = re.compile(r"\bcfg_select!\s*\{")


def _line_at(code: str, index: int) -> int:
    return code.count("\n", 0, index) + 1


def _normalize_whitespace(text: str) -> str:
    return " ".join(text.split())


@lru_cache
def _bracket_pattern(open_ch: str, close_ch: str) -> re.Pattern[str]:
    return re.compile("|".join((re.escape(open_ch), re.escape(close_ch))))


def _match_bracket(code: str, open_index: int, open_ch: str, close_ch: str) -> int | None:
    """`code[open_index] == open_ch`; return the index of the `close_ch`
    that closes it. Depth is tracked only for `open_ch`/`close_ch`
    themselves -- well-formed Rust code nests each bracket kind (`(`/`)`,
    `[`/`]`, `{`/`}`) independently of the others, so this is enough
    without a full tokenizer, and it is immune to a different bracket kind
    appearing inside (e.g. the `(...)` groups inside a `#[...]`
    attribute)."""

    depth = 0
    for match in _bracket_pattern(open_ch, close_ch).finditer(code, open_index):
        if match.group() == open_ch:
            depth += 1
        else:
            depth -= 1
            if depth == 0:
                return match.start()
    return None


def _iter_bracket_spans(code: str, start_re: re.Pattern[str], open_ch: str, close_ch: str) -> list[AttrSpan]:
    spans: list[AttrSpan] = []
    for m in start_re.finditer(code):
        open_index = m.end() - 1
        if open_index < 0 or code[open_index] != open_ch:
            continue
        close_index = _match_bracket(code, open_index, open_ch, close_ch)
        if close_index is None:
            continue
        raw = code[m.start() : close_index + 1]
        spans.append(
            AttrSpan(
                line=_line_at(code, m.start()),
                text=_normalize_whitespace(raw),
                start=m.start(),
                end=close_index + 1,
            )
        )
    return spans


def find_attribute_and_macro_spans(code: str) -> list[AttrSpan]:
    """Scan *code* -- already passed through `strip_comments_and_strings`
    -- for `#[...]` / `#![...]` attributes, `cfg!(...)` macro calls, and
    `cfg_select! { ... }` blocks, matching nested brackets so a form split
    across lines comes back as one normalized span anchored at its
    opening line. Callers (LAYOUT-001's host-selector scan,
    `cargo_scan.has_cfg_feature`'s RUST-011 `cfg(feature` scan) search
    each span's `.text` instead of scanning raw source lines, so a
    multi-line attribute or macro call is seen whole."""

    spans: list[AttrSpan] = []
    # Each pattern needs its literal; testing for it first is far cheaper.
    if "#" in code:
        spans.extend(_iter_bracket_spans(code, _ATTR_START_RE, "[", "]"))
    if "cfg!" in code:
        spans.extend(_iter_bracket_spans(code, _CFG_MACRO_START_RE, "(", ")"))
    if "cfg_select!" in code:
        spans.extend(_iter_bracket_spans(code, _CFG_SELECT_START_RE, "{", "}"))
    spans.sort(key=lambda s: s.line)
    return spans
