"""Find executable command substitutions without evaluating shell input."""

from __future__ import annotations

from dataclasses import dataclass, field


@dataclass
class _Frame:
    quote: str = ""
    groups: list[bool] = field(default_factory=list)
    parts: list[str] = field(default_factory=list)


def _literal(frame: _Frame, char: str) -> None:
    if char in ("'", '"') and frame.quote in ("", char):
        frame.quote = "" if frame.quote else char
    elif not frame.quote and char == "(":
        # A subshell is a command boundary. Keep array initializers, arithmetic
        # expansions and function syntax intact.
        group = not frame.parts or frame.parts[-1] in " \t;&|"
        frame.groups.append(group)
        if group:
            char = " "
    elif not frame.quote and char == ")" and frame.groups and frame.groups.pop():
        char = " "
    frame.parts.append(char)


def _opens(text: str, index: int) -> bool:
    return text.startswith("$(", index) and not text.startswith("$((", index)


def shell_bodies(text: str) -> list[str]:
    """Each nested $(...) starts a fresh quoting context. Mask it in the parent."""
    if "(" not in text and ")" not in text:
        return [text]
    stack = [_Frame()]
    bodies: list[str] = []
    i = 0
    while i < len(text):
        frame = stack[-1]
        char = text[i]
        if char == "\\" and frame.quote != "'":
            frame.parts.append(text[i : i + 2])
            i += 2
            continue
        if not frame.quote and char == "#" and (i == 0 or text[i - 1].isspace()):
            break
        if frame.quote != "'" and _opens(text, i):
            frame.parts.append("$DYNAMIC")
            stack.append(_Frame())
            i += 2
            continue
        if len(stack) > 1 and not frame.quote and char == ")" and not frame.groups:
            bodies.append("".join(stack.pop().parts))
        else:
            _literal(frame, char)
        i += 1
    return ["".join(stack[0].parts), *bodies]
