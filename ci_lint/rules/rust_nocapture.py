"""RUST-017: `--no-capture` / a single test thread serializes a CI test run.

zackees/ci.yml#79 (evidence: zackees/running-process#1231). `cargo nextest
run --no-capture` implies `--test-threads=1`: a repo that adds it "so
println!s show up" silently turns a parallel suite serial. running-process's
2197 per-test durations summed to 318.5 s against a 318.6 s wall; dropping
the flag took nextest 318.6 s -> 181.8 s. nextest's own
`failure-output = "immediate-final"` already prints a failing or timed-out
test's output, so the flag buys nothing CI needs.

Static signals (run: lines, one level into a referenced ci/*.py script):

- violation: a `cargo nextest run` / `cargo test` invocation carrying
  `--no-capture`/`--nocapture` (before or after `--`), or `--test-threads 1`.
- needs_review: a referenced ci/*.py script that builds a test command and
  holds a `--no-capture`/`--nocapture` string it appends dynamically (the
  running-process shape: an env-var opt-in) -- ci-lint cannot see whether
  the opt-in is on in CI. Also when the argv comes from a
  `*cargo*("test"|"nextest", ...)` helper (running-process's
  `cargo_command`). A script is "referenced" by path (`ci/x.py`) or as a
  module (`python -m ci.x`, `uv run --module ci.x`).

Not a finding (ci.yml#136): `cargo test <name> -- --exact|--ignored
--test-threads=1`, a single named test, where one thread costs nothing.

A same-line `# ci-lint: allow RUST-017 <reason>` (e.g. a Windows-only
serialization with a documented cause) excuses that line.
"""

from __future__ import annotations

import ast
from pathlib import Path

from ci_lint.finding import Finding, Status
from ci_lint.rules.command_scan import Reported, test_command
from ci_lint.rules.soldr_settings import ConsumerScan, SourceKind, consumer_scan
from ci_lint.rules.test_invocations import (
    NEXTEST_JOB_FLAGS,
    CommandSite,
    TestInvocation,
    command_allowed,
    iter_test_invocations,
    job_option,
    referenced_scripts,
    script_calls,
    script_string_constants,
    source_line,
)
from ci_lint.run_cache import parse_module, walk

RULE = "RUST-017"
NOCAPTURE_FLAGS: frozenset[str] = frozenset({"--no-capture", "--nocapture"})

_FIX = (
    "drop the flag from CI; configure nextest's profile instead ('[profile.ci] failure-output = "
    '"immediate-final"\' in .config/nextest.toml, optionally success-output) so failing and '
    "timed-out tests still print their output while the suite stays parallel. Keep --no-capture "
    "as a local debugging opt-in only"
)


_NEXTEST_KIND = "nextest"


def _serializing_flag(args: tuple[str, ...], *, nextest: bool) -> str | None:
    # Nextest emulates both capture switches after --, but thread flags
    # only belong to the runner before that separator.
    tail = False
    for i, arg in enumerate(args):
        if arg in NOCAPTURE_FLAGS:
            return arg
        if nextest and arg == "--":
            tail = True
        if tail:
            continue
        if nextest:
            arg = job_option(arg, nextest=True)
        if nextest and arg in {"-j1", "-j=1"}:
            return arg
        flag, sep, value = arg.partition("=")
        if flag != "--test-threads" and not (nextest and flag in NEXTEST_JOB_FLAGS):
            continue
        if sep and value == "1":
            return arg
        if not sep and args[i + 1 : i + 2] == ("1",):
            return f"{flag} 1"
    return None


# cargo flags that consume the next token, so that token is not a test-name filter.
_CARGO_VALUE_FLAGS: frozenset[str] = frozenset(
    {
        "-p", "--package", "-F", "--features", "--test", "--bin", "--example", "--bench",
        "--target", "--target-dir", "--manifest-path", "--profile", "-j", "--jobs", "--color",
        "--message-format", "--exclude", "--config", "-Z", "--lockfile-path",
    }
)  # fmt: skip
# libtest flags after `--` that consume the next token.
_LIBTEST_VALUE_FLAGS: frozenset[str] = frozenset(
    {"--test-threads", "--skip", "--format", "--color", "--logfile", "-Z", "--shuffle-seed"}
)


def _positionals(tokens: tuple[str, ...], value_flags: frozenset[str]) -> list[str]:
    out: list[str] = []
    skip = False
    for tok in tokens:
        if skip:
            skip = False
            continue
        if tok.startswith("-"):
            skip = tok in value_flags
            continue
        out.append(tok)
    return out


def _selects_single_test(args: tuple[str, ...]) -> bool:
    """ci.yml#136: a test-name filter together with `--exact` or `--ignored`
    after `--` runs one named test, so `--test-threads=1` serializes
    nothing. A bare substring filter, or `--ignored` with no filter, can
    still select many tests and stays a violation."""

    if "--" in args:
        cut = args.index("--")
        before, after = args[:cut], args[cut + 1 :]
    else:
        before, after = args, ()
    has_filter = bool(_positionals(before, _CARGO_VALUE_FLAGS)) or bool(_positionals(after, _LIBTEST_VALUE_FLAGS))
    return has_filter and ("--exact" in after or "--ignored" in after)


def _calls_cargo_test_helper(script: Path) -> bool:
    """A `*cargo_command("test"|"nextest", ...)`-style helper call: the
    script assembles its cargo test argv through a wrapper (running-process's
    `cargo_command("test", *package, ...)` from ci/soldr.py), so no literal
    `cargo` token appears. Only the helper's name and literal first argument
    are trusted; the resulting argv stays dynamic (needs_review)."""

    try:
        tree = parse_module(script.read_text(encoding="utf-8"), filename=str(script))
    except (SyntaxError, UnicodeDecodeError, OSError):
        return False
    for node in walk(tree):
        if not isinstance(node, ast.Call) or not node.args:
            continue
        func = node.func
        name = func.id if isinstance(func, ast.Name) else func.attr if isinstance(func, ast.Attribute) else ""
        first = node.args[0]
        if "cargo" in name.lower() and isinstance(first, ast.Constant) and first.value in ("test", "nextest"):
            return True
    return False


_THREAD_ENV = frozenset({"RUST_TEST_THREADS", "NEXTEST_TEST_THREADS", "SOLDR_NEXTEST_MAX_THREADS"})
_ONE = "1"
_SCRIPT_KINDS = frozenset({SourceKind.SHELL, SourceKind.TOML, SourceKind.DOCKER, SourceKind.PYTHON})


def _script_invocations(scan: ConsumerScan) -> list[TestInvocation]:
    """Supplement the parsed workflow and delegated Python sites with command scripts."""
    sources = {src.path: src.text.splitlines() for src in scan.sources}
    scripts = {src.path for src in scan.sources if SourceKind(src.kind) in _SCRIPT_KINDS}
    out: list[TestInvocation] = []
    commands = [cmd for cmd in scan.commands if cmd.path in scripts]
    for cmd in (*commands, *scan.arrays):
        found = test_command(cmd.tokens)
        if found:
            raw = sources[cmd.path][cmd.line - 1]
            site = CommandSite(cmd.tokens, cmd.path, cmd.line, f"line {cmd.line}", raw)
            out.append(TestInvocation(found.kind, found.args, site))
    return out


def _serial_defaults(scan: ConsumerScan) -> list[Finding]:
    lines = {src.path: src.text.splitlines() for src in scan.sources}
    return [
        Finding(
            rule=RULE,
            path=entry.path,
            line=entry.line,
            message=f"{entry.name}=1 forces serial test execution",
            fix=_FIX,
        )
        for entry in scan.writes
        if entry.name in _THREAD_ENV
        and entry.value.strip() == _ONE
        and not command_allowed(entry.raw, RULE)
        and not command_allowed(lines[entry.path][entry.line - 1], RULE)
    ]


def check_rust_017(repo_root: Path, scan: ConsumerScan | None = None) -> list[Finding]:  # noqa: C901
    scan = scan or consumer_scan(repo_root)
    findings = _serial_defaults(scan)
    seen: set[Reported] = set()
    for inv in iter_test_invocations(repo_root) + _script_invocations(scan):
        flag = _serializing_flag(inv.args, nextest=inv.kind == _NEXTEST_KIND)
        if flag is None or command_allowed(inv.site.raw, RULE):
            continue
        if flag not in NOCAPTURE_FLAGS and inv.kind == "cargo-test" and _selects_single_test(inv.args):
            continue
        if inv.site.line:
            site = Reported(inv.site.path, inv.site.line, flag)
            if site in seen:
                continue
            seen.add(site)
        what = "cargo nextest run" if inv.kind == _NEXTEST_KIND else "cargo test"
        findings.append(
            Finding(
                rule=RULE,
                path=inv.site.path,
                line=inv.site.line,
                message=f"{inv.site.loc}: '{what}' passes {flag}, which forces the test run serial "
                "(one test at a time on a multi-core runner)",
                fix=_FIX,
            )
        )

    flagged_paths = {f.path for f in findings}
    for rel in referenced_scripts(repo_root):
        script = repo_root / rel
        builds_tests = any(test_command(c.tokens) is not None for c in script_calls(script))
        constants = script_string_constants(script)
        if not builds_tests:
            builds_tests = any(v in ("nextest", "test") for v in (c.value for c in constants)) and any(
                v == "cargo" or v.endswith("/cargo") for v in (c.value for c in constants)
            )
        if not builds_tests:
            builds_tests = _calls_cargo_test_helper(script)
        if not builds_tests:
            continue
        if rel in flagged_paths:
            continue  # the literal argv is already a violation above
        for const in constants:
            value, lineno = const.value, const.line
            if value not in NOCAPTURE_FLAGS:
                continue
            if command_allowed(source_line(script, lineno), RULE):
                continue
            findings.append(
                Finding(
                    rule=RULE,
                    path=rel,
                    line=lineno,
                    status=Status.NEEDS_REVIEW,
                    message=f"line {lineno}: this CI script can append '{value}' to its test command; "
                    "cannot statically confirm the opt-in is off in CI",
                    fix="make sure no workflow turns this opt-in on (it serializes the suite); if it is "
                    "a local-debugging switch, say so with a same-line '# ci-lint: allow RUST-017 "
                    "<reason>' comment. " + _FIX,
                )
            )
    return findings
