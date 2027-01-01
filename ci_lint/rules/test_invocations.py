"""Shared scanner for Rust test invocations (`cargo nextest run`, `cargo test`).

Used by the running-process-derived rules (zackees/ci.yml#79/#81, M2-40):
`RUST-017` (`--no-capture` serializes nextest) and `RUST-015` (a test filter
never limits compilation). Both follow GEN-004's convention: every workflow
/ composite-action `run:` line, plus -- one level deep -- the literal
subprocess argv of any `ci/*.py` script such a line names.

A `run:` block is split into logical lines (a trailing `\\` joins the next
line) before tokenizing, so two commands on separate lines never merge into
one argv. A same-line `# ci-lint: allow <RULE> <reason>` shell/Python
comment excuses that one line for that one rule (the GEN-012 escape hatch);
a repository-level exception goes in ci.toml's `[[exceptions]]` as usual.
"""

from __future__ import annotations

import ast
import functools
import re
import shlex
from collections.abc import Iterator, Sequence
from dataclasses import dataclass
from pathlib import Path
from types import MappingProxyType

from ci_lint.gha_ast import composite_steps, extract_inline_comment, parse_workflow_ast
from ci_lint.rules.shell_substitutions import shell_bodies
from ci_lint.rules.tools import CI_SCRIPT_RE, ENV_ASSIGN_RE, SUBPROCESS_METHODS
from ci_lint.run_cache import parse_module, walk
from ci_lint.workflow_scan import (
    as_dict,
    as_list,
    jobs_of,
    load_composite_actions,
    load_workflows,
    steps_of,
)
from ci_lint.yaml_io import LoadStatus


@dataclass(frozen=True)
class CommandSite:
    """One tokenized command and where it came from."""

    tokens: tuple[str, ...]
    path: str  # repo-relative file the command text lives in
    line: int | None  # 1-based, known for ci/*.py sites only
    loc: str  # human-readable location (jobs.<id>.steps[i] / line N)
    raw: str  # the logical source line, comment included


@dataclass(frozen=True)
class ShellCommand:
    """One command of a shell line: its leading env assignments and tokens."""

    env: MappingProxyType[str, str]  # read-only: the record is frozen
    tokens: list[str]


@dataclass(frozen=True)
class TestCommand:
    """`find_test_invocation`'s match: the runner kind and its arguments."""

    kind: str  # "nextest" or "cargo-test"
    args: tuple[str, ...]


@dataclass(frozen=True)
class StringConstant:
    value: str
    line: int


@dataclass(frozen=True)
class RunLine:
    line: str  # the logical run: line
    path: str
    loc: str


@dataclass(frozen=True)
class TestInvocation:
    """A `cargo nextest run` / `cargo test` found inside a command."""

    kind: str  # "nextest" or "cargo-test"
    args: tuple[str, ...]  # everything after the subcommand
    site: CommandSite


_CARGO_VAR_RE = re.compile(r"^\$\{?CARGO[A-Z_]*\}?$")


def allowed(raw: str, rule: str) -> bool:
    return re.search(rf"ci-lint:\s*allow\s+{re.escape(rule)}\s+\S", raw) is not None


def command_allowed(raw: str, rule: str) -> bool:
    """Shell, Python and YAML allow markers must occur inside a real comment."""
    return allowed(extract_inline_comment(raw), rule)


def _strip_comment(line: str) -> str:
    # A `#` starts a comment only at the start or after whitespace (shell
    # semantics); `${{ ... }}#frag` style text is left alone.
    comment = extract_inline_comment(line)
    return line.removesuffix(comment)


def logical_lines(text: str) -> list[str]:
    from ci_lint.rules.command_scan import shell_lines  # noqa: PLC0415

    return [item.text for item in shell_lines(text)]


_EXPR_RE = re.compile(r"\$\{\{\s*(.*?)\s*\}\}")


def normalize_expr(text: str) -> str:
    """Collapse each `${{ ... }}` Actions expression to one space-free token."""

    return _EXPR_RE.sub(lambda m: "${{" + m.group(1).replace(" ", "") + "}}", text)


@dataclass(frozen=True)
class _CachedShellCommand:
    env: MappingProxyType[str, str]
    tokens: tuple[str, ...]


# Consume redirections before shlex discards quotes and splits >& at the ampersand.
# Match escaped characters and quoted words first so their operators stay literal.
_QUOTED = r"""\\.|'[^']*'|"(?:\\.|[^"\\])*" """
# Mark the producer of a PowerShell pipeline, never other commands on its line.
_OUT_FILE = r"""(?P<pipe>(?<!\|)\|)(?=(?i:\s*Out-File\s+(?:-(?:Append|Force|NoClobber|NoNewline|Encoding\s+\S+)\s+)*
    (?:-(?:FilePath|LiteralPath)\s+)?(?P<quote>"?)\$env:GITHUB_ENV(?P=quote)(?=\s|[;|]|$)))"""
_TEE = rf"""(?P<tee>(?<!\|)\|)(?=\s*(?:/usr/bin/)?tee\s+(?:(?:{_QUOTED}|[^\s"'\\;&|<>])+\s+)*
    (?P<tquote>"?)(?:\$GITHUB_ENV|\$\{{GITHUB_ENV\}})(?P=tquote)(?=\s|[;|>]|$))"""
_REDIRECTION = re.compile(
    rf"""(?:{_QUOTED})|{_OUT_FILE}|{_TEE}|(?P<redirect>(?:(?<![^\s;&|])\d+)?(?:&>>?|[<>]&|<>|>\||>>?|(?P<document><<<|<<-|<<)|<)
        \s*(?P<target>(?:{_QUOTED}|[^\s"'\\;&|<>])+))""",
    re.VERBOSE,
)
ENV_DESTINATION = "\x00GITHUB_ENV"
OTHER_OUTPUT = "\x00OUTPUT"
_ENV_PIPE = "\x00PIPE"
_ENV_PATH = re.compile(r'("?)(?:\$GITHUB_ENV|\$\{GITHUB_ENV\}|\$env:GITHUB_ENV)\1')


_DOCUMENT_TOKEN = re.compile(_REDIRECTION.pattern + r"|(?P<boundary>[;&|]+)", re.VERBOSE)


def command_boundaries(line: str) -> Iterator[int]:
    """Offsets after shell operators, excluding quotes, comments and redirects."""
    for match in _DOCUMENT_TOKEN.finditer(_strip_comment(line)):
        if match["boundary"] or match["tee"] or match["pipe"]:
            yield match.end()


@dataclass(frozen=True)
class Heredoc:
    word: str
    producer: str
    operator: str
    consumer: str = ""


def heredoc_redirects(line: str) -> Iterator[Heredoc]:
    """Resolve input separately for each pipeline, excluding quoted separators."""
    if "<<" not in line:
        return
    text = _strip_comment(line)
    start = 0
    for match in _DOCUMENT_TOKEN.finditer(text):
        if match["boundary"] and match[0] not in {"|", "|&"}:
            if doc := _pipeline_input(text[start : match.start()]):
                yield doc
            start = match.end()
    if doc := _pipeline_input(text[start:]):
        yield doc


def _pipeline_input(line: str) -> Heredoc | None:
    """Return delimiter word, producer and immediate pipe consumer, preserving quotes."""
    start = 0
    word = producer = operator = ""
    for match in _DOCUMENT_TOKEN.finditer(line):
        if match["boundary"]:
            if producer:
                return Heredoc(word, producer, operator, line[start : match.start()])
            if word:
                producer = line[start : match.start()]
            start = match.end()
        elif match["redirect"] and match[0].startswith(("<<", "0<<")):
            word = match["target"]
            operator = match["document"]
        elif word and match["redirect"] and match[0].startswith(("<", "0<")):
            # A later stdin redirect supersedes the document or pipe.
            return Heredoc(word, "", operator)
    if not word:
        return None
    return Heredoc(word, producer, operator, line[start:]) if producer else Heredoc(word, line[start:], operator)


def _redirect_token(match: re.Match[str]) -> str:
    if match["pipe"] or match["tee"]:
        return f" {_ENV_PIPE} |"
    if not match["redirect"]:
        return match[0]
    operator = match["redirect"].removesuffix(match["target"]).strip()
    if operator not in {">", ">>", "1>", "1>>", "&>", "&>>", ">|", "1>|", ">&", "1>&"}:
        return " "
    marker = ENV_DESTINATION if _ENV_PATH.fullmatch(match["target"]) else OTHER_OUTPUT
    return f" {marker} "


def _pipeline_output(tokens: list[str], separator: str) -> None:
    if separator != "|":
        return
    # The pipeline connects stdout before command-local redirects take effect.
    destination = OTHER_OUTPUT
    if tokens and tokens[-1] == _ENV_PIPE:
        tokens.pop()
        destination = ENV_DESTINATION
    tokens.insert(0, destination)


def _command_tokens(tokens: list[str], keep_assignments: bool) -> list[str]:
    """Separate case arms from subshell closers after resolving redirections."""
    destinations = [t for t in tokens if t in (ENV_DESTINATION, OTHER_OUTPUT)]
    if destinations:
        tokens = [t for t in tokens if t not in (ENV_DESTINATION, OTHER_OUTPUT)]
    # A subshell closer can carry redirects but no arguments. Executable
    # words after ')' start the arm, even when preceded by a redirect.
    if len(tokens) > 1 and tokens[0] == ")":
        tokens = tokens[1:]
    if keep_assignments and destinations:
        tokens.append(destinations[-1])
    return tokens


@functools.lru_cache(maxsize=4096)
def _split_commands_with_env_cached(line: str, keep_assignments: bool = False) -> tuple[_CachedShellCommand, ...]:
    text = normalize_expr(_strip_comment(line))
    if ">" in text or "<" in text or "|" in text:
        text = _REDIRECTION.sub(_redirect_token, text)
    lexer = shlex.shlex(text, posix=True, punctuation_chars=";&|")
    lexer.whitespace_split = True
    commands: list[list[str]] = [[]]
    try:
        for tok in lexer:
            if tok and set(tok) <= set(";&|"):
                _pipeline_output(commands[-1], tok)
                commands.append([])
            else:
                commands[-1].append(tok)
    except ValueError:
        return ()
    out: list[_CachedShellCommand] = []
    for tokens in commands:
        tokens = _command_tokens(tokens, keep_assignments)
        env: dict[str, str] = {}
        i = 0
        while not keep_assignments and i < len(tokens) and ENV_ASSIGN_RE.match(tokens[i]):
            key, value = tokens[i].split("=", 1)
            env[key] = value
            i += 1
        if i < len(tokens):
            out.append(_CachedShellCommand(MappingProxyType(env), tuple(tokens[i:])))
    return tuple(out)


def split_commands_with_env(line: str) -> list[ShellCommand]:
    """Tokenize one logical shell line into (leading env assignments,
    command tokens) pairs, splitting on unquoted `;`/`&&`/`||`/`|`/`&` only
    (a quoted nextest filter like `'test(a) | test(b)'` stays one token)."""

    return [ShellCommand(cmd.env, list(cmd.tokens)) for cmd in _split_commands_with_env_cached(line)]


_SHELL_DEFAULT = re.compile(r"""\\.|['"]|\$\{[a-zA-Z_]\w*:?[=-]([a-zA-Z0-9_]+)\}""")


def _literal_defaults(line: str) -> str:
    """Resolve literal shell defaults before shlex loses per-word quoting."""
    if "${" not in line:
        return line
    quote = ""
    parts: list[str] = []
    start = 0
    for match in _SHELL_DEFAULT.finditer(line):
        token = match[0]
        if quote == "'":
            if token.endswith("'"):
                quote = ""
        elif token in ("'", '"') and quote in ("", token):
            quote = "" if quote else token
        elif match[1]:
            parts.extend((line[start : match.start()], match[1]))
            start = match.end()
    return "".join(parts) + line[start:]


def split_with_assignments(line: str, following: str = "") -> list[tuple[str, ...]]:
    """Keep command prefixes and standalone shell assignments for environment rules."""
    # Pass only the pipe destination across a newline. The consumer's commands
    # and comments must keep their own source sites.
    if re.search(r"(?<![|\\])\|\s*$", line) and re.match(_TEE, "|" + _strip_comment(following), re.VERBOSE):
        line = line.rstrip()[:-1] + f" {_ENV_PIPE} |"
    return [cmd.tokens for cmd in _split_commands_with_env_cached(_literal_defaults(line), True)]


def split_commands(line: str) -> list[list[str]]:
    return [cmd.tokens for cmd in split_commands_with_env(line)]


def is_cargo_token(token: str) -> bool:
    base = token.rsplit("/", 1)[-1]
    return base in ("cargo", "cargo.exe") or _CARGO_VAR_RE.match(token) is not None


_NEXTEST_OPTIONS = frozenset(
    {"--color", "--manifest-path", "--config-file", "--user-config-file", "--tool-config-file", "-P", "--profile"}
)
_NEXTEST_RUN = frozenset({"run", "r"})
_CARGO_TEST = frozenset({"test", "t"})
NEXTEST_JOB_FLAGS = frozenset({"-j", "--jobs"})


def job_option(token: str, *, nextest: bool) -> str:
    """Only cluster switches that take no value. -p, -F and -E consume their suffix."""
    switches = "vr" if nextest else "vqrfn"
    return re.sub(rf"^-[{switches}]+(?=j)", "-", token)


def _nextest_run(tokens: tuple[str, ...]) -> TestCommand | None:
    index = 0
    while index < len(tokens) and tokens[index].startswith("-"):
        index += 2 if tokens[index] in _NEXTEST_OPTIONS else 1
    if index < len(tokens) and tokens[index] in _NEXTEST_RUN:
        return TestCommand("nextest", tokens[index + 1 :])
    return None


def find_test_invocation(tokens: tuple[str, ...], *, executable_only: bool = False) -> TestCommand | None:
    """`("nextest", args)` / `("cargo-test", args)` or `None`. Accepts any
    wrapper prefix (`soldr cargo ...`, `rustup run <tc> cargo ...`,
    `"$CARGO_BIN" test`) and a `+toolchain` override."""

    for i, tok in enumerate(tokens[:1] if executable_only else tokens):
        if tok.rsplit("/", 1)[-1] == "cargo-nextest":
            j = i + 1
            if j < len(tokens) and tokens[j] == "nextest":
                j += 1
            return _nextest_run(tokens[j:])
        if not is_cargo_token(tok):
            continue
        j = i + 1
        while j < len(tokens) and tokens[j].startswith("+"):
            j += 1
        if j < len(tokens) and tokens[j] == "nextest":
            return _nextest_run(tokens[j + 1 :])
        if j < len(tokens) and tokens[j] in _CARGO_TEST:
            return TestCommand("cargo-test", tokens[j + 1 :])
    return None


@dataclass(frozen=True)
class ScriptCall:
    tokens: tuple[str, ...]
    line: int
    cwd_literal: str | None  # the call's literal `cwd=` value, if any
    has_cwd: bool  # any `cwd=` keyword at all (literal or not)


@dataclass(frozen=True)
class _FileStatKey:
    path: str
    mtime_ns: int
    size: int


@dataclass(frozen=True)
class _CommentIndex:
    by_body: MappingProxyType[str, str]


_FILE_CACHE_MAX = 512
_SCRIPT_CALLS_CACHE: dict[_FileStatKey, tuple[ScriptCall, ...]] = {}
_SCRIPT_STRINGS_CACHE: dict[_FileStatKey, tuple[StringConstant, ...]] = {}
_RAW_LINES_CACHE: dict[_FileStatKey, "_IndexedRawLines"] = {}


def _stat_key(path: Path) -> _FileStatKey | None:
    try:
        st = path.stat()
    except OSError:
        return None
    return _FileStatKey(str(path.resolve()), st.st_mtime_ns, st.st_size)


def script_calls(path: Path) -> list[ScriptCall]:  # noqa: C901
    """Literal subprocess argv in a Python script (GEN-004's extractor, plus
    the call's `cwd=` keyword)."""

    key = _stat_key(path)
    if key is not None:
        cached = _SCRIPT_CALLS_CACHE.get(key)
        if cached is not None:
            return list(cached)
    try:
        tree = parse_module(path.read_text(encoding="utf-8"), filename=str(path))
    except (SyntaxError, UnicodeDecodeError, OSError):
        return []
    out: list[ScriptCall] = []
    for node in walk(tree):
        if not isinstance(node, ast.Call) or not node.args:
            continue
        func = node.func
        if not (
            isinstance(func, ast.Attribute)
            and isinstance(func.value, ast.Name)
            and func.value.id == "subprocess"
            and func.attr in SUBPROCESS_METHODS
        ):
            continue
        first = node.args[0]
        tokens: list[str] | None = None
        if isinstance(first, (ast.List, ast.Tuple)) and all(
            isinstance(e, ast.Constant) and isinstance(e.value, str) for e in first.elts
        ):
            tokens = [e.value for e in first.elts if isinstance(e, ast.Constant) and isinstance(e.value, str)]
        elif isinstance(first, ast.Constant) and isinstance(first.value, str):
            try:
                tokens = shlex.split(first.value)
            except ValueError:
                tokens = None
        if not tokens:
            continue
        cwd_literal: str | None = None
        has_cwd = False
        for kw in node.keywords:
            if kw.arg == "cwd":
                has_cwd = True
                if isinstance(kw.value, ast.Constant) and isinstance(kw.value.value, str):
                    cwd_literal = kw.value.value
        i = 0
        while i < len(tokens) and ENV_ASSIGN_RE.match(tokens[i]):
            i += 1
        if i < len(tokens):
            out.append(ScriptCall(tuple(tokens[i:]), node.lineno, cwd_literal, has_cwd))
    if key is not None:
        if len(_SCRIPT_CALLS_CACHE) >= _FILE_CACHE_MAX:
            _SCRIPT_CALLS_CACHE.clear()
        _SCRIPT_CALLS_CACHE[key] = tuple(out)
    return out


def script_string_constants(path: Path) -> list[StringConstant]:
    key = _stat_key(path)
    if key is not None:
        cached = _SCRIPT_STRINGS_CACHE.get(key)
        if cached is not None:
            return list(cached)
    try:
        tree = parse_module(path.read_text(encoding="utf-8"), filename=str(path))
    except (SyntaxError, UnicodeDecodeError, OSError):
        return []
    out = [
        StringConstant(n.value, n.lineno)
        for n in walk(tree)
        if isinstance(n, ast.Constant) and isinstance(n.value, str)
    ]
    if key is not None:
        if len(_SCRIPT_STRINGS_CACHE) >= _FILE_CACHE_MAX:
            _SCRIPT_STRINGS_CACHE.clear()
        _SCRIPT_STRINGS_CACHE[key] = tuple(out)
    return out


def source_line(path: Path, line: int) -> str:
    lines = raw_lines_of(path)
    return lines[line - 1] if 0 < line <= len(lines) else ""


class _IndexedRawLines(list[str]):
    """A `list[str]` of raw YAML lines with a lazily built comment index."""

    def __init__(self, lines: Sequence[str]) -> None:
        super().__init__(lines)
        self._comment_index: _CommentIndex | None = None

    def comment_index(self) -> _CommentIndex:
        if self._comment_index is None:
            self._comment_index = _build_comment_index(self)
        return self._comment_index


def _build_comment_index(raw_lines: Sequence[str]) -> _CommentIndex:
    index: dict[str, str] = {}
    for raw in raw_lines:
        if "#" not in raw:
            continue
        body = _YAML_RUN_PREFIX_RE.sub("", raw.strip(), count=1)
        pos = body.find("#")
        while pos != -1:
            if pos > 0 and body[pos - 1].isspace():
                key = body[:pos].rstrip()
                if key and key not in index:
                    index[key] = body[pos:]
            pos = body.find("#", pos + 1)
    return _CommentIndex(MappingProxyType(index))


def raw_lines_of(path: Path) -> list[str]:
    key = _stat_key(path)
    if key is not None:
        cached = _RAW_LINES_CACHE.get(key)
        if cached is not None:
            return cached
    try:
        lines = _IndexedRawLines(path.read_text(encoding="utf-8").splitlines())
    except (UnicodeDecodeError, OSError):
        return []
    if key is not None:
        if len(_RAW_LINES_CACHE) >= _FILE_CACHE_MAX:
            _RAW_LINES_CACHE.clear()
        _RAW_LINES_CACHE[key] = lines
    return lines


def with_yaml_comment(line: str, raw_lines: list[str]) -> str:
    """YAML drops a plain scalar's trailing `# comment`; recover it from the
    raw file line holding this command so a same-line allow marker counts."""

    needle = line.strip()
    if not needle:
        return line
    if isinstance(raw_lines, _IndexedRawLines):
        comment = raw_lines.comment_index().by_body.get(needle)
        return f"{line.rstrip()}  {comment}" if comment is not None else line
    for raw in raw_lines:
        if "#" not in raw:
            continue
        comment = _trailing_comment(raw, needle)
        if comment is not None:
            return f"{line.rstrip()}  {comment}"
    return line


# A raw YAML line's content before the command: an optional `- ` list marker
# and an optional `run:` key (a block scalar's body lines carry neither).
_YAML_RUN_PREFIX_RE = re.compile(r"^(?:-\s+)?(?:run:\s*)?")


def _trailing_comment(raw: str, needle: str) -> str | None:
    """The `# ...` comment of `raw` when `raw` holds exactly the command
    `needle` followed by that comment, else None. A plain substring match is
    wrong: `fi` matches inside `fingerprint-bin`, so a short command on one
    step used to borrow -- and get re-scanned as -- another step's whole
    line (zccache test-action.yml: one `cargo test` line reported 16 extra
    times against steps holding only `fi`/`exit 1`)."""

    body = _YAML_RUN_PREFIX_RE.sub("", raw.strip(), count=1)
    if not body.startswith(needle):
        return None
    rest = body[len(needle) :]
    if not rest or not rest[0].isspace():
        return None
    rest = rest.lstrip()
    return rest if rest.startswith("#") else None


def _run_comments(path: Path, *, composite: bool = False) -> MappingProxyType[str, str]:
    """Index scalar comments by owning step, never by shared command text."""
    lines = raw_lines_of(path)
    if not any("ci-lint:" in line for line in lines):
        return MappingProxyType({})
    text = "\n".join(lines)
    if composite:
        return MappingProxyType(
            {f"runs.steps[{s.index}]": s.run_field.inline_comment for s in composite_steps(text) if s.run_field}
        )
    workflow = parse_workflow_ast(path.name, text).workflow
    if workflow is None:
        return MappingProxyType({})
    return MappingProxyType(
        {
            f"jobs.{job.job_id}.steps[{s.index}]": s.run_field.inline_comment
            for job in workflow.jobs
            for s in job.steps
            if s.run_field
        }
    )


def _step_lines(text: str, path: str, loc: str, comments: MappingProxyType[str, str]) -> list[RunLine]:
    lines = logical_lines(text)
    if len(lines) == 1 and comments.get(loc):
        lines[0] += " " + comments[loc]
    return [RunLine(line, path, loc) for line in lines]


def iter_run_lines(repo_root: Path) -> list[RunLine]:  # noqa: C901
    """(logical_line, path, loc) for every workflow / composite-action run: line."""

    out: list[RunLine] = []
    for wf in load_workflows(repo_root):
        if wf.status != LoadStatus.OK:
            continue
        comments = _run_comments(repo_root / wf.path)
        for job_id, job in jobs_of(as_dict(wf.document)).items():
            for i, step in enumerate(steps_of(job)):
                run_text = step.get("run")
                if isinstance(run_text, str):
                    out.extend(_step_lines(run_text, wf.path, f"jobs.{job_id}.steps[{i}]", comments))
    for act in load_composite_actions(repo_root):
        if act.status != LoadStatus.OK:
            continue
        runs = as_dict(act.document).get("runs")
        comments = _run_comments(repo_root / act.path, composite=True)
        if isinstance(runs, dict):
            for i, step in enumerate(as_list(runs.get("steps"))):
                if isinstance(step, dict) and isinstance(step.get("run"), str):
                    out.extend(_step_lines(str(step["run"]), act.path, f"runs.steps[{i}]", comments))
    return out


def _referenced_scripts_from_runs(repo_root: Path, runs: Sequence[RunLine]) -> list[str]:
    seen: set[str] = set()
    for run in runs:
        for tokens in split_commands(run.line):
            for i, tok in enumerate(tokens):
                if CI_SCRIPT_RE.match(tok) and (repo_root / tok).is_file():
                    seen.add(tok)
                elif tok in ("-m", "--module") and i + 1 < len(tokens):
                    rel = module_script(tokens[i + 1])
                    if rel is not None and (repo_root / rel).is_file():
                        seen.add(rel)
    return sorted(seen)


def referenced_scripts(repo_root: Path) -> list[str]:
    """Repo-relative `ci/*.py` scripts named by any run: line, sorted, unique."""

    return _referenced_scripts_from_runs(repo_root, iter_run_lines(repo_root))


_CI_MODULE_RE = re.compile(r"^ci(?:\.[A-Za-z_][A-Za-z0-9_]*)+$")


def module_script(module: str) -> str | None:
    """`ci.foo.bar` (a `python -m`/`uv run --module` target) -> `ci/foo/bar.py`;
    anything outside the `ci` package -> None (running-process's
    `uv run --no-project --module ci.independent_spawn`)."""

    if not _CI_MODULE_RE.match(module):
        return None
    return module.replace(".", "/") + ".py"


def iter_command_sites(repo_root: Path) -> list[CommandSite]:
    """Every run: line command, plus one level into referenced ci/*.py scripts."""

    from ci_lint.rules.command_scan import inline_shell, resolve_program  # noqa: PLC0415

    out: list[CommandSite] = []
    runs = iter_run_lines(repo_root)
    for run in runs:
        for body in shell_bodies(run.line):
            for tokens in split_commands(body):
                argv = tuple(tokens)
                out.append(CommandSite(argv, run.path, None, run.loc, run.line))
                for inner in inline_shell(resolve_program(argv)):
                    out.append(CommandSite(inner, run.path, None, run.loc, run.line))
    for rel in _referenced_scripts_from_runs(repo_root, runs):
        script = repo_root / rel
        for call in script_calls(script):
            out.append(CommandSite(call.tokens, rel, call.line, f"line {call.line}", source_line(script, call.line)))
    return out


def iter_test_invocations(repo_root: Path) -> list[TestInvocation]:
    from ci_lint.rules.command_scan import test_command  # noqa: PLC0415

    out: list[TestInvocation] = []
    for site in iter_command_sites(repo_root):
        found = test_command(site.tokens)
        if found is not None:
            out.append(TestInvocation(found.kind, found.args, site))
    return out
