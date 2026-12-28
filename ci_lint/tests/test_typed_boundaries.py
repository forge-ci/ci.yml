"""Regression gate for the checker's own Python. No network or native tools."""

from __future__ import annotations

import unittest
from pathlib import Path

from ci_lint.typed_boundaries import Rule, check_tree, scan_source

ROOT = Path(__file__).resolve().parents[2]


class TypedBoundaryTests(unittest.TestCase):
    def rules(self, code: str) -> list[Rule]:
        return [hit.rule for hit in scan_source("ci_lint/example.py", code)]

    def test_closed_domains_are_enums(self) -> None:
        self.assertIn(Rule.TAG, self.rules('if options.backend == "git2": pass'))
        self.assertIn(Rule.TAG, self.rules('if mode in ("auto", "cli"): pass'))
        self.assertIn(Rule.FIELD, self.rules("@dataclass\nclass Options:\n    git_backend: str | None"))
        self.assertIn(Rule.FIELD, self.rules("def run(mode: str): pass"))
        self.assertIn(Rule.ENUM_ESCAPE, self.rules("if value == Mode.FAST.value: pass"))
        self.assertIn(Rule.LITERAL, self.rules('Mode = Literal["auto", "cli"]'))
        self.assertIn(Rule.STRING_ENUM, self.rules("class Mode(str, Enum): pass"))
        self.assertIn(Rule.STRING_ENUM, self.rules("class Mode(enum.StrEnum): pass"))
        self.assertFalse(self.rules('class Mode(Enum): FAST = "fast"\nif mode is Mode.FAST: pass'))
        self.assertFalse(self.rules("def parse_mode(raw: str): return Mode(raw)"))

    def test_dictionary_records_not_indexes_or_wire_payloads(self) -> None:
        self.assertIn(Rule.RECORD, self.rules('def read(): return {"url": path, "status": status}'))
        self.assertIn(Rule.RECORD, self.rules("job = dict(mode=mode, name=name)"))
        self.assertFalse(self.rules("by_id = {r.key: r for r in rows}"))
        self.assertFalse(self.rules('def to_json(r): return {"url": r.url, "status": r.status.value}'))
        self.assertFalse(self.rules('json.dumps({"url": r.url, "status": r.status.value})'))

    def test_raw_launchers_and_argv_are_not_command_interfaces(self) -> None:
        for code in (
            'run_captured(["git", "show", revision])',
            "from ci_lint.proc import run_captured as call\ncall(argv)",
            "from subprocess import Popen as start\nstart(argv)",
            "import subprocess as sp\nsp.run(args)",
            'async def fetch():\n    await asyncio.create_subprocess_exec("gh", "api", route)',
            "os.system(cmd)",
            '_git(repo, "log", rev)',
        ):
            with self.subTest(code=code):
                self.assertIn(Rule.LAUNCH, self.rules(code))
        self.assertIn(Rule.ARGV, self.rules("def execute(argv: list[str]): pass"))
        self.assertIn(Rule.ARGV, self.rules('cmd = ["git", "log", sha]'))
        self.assertFalse(self.rules("async def load(git: Git, request: Read): return await git.read(request)"))
        self.assertFalse(self.rules("def main(argv: list[str]): return parse_args(argv)"))

    def test_do_not_hide_raw_calls_behind_aliases_or_wire_helpers(self) -> None:
        for code in (
            "from subprocess import run as launch\nstart = launch\nstart(argv)",
            "def parse_config(): subprocess.run(argv)",
            "json.dumps(run_captured(argv))",
            'from ci_lint.local_gate import _git as g\ng(repo,"show",ref)',
        ):
            self.assertIn(Rule.LAUNCH, self.rules(code))
        self.assertIn(Rule.ARGV, self.rules("def execute(args: list[str]): pass"))
        self.assertIn(Rule.RECORD, self.rules('def result(): return {"ok": True, "status": "ready"}'))
        self.assertIn(Rule.RECORD, self.rules("def record(): return dict()"))
        self.assertIn(
            Rule.ENUM_ESCAPE, self.rules('class Mode(Enum): READY="ready"\ndef internal(mode: Mode): return mode.value')
        )
        self.assertIn(Rule.TAG, self.rules('def f(state):\n    match state:\n        case "ok": return True'))

    def test_parser_names_do_not_exempt_internal_logic(self) -> None:
        rules = self.rules(
            'def parse_config(mode: str):\n    job: dict[str, str] = {"status": "ready"}\n    return mode == "fast"'
        )
        for rule in (Rule.FIELD, Rule.TAG, Rule.RECORD):
            self.assertIn(rule, rules)
        self.assertIn(Rule.LAUNCH, self.rules("launch: Callable = subprocess.run\nlaunch(argv)"))
        self.assertIn(Rule.ARGV, self.rules("def call(argv: typing.Sequence[str]): pass"))
        self.assertIn(Rule.ARGV, self.rules("from typing import Sequence as Args\ndef call(argv: Args[str]): pass"))
        self.assertIn(Rule.ARGV, self.rules("Words = list[str]\ndef call(argv: Words): pass"))

    def test_imported_enum_access(self) -> None:
        hits = scan_source(
            "ci_lint/x.py",
            "from ci_lint.git2_reader import GitBackend as B\ndef f(b: B | None): return b.value",
            enum_types=frozenset({"ci_lint.git2_reader.GitBackend"}),
        )
        self.assertEqual([h.rule for h in hits], [Rule.ENUM_ESCAPE])

    def test_allowances_do_not_move_between_commands_or_multiply(self) -> None:
        import tempfile

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            tests = root / "ci_lint/tests"
            tests.mkdir(parents=True)
            rel = "ci_lint/client.py"
            old = 'run_captured(["git", "status"])\n'
            baseline = tests / "typed_boundaries_baseline.txt"
            baseline.write_text("".join(h.key() + "\n" for h in scan_source(rel, old)))
            (root / rel).write_text("\n" + old)
            self.assertEqual(check_tree(root), [])
            (root / rel).write_text(old + old)
            self.assertTrue(any("CMD001" in s for s in check_tree(root)))
            (root / rel).write_text('run_captured(["git", "log"])\n')
            errors = check_tree(root)
            self.assertTrue(any("CMD001" in s for s in errors))
            self.assertTrue(any("stale" in s for s in errors))

    def test_no_new_debt_or_stale_entries(self) -> None:
        failures = check_tree(ROOT)
        self.assertFalse(failures, "\n".join(failures[:40]))
