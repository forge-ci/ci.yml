"""One precheck pass does each expensive thing once (machine-independent guard).

Counts operations instead of timing them: a rule that parses a file again
behind `ci_lint.run_cache`'s back, or starts one git process per file, fails
here on any machine.
"""

from __future__ import annotations

import ast
import subprocess
import tempfile
import unittest
from collections import Counter
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any
from unittest import mock

from ci_lint import run_cache
from ci_lint.precheck import run_precheck
from ci_lint.tests.helpers import init_git_repo, requires_yaml_tooling

# A fixed number: it must not grow with the number of files.
MAX_GIT_PROCESSES = 20

_CI_TOML = """\
schema = 3
[repo]
profile = "rust-library"
"""
_WORKFLOW = """\
name: ci
on: [pull_request]
jobs:
  test:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - run: python3 ci/step_{n}.py
"""
_SCRIPT = """\
import os
import subprocess

def main_{n}():
    env = dict(os.environ)
    subprocess.run(["cargo", "test"], env=env, check=True)
    subprocess.run(["soldr", "lint"], timeout=60, check=True)
"""
_RUST = '#[cfg(feature = "f{n}")]\npub fn f{n}() -> &\'static str {{ "windows {n}" }}\n'
_COPIES = 4


def _write_repo(root: Path) -> None:
    files = {"ci.toml": _CI_TOML, "Cargo.toml": '[package]\nname = "x"\nversion = "0.1.0"\n'}
    for n in range(_COPIES):
        files[f".github/workflows/ci_{n}.yml"] = _WORKFLOW.format(n=n)
        files[f"ci/step_{n}.py"] = _SCRIPT.format(n=n)
        files[f"src/m{n}.rs"] = _RUST.format(n=n)
    for rel, text in files.items():
        path = root / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")
    init_git_repo(root)


@dataclass
class _Counts:
    python: Counter[str] = field(default_factory=Counter)
    yaml: Counter[str] = field(default_factory=Counter)
    git: list[str] = field(default_factory=list)


def _counting(counts: _Counts) -> list[Any]:
    """Patches that count parses of the fixture's files and git processes."""

    real_parse, real_popen = ast.parse, subprocess.Popen.__init__

    def parse(source: Any, *args: Any, **kwargs: Any) -> Any:
        if isinstance(source, str) and kwargs.get("mode", "exec") == "exec" and "def main_" in source:
            counts.python[source] += 1
        return real_parse(source, *args, **kwargs)

    def popen(process: Any, argv: Any, *args: Any, **kwargs: Any) -> None:
        if Path(str(argv[0])).name == "git":
            counts.git.append(" ".join(map(str, argv[1:])))
        real_popen(process, argv, *args, **kwargs)

    patches: list[Any] = [
        mock.patch.object(ast, "parse", parse),
        mock.patch.object(subprocess.Popen, "__init__", popen),
    ]
    try:
        import yaml  # pyright: ignore[reportMissingModuleSource]
    except ImportError:
        return patches  # the yq backend: nothing in-process to count
    real_load = yaml.load

    def load(text: Any, *args: Any, **kwargs: Any) -> Any:
        if "ci/step_" in str(text):
            counts.yaml[str(text)] += 1
        return real_load(text, *args, **kwargs)

    return [*patches, mock.patch.object(yaml, "load", load)]


@requires_yaml_tooling
class PrecheckDoesEachThingOnceTests(unittest.TestCase):
    def test_parses_and_git_processes_are_bounded(self) -> None:
        counts = _Counts()
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _write_repo(root)
            for patch in _counting(counts):
                patch.start()
                self.addCleanup(patch.stop)
            run_precheck(root, local=True)

        self.assertEqual(len(counts.python), _COPIES, "the scripts were not scanned")
        self.assertEqual(max(counts.python.values()), 1, "a Python file was parsed more than once")
        self.assertEqual(max(counts.yaml.values(), default=1), 1, "a workflow was parsed more than once")
        self.assertLessEqual(len(counts.git), MAX_GIT_PROCESSES, "\n".join(counts.git))

    def test_nothing_is_kept_after_the_pass(self) -> None:
        with run_cache.run_scope():
            first = run_cache.parse_module("x = 1")
            self.assertIs(first, run_cache.parse_module("x = 1"))
        self.assertIsNot(run_cache.parse_module("x = 1"), run_cache.parse_module("x = 1"))


if __name__ == "__main__":
    unittest.main()
