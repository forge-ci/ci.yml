"""GEN-048 covers CI entrypoints even without ci.toml."""

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from ci_lint.finding import Status
from ci_lint.precheck import run_precheck


class SoldrCacheTests(unittest.TestCase):
    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.repo = Path(tmp.name)

    def write(self, path: str, text: str) -> None:
        file = self.repo / path
        file.parent.mkdir(parents=True, exist_ok=True)
        file.write_text(text, encoding="utf-8")

    def check(self, cmd: str, event: str = "pull_request") -> list[str]:
        self.write(
            ".github/workflows/ci.yml", f"on: {event}\njobs:\n  test:\n    steps:\n      - run: |\n          {cmd}\n"
        )
        result = run_precheck(self.repo, local=True, workflow_only=True)
        errors = [f for f in result.findings if f.rule == "GEN-048"]
        for error in errors:
            self.assertEqual(error.status, Status.VIOLATION)
        return [f.location() for f in errors]

    def test_all_workflows(self) -> None:
        for event in ("pull_request", "merge_group", "workflow_call", "release", "schedule"):
            for cmd in (
                "& $soldrUnderTest --no-cache cargo nextest run",
                'if ZIG_COMMAND=zig "$SOLDR_BIN" --no-cache build; then true; fi',
                "env soldr.exe --no-cache cargo build",
                "soldr build --no-cache",
                "SOLDR_CACHE_ENABLED=0 soldr lint",
            ):
                with self.subTest(event=event, cmd=cmd):
                    self.assertEqual(self.check(cmd, event), [".github/workflows/ci.yml:6"])

    def test_script_chain(self) -> None:
        self.write("tools/run.sh", "bash tools/inner.sh\n")
        self.write("tools/inner.sh", "bash tools/run.sh\nsoldr --no-cache build\n")
        self.assertEqual(self.check("bash tools/run.sh"), ["tools/inner.sh:2"])

    def test_python(self) -> None:
        self.write(
            "ci/run.py",
            """import shutil
binary = shutil.which("soldr")
cmd = [binary, *([] if managed else ["--no-cache"]), "cargo"]
output(binary, "--no-cache", "rustc", "-Vv")
run([str(soldr), "--no-cache", "build"])
""",
        )
        self.assertCountEqual(self.check("python ci/run.py"), ["ci/run.py:3", "ci/run.py:4", "ci/run.py:5"])

    def test_unrelated_commands(self) -> None:
        self.write(
            "ci/run.py",
            """print("soldr --no-cache build")
run(["uv", "pip", "install", "--no-cache", "soldr"])
run(["docker", "build", "--no-cache"])
""",
        )
        for cmd in (
            'echo "soldr --no-cache cargo build"',
            "# soldr --no-cache build",
            "docker build --no-cache .",
            "apk add --no-cache soldr",
            "soldr cargo test -- --no-cache",
            "soldr lint --no-cache-dir",
            'echo "SOLDR_CACHE_ENABLED=0"',
            "python ci/run.py",
        ):
            with self.subTest(cmd=cmd):
                self.assertEqual(self.check(cmd), [])

    def test_typed_soldr_only(self) -> None:
        self.write(
            "ci/run.py",
            """SoldrBuildRequest(no_cache=True)
SoldrCargoRequest(no_cache=not managed)
DockerBuildRequest(no_cache=True)
UvPipInstallRequest(no_cache=True)
SoldrBuildRequest(no_cache=False)
SoldrBuildRequest(no_cache=no_cache)
""",
        )
        self.assertEqual(self.check("python ci/run.py"), ["ci/run.py:1", "ci/run.py:2"])

    def test_env_and_non_commands(self) -> None:
        self.write(
            ".github/workflows/action.yml",
            """on: workflow_call
env:
  SOLDR_CACHE_ENABLED: '0'
jobs:
  test:
    name: soldr --no-cache
    steps:
      - run: echo hello
""",
        )
        self.assertEqual(self.check("echo hello"), [".github/workflows/action.yml:3"])
