"""Compare the optional selftest reader with real Git on disposable repositories."""

from __future__ import annotations

import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from ci_lint import git2_reader
from ci_lint.proc import run_captured


class SelectionTest(unittest.TestCase):
    def test_invalid_request_combinations_fail_before_native_dispatch(self) -> None:
        root = Path("fixture")
        with self.assertRaises(ValueError):
            git2_reader.GitRead(root, git2_reader.Operation.BLOB)
        with self.assertRaises(ValueError):
            git2_reader.GitRead(root, git2_reader.Operation.MESSAGE, path="file")
        with self.assertRaises(ValueError):
            git2_reader.GitRead(root, git2_reader.Operation.MERGE_BASE)
        for path in ("../outside", "/absolute", "a//b", "file\0name", "*.toml"):
            with self.assertRaises(ValueError):
                git2_reader.GitRead(root, git2_reader.Operation.ENTRY, path=path)
        for rev in ("--all", "HEAD~1", "a" * 39, "abc\0"):
            with self.assertRaises(ValueError):
                git2_reader.GitRead(root, git2_reader.Operation.MESSAGE, rev)

    def test_no_interception_outside_a_fixture_session(self) -> None:
        with git2_reader.using(None):
            self.assertIsNone(git2_reader.parse_fixture_read(["git", "rev-parse", "HEAD"], Path.cwd()))

    def test_unbuilt_checkout_needs_no_native_toolchain(self) -> None:
        with tempfile.TemporaryDirectory() as tmp, patch.object(git2_reader, "LIBRARY", Path(tmp) / "missing"):
            self.assertIsNone(git2_reader.select_reader(git2_reader.GitBackend.AUTO))
            with self.assertRaises(RuntimeError):
                git2_reader.select_reader(git2_reader.GitBackend.GIT2)

    def test_explicit_cli_never_loads_extension(self) -> None:
        self.assertIsNone(git2_reader.select_reader(git2_reader.GitBackend.CLI))


@unittest.skipUnless(git2_reader.LIBRARY.is_file(), "optional git2 reader not built")
class Git2ParityTest(unittest.TestCase):
    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.reader = git2_reader.current_reader()
        if self.reader is None:
            self.skipTest("git2 reader unavailable for this interpreter")
        self.git("init", "-q", "-b", "main")
        self.git("config", "user.name", "Test")
        self.git("config", "user.email", "test@example.com")
        (self.root / "config").mkdir()
        (self.root / "config/gate.toml").write_bytes(b"first\r\nsecond\n")
        self.git("add", "-A")
        self.git("commit", "-q", "-m", "first", "-m", "trailer: hello")

    def git(self, *args: str) -> str:
        with git2_reader.using(None):
            result = run_captured(["git", *args], cwd=self.root, timeout=15)
        self.assertTrue(result.ok, result.stderr)
        return result.stdout

    def read_fixture(self, args: list[str]) -> str | None:
        assert self.reader is not None
        try:
            request = git2_reader.parse_operation(self.root, args)
        except ValueError:
            return None
        return self.reader(request) if request else None

    def test_raw_reads_match_git_and_head_is_not_stale(self) -> None:
        assert self.reader is not None
        first = self.git("rev-parse", "HEAD").strip()
        for version in ("first", "second"):
            if version == "second":
                (self.root / "config/gate.toml").write_text("new value")
                self.git("commit", "-qam", version)
            for rev in ("HEAD", first):
                for argv in (
                    ["rev-parse", rev],
                    ["rev-parse", rev + "^{tree}"],
                    ["log", "-1", "--format=%B", rev],
                    ["log", "-1", "--format=%P", rev],
                    ["show", rev + ":config/gate.toml"],
                    ["ls-tree", rev, "--", "config/gate.toml"],
                    ["ls-tree", rev, "--", "missing"],
                ):
                    with self.subTest(argv=argv, version=version):
                        self.assertEqual(self.read_fixture(argv), self.git(*argv))

    def test_tree_modes_and_merge_base_match_git(self) -> None:
        assert self.reader is not None
        first = self.git("rev-parse", "HEAD").strip()
        (self.root / "readme").write_text("more")
        self.git("add", "readme")
        self.git("commit", "-qm", "second")
        tree = self.git("rev-parse", "HEAD^{tree}").strip()
        for argv in (
            ["rev-parse", "--git-dir"],
            ["rev-parse", "--git-common-dir"],
            ["ls-tree", "-r", "-z", "--full-tree", tree],
            ["ls-tree", "-r", "-z", "HEAD"],
            ["ls-tree", "-r", "--name-only", "HEAD"],
            ["merge-base", first, "HEAD"],
        ):
            with self.subTest(argv=argv):
                self.assertEqual(self.read_fixture(argv), self.git(*argv))

    def test_fallback_and_scope(self) -> None:
        assert self.reader is not None
        for argv in (["commit", "-m", "x"], ["show", "HEAD:missing"], ["ls-tree", "HEAD", "--", "*"], ["status"]):
            self.assertIsNone(self.read_fixture(argv))
        cmd = ["git", "-C", str(self.root), "rev-parse", "HEAD"]
        before = git2_reader.read_count()
        with git2_reader.using(self.reader) as nested:
            assert nested is not None
            self.assertTrue(run_captured(cmd).ok)  # Not this nested session's fixture.
            self.assertEqual(nested.reads, 0)
        self.assertEqual(git2_reader.read_count(), before)
        with patch.dict(os.environ, {"GIT_ICASE_PATHSPECS": "1"}):
            self.assertTrue(run_captured(cmd).ok)
        self.assertTrue(run_captured(cmd, env=dict(os.environ)).ok)
        self.assertTrue(run_captured(cmd, timeout=15).ok)
        self.assertTrue(run_captured(["git", "status"], cwd=self.root).ok)
        self.assertEqual(git2_reader.read_count(), before)
        with patch.dict(os.environ, {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}, clear=True):
            self.assertEqual(run_captured(cmd).stdout, self.git("rev-parse", "HEAD"))
        self.assertEqual(git2_reader.read_count(), before + 1)
