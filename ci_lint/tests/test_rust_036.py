"""Tests for RUST-036: clippy::create_dir and SQLite cold-open boundary."""

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from ci_lint.finding import Status
from ci_lint.rules.rust_fs_sqlite_hygiene import RUST036_RULE, check_rust_036


def _write(root: Path, rel: str, content: str) -> None:
    path = root / rel
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content, encoding="utf-8")


class Rust036Tests(unittest.TestCase):
    def test_non_rust_repo_is_ignored(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            self.assertEqual([], check_rust_036(Path(tmp)))

    def test_workspace_with_create_dir_deny_and_no_rusqlite_passes(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _write(
                root,
                "Cargo.toml",
                '[workspace]\nmembers = ["crates/a"]\n\n[workspace.lints.clippy]\ncreate_dir = "deny"\n',
            )
            _write(
                root,
                "crates/a/Cargo.toml",
                '[package]\nname = "a"\nversion = "0.1.0"\n\n[lints]\nworkspace = true\n',
            )
            self.assertEqual([], check_rust_036(root))

    def test_missing_create_dir_and_missing_member_inheritance_flag_needs_review(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _write(
                root,
                "Cargo.toml",
                '[workspace]\nmembers = ["crates/a", "crates/b"]\n\n[workspace.lints.clippy]\n',
            )
            _write(
                root,
                "crates/a/Cargo.toml",
                '[package]\nname = "a"\nversion = "0.1.0"\n',
            )
            _write(
                root,
                "crates/b/Cargo.toml",
                '[package]\nname = "b"\nversion = "0.1.0"\n\n[lints.clippy]\ncreate_dir = "allow"\n',
            )
            findings = check_rust_036(root)
            self.assertEqual(3, len(findings))
            self.assertTrue(all(f.rule == RUST036_RULE for f in findings))
            self.assertTrue(all(f.status == Status.NEEDS_REVIEW for f in findings))

    def test_rusqlite_without_guard_flags_needs_review(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _write(
                root,
                "Cargo.toml",
                '[workspace]\nmembers = ["crates/a"]\n\n[workspace.dependencies]\nrusqlite = "0.41"\n\n[workspace.lints.clippy]\ncreate_dir = "deny"\n',
            )
            _write(
                root,
                "crates/a/Cargo.toml",
                '[package]\nname = "a"\nversion = "0.1.0"\n\n[dependencies]\nrusqlite = { workspace = true }\n\n[lints]\nworkspace = true\n',
            )
            findings = check_rust_036(root)
            self.assertEqual(1, len(findings))
            self.assertEqual(RUST036_RULE, findings[0].rule)
            self.assertEqual(Status.NEEDS_REVIEW, findings[0].status)
            self.assertIn("rusqlite::Connection::open", findings[0].message)

    def test_rusqlite_with_clippy_disallowed_methods_passes(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _write(
                root,
                "Cargo.toml",
                '[workspace]\nmembers = ["crates/a"]\n\n[workspace.dependencies]\nrusqlite = "0.41"\n\n[workspace.lints.clippy]\ncreate_dir = "deny"\ndisallowed_methods = "deny"\n',
            )
            _write(
                root,
                "crates/a/Cargo.toml",
                '[package]\nname = "a"\nversion = "0.1.0"\n\n[lints]\nworkspace = true\n',
            )
            _write(
                root,
                "clippy.toml",
                "disallowed-methods = [\n"
                '  { path = "rusqlite::Connection::open", reason = "use centralized WAL/DDL retry opener" },\n'
                '  { path = "rusqlite::Connection::open_with_flags", reason = "use centralized WAL/DDL retry opener" },\n'
                "]\n",
            )
            self.assertEqual([], check_rust_036(root))

    def test_rusqlite_with_sqlite_dylint_crate_passes(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _write(
                root,
                "Cargo.toml",
                '[workspace]\nmembers = ["crates/a"]\n\n[workspace.dependencies]\nrusqlite = "0.41"\n\n[workspace.lints.clippy]\ncreate_dir = "deny"\n',
            )
            _write(
                root,
                "crates/a/Cargo.toml",
                '[package]\nname = "a"\nversion = "0.1.0"\n\n[lints]\nworkspace = true\n',
            )
            _write(
                root,
                "dylints/ban_raw_sqlite_open/Cargo.toml",
                '[package]\nname = "ban_raw_sqlite_open"\nversion = "0.1.0"\n',
            )
            self.assertEqual([], check_rust_036(root))


if __name__ == "__main__":
    unittest.main()
