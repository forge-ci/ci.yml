"""Tests for RUST-037 (anti-deadlock concurrency guards) and RUST-038 (file-lock convoy ban)."""

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from ci_lint.finding import Status
from ci_lint.rules.rust_concurrency_hygiene import (
    RUST037_RULE,
    RUST038_RULE,
    check_rust_037,
    check_rust_038,
)


def _write(root: Path, rel: str, content: str) -> None:
    path = root / rel
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content, encoding="utf-8")


class Rust037Tests(unittest.TestCase):
    def test_non_rust_repo_is_ignored(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            self.assertEqual([], check_rust_037(Path(tmp)))

    def test_missing_let_underscore_must_use_and_barrier_guard_flags_needs_review(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _write(
                root,
                "Cargo.toml",
                '[workspace]\nmembers = ["crates/a", "crates/b"]\n\n[workspace.lints.clippy]\n',
            )
            _write(root, "crates/a/Cargo.toml", '[package]\nname = "a"\nversion = "0.1.0"\n')
            _write(
                root,
                "crates/b/Cargo.toml",
                '[package]\nname = "b"\nversion = "0.1.0"\n\n[lints.clippy]\nlet_underscore_must_use = "allow"\n',
            )
            findings = check_rust_037(root)
            self.assertTrue(all(f.rule == RUST037_RULE for f in findings))
            self.assertTrue(all(f.status == Status.NEEDS_REVIEW for f in findings))
            messages = "\n".join(f.message for f in findings)
            self.assertIn("let_underscore_must_use", messages)
            self.assertIn("Barrier", messages)

    def test_clippy_disallowed_types_and_methods_satisfy_rust_037(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _write(
                root,
                "Cargo.toml",
                "[workspace]\n"
                'members = ["crates/a"]\n\n'
                "[workspace.dependencies]\n"
                'rayon = "1"\n\n'
                "[workspace.lints.clippy]\n"
                'let_underscore_must_use = "deny"\n'
                'disallowed_types = "deny"\n'
                'disallowed_methods = "deny"\n',
            )
            _write(
                root,
                "crates/a/Cargo.toml",
                '[package]\nname = "a"\nversion = "0.1.0"\n\n[dependencies]\nrayon = { workspace = true }\n\n[lints]\nworkspace = true\n',
            )
            _write(
                root,
                "clippy.toml",
                "disallowed-types = [\n"
                '  { path = "std::sync::Barrier", reason = "use monotonic join/latch (RUST-037)" },\n'
                '  { path = "tokio::sync::Barrier", reason = "use monotonic join/latch (RUST-037)" },\n'
                "]\n"
                "disallowed-methods = [\n"
                '  { path = "rayon::ThreadPool::spawn", reason = "use scoped threads or par_iter (RUST-037)" },\n'
                '  { path = "rayon::spawn", reason = "use scoped threads or par_iter (RUST-037)" },\n'
                "]\n",
            )
            self.assertEqual([], check_rust_037(root))

    def test_rayon_without_spawn_guard_flags_needs_review(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _write(
                root,
                "Cargo.toml",
                "[workspace]\n"
                'members = ["crates/a"]\n\n'
                "[workspace.dependencies]\n"
                'rayon = "1"\n\n'
                "[workspace.lints.clippy]\n"
                'let_underscore_must_use = "deny"\n'
                'disallowed_types = "deny"\n',
            )
            _write(
                root,
                "crates/a/Cargo.toml",
                '[package]\nname = "a"\nversion = "0.1.0"\n\n[lints]\nworkspace = true\n',
            )
            _write(
                root,
                "clippy.toml",
                "disallowed-types = [\n"
                '  { path = "std::sync::Barrier", reason = "no prod barrier" },\n'
                '  { path = "tokio::sync::Barrier", reason = "no prod barrier" },\n'
                "]\n",
            )
            findings = check_rust_037(root)
            self.assertEqual(1, len(findings))
            self.assertEqual(RUST037_RULE, findings[0].rule)
            self.assertIn("rayon::ThreadPool::spawn", findings[0].message)

    def test_kernal_api_dylint_library_satisfies_barrier_and_rayon_guards(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _write(
                root,
                "Cargo.toml",
                "[workspace]\n"
                'members = ["crates/a"]\n\n'
                "[workspace.dependencies]\n"
                'rayon = "1"\n\n'
                "[workspace.metadata.dylint]\n"
                'libraries = [{ git = "https://github.com/forge-ci/kernal-api", pattern = "dylints/*" }]\n\n'
                "[workspace.lints.clippy]\n"
                'let_underscore_must_use = "deny"\n',
            )
            _write(
                root,
                "crates/a/Cargo.toml",
                '[package]\nname = "a"\nversion = "0.1.0"\n\n[lints]\nworkspace = true\n',
            )
            self.assertEqual([], check_rust_037(root))

    def test_workspace_dylint_satisfies_all_rust_037_clauses(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _write(
                root,
                "Cargo.toml",
                '[workspace]\nmembers = ["crates/a"]\n\n[workspace.dependencies]\nrayon = "1"\n',
            )
            _write(root, "crates/a/Cargo.toml", '[package]\nname = "a"\nversion = "0.1.0"\n')
            _write(
                root,
                "dylints/concurrency/src/lib.rs",
                'pub const L1: &str = "ban_production_barrier";\n'
                'pub const L2: &str = "ban_blocking_in_rayon";\n'
                'pub const L3: &str = "ban_discarded_wait_result";\n',
            )
            self.assertEqual([], check_rust_037(root))


class Rust038Tests(unittest.TestCase):
    def test_repo_without_file_lock_crates_passes(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _write(root, "Cargo.toml", '[package]\nname = "a"\nversion = "0.1.0"\n')
            self.assertEqual([], check_rust_038(root))

    def test_fs2_without_lock_guard_flags_needs_review(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _write(
                root,
                "Cargo.toml",
                '[workspace]\nmembers = ["crates/a"]\n\n[workspace.dependencies]\nfs2 = "0.4"\n',
            )
            _write(
                root,
                "crates/a/Cargo.toml",
                '[package]\nname = "a"\nversion = "0.1.0"\n\n[dependencies]\nfs2 = { workspace = true }\n',
            )
            findings = check_rust_038(root)
            self.assertEqual(1, len(findings))
            self.assertEqual(RUST038_RULE, findings[0].rule)
            self.assertEqual(Status.NEEDS_REVIEW, findings[0].status)
            self.assertIn("fs2::FileExt::lock_exclusive", findings[0].message)

    def test_fs2_with_dylint_or_clippy_disallowed_methods_passes(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _write(
                root,
                "Cargo.toml",
                "[workspace]\n"
                'members = ["crates/a"]\n\n'
                "[workspace.dependencies]\n"
                'fs2 = "0.4"\n\n'
                "[workspace.lints.clippy]\n"
                'disallowed_methods = "deny"\n',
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
                '  { path = "std::fs::File::lock", reason = "use non-blocking try_lock or FIFO lock (RUST-038)" },\n'
                '  { path = "fs2::FileExt::lock_exclusive", reason = "use non-blocking try_lock or FIFO lock (RUST-038)" },\n'
                "]\n",
            )
            self.assertEqual([], check_rust_038(root))

    def test_fs4_without_guard_flags_needs_review_and_dylint_satisfies(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _write(
                root,
                "Cargo.toml",
                '[package]\nname = "a"\nversion = "0.1.0"\n\n[dependencies]\nfs4 = "0.13"\n',
            )
            findings = check_rust_038(root)
            self.assertEqual(1, len(findings))
            self.assertIn("fs4::fs_std::FileExt::lock_exclusive", findings[0].message)
            _write(
                root,
                "dylints/file_lock/src/lib.rs",
                'pub const LINT: &str = "ban_blocking_exclusive_file_lock";\n',
            )
            self.assertEqual([], check_rust_038(root))


if __name__ == "__main__":
    unittest.main()
