"""Tests for CSafeLoader, mtime/size YAML parse cache, and pre-indexed comments."""

from __future__ import annotations

import os
import sys
import tempfile
import unittest
from pathlib import Path
from typing import Any
from unittest import mock

from ci_lint.rules.test_invocations import _trailing_comment, raw_lines_of, with_yaml_comment
from ci_lint.yaml_io import LoadStatus, clear_yaml_cache, load_yaml_file


class YamlIoCacheTest(unittest.TestCase):
    def setUp(self) -> None:
        clear_yaml_cache()

    def test_uses_csafeloader_when_available_and_caches_by_mtime_size(self) -> None:
        import yaml  # type: ignore[import-untyped]

        with tempfile.TemporaryDirectory() as tmp:
            wf = Path(tmp) / "ci.yml"
            wf.write_text("name: CI\njobs:\n  build:\n    runs-on: ubuntu-latest\n", encoding="utf-8")

            calls: list[object] = []
            real_load = yaml.load

            def spy_load(stream: str, Loader: Any = None) -> object:  # noqa: N802
                calls.append(Loader)
                return real_load(stream, Loader=Loader)

            with mock.patch.object(yaml, "load", side_effect=spy_load):
                first = load_yaml_file(wf)
                second = load_yaml_file(wf)

            self.assertEqual(LoadStatus.OK, first.status)
            self.assertEqual(first.document, second.document)
            self.assertEqual(1, len(calls))
            expected_loader = getattr(yaml, "CSafeLoader", yaml.SafeLoader)
            self.assertIs(expected_loader, calls[0])

            # Mutating one returned document must never poison cached copies.
            assert isinstance(first.document, dict)
            first.document["mutated"] = True
            third = load_yaml_file(wf)
            assert isinstance(third.document, dict)
            self.assertNotIn("mutated", third.document)

            # Updating the file invalidates the cache via (mtime_ns, size).
            wf.write_text("name: Updated\njobs:\n  test:\n    runs-on: ubuntu-latest\n", encoding="utf-8")
            st = wf.stat()
            os.utime(wf, ns=(st.st_atime_ns, st.st_mtime_ns + 1_000_000))
            updated = load_yaml_file(wf)
            assert isinstance(updated.document, dict)
            self.assertEqual("Updated", updated.document["name"])

    def test_falls_back_to_safeloader_without_csafeloader(self) -> None:
        import yaml  # type: ignore[import-untyped]

        with tempfile.TemporaryDirectory() as tmp:
            wf = Path(tmp) / "ci.yml"
            wf.write_text("key: value\n", encoding="utf-8")
            real_load = yaml.load
            loaders: list[object] = []

            def spy_load(stream: str, Loader: Any = None) -> object:  # noqa: N802
                loaders.append(Loader)
                return real_load(stream, Loader=Loader)

            with (
                mock.patch.object(yaml, "CSafeLoader", yaml.SafeLoader, create=True),
                mock.patch.object(yaml, "load", side_effect=spy_load),
            ):
                loaded = load_yaml_file(wf)
            self.assertEqual(LoadStatus.OK, loaded.status)
            self.assertEqual({"key": "value"}, loaded.document)
            self.assertEqual([yaml.SafeLoader], loaders)

    def test_cache_respects_mocked_missing_yaml(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            wf = Path(tmp) / "ci.yml"
            wf.write_text("key: value\n", encoding="utf-8")
            self.assertEqual(LoadStatus.OK, load_yaml_file(wf).status)
            with (
                mock.patch.dict(sys.modules, {"yaml": None}),
                mock.patch("ci_lint.yaml_io.shutil.which", return_value=None),
            ):
                missing = load_yaml_file(wf)
            self.assertEqual(LoadStatus.NEEDS_REVIEW, missing.status)


class IndexedRawLinesCommentTest(unittest.TestCase):
    def test_preindexed_matches_linear_trailing_comment_exactly(self) -> None:
        raw_content = "\n".join(
            [
                "jobs:",
                "  test:",
                "    steps:",
                "      - run: cargo test --features fingerprint-bin  # ci-lint: allow X why",
                "      - run: |",
                "          echo 'a # b'  # ci-lint: allow Y reason",
                "          cargo nextest run\t# tab comment",
                "          # pure comment line",
                "          no-comment-here",
            ]
        )
        with tempfile.TemporaryDirectory() as tmp:
            wf = Path(tmp) / "ci.yml"
            wf.write_text(raw_content + "\n", encoding="utf-8")
            indexed = raw_lines_of(wf)
            plain = list(indexed)

            probes = [
                "",
                "fi",
                "exit 1",
                "cargo test --features fingerprint-bin",
                "echo 'a # b'",
                "echo 'a",
                "cargo nextest run",
                "no-comment-here",
                "  cargo test --features fingerprint-bin  ",
            ]
            for probe in probes:
                expected = with_yaml_comment(probe, plain)
                actual = with_yaml_comment(probe, indexed)
                self.assertEqual(expected, actual, f"mismatch on probe={probe!r}")
                # Also cross-check against direct _trailing_comment scan.
                needle = probe.strip()
                direct = probe
                if needle:
                    for raw in plain:
                        c = _trailing_comment(raw, needle)
                        if c is not None:
                            direct = f"{probe.rstrip()}  {c}"
                            break
                self.assertEqual(direct, actual, f"direct mismatch on probe={probe!r}")


if __name__ == "__main__":
    unittest.main()
