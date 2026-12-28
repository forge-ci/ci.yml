"""Guardrails for typed environment access, canonical bool parsing, and docs/env.json parity."""

from __future__ import annotations

import ast
import json
import unittest
from pathlib import Path

from ci_lint import _env
from ci_lint._env import EnvKey

ROOT = Path(__file__).resolve().parents[2]
_RAW_ENV_ATTRS = frozenset({"environ", "environb", "getenv", "getenvb", "putenv", "unsetenv"})

# Migrated env hotspot modules that must never regress to raw os.environ/os.getenv access.
_MIGRATED_MODULES: tuple[str, ...] = (
    "ci_lint/cli.py",
    "ci_lint/local_gate_cli.py",
    "ci_lint/attest_cli.py",
    "ci_lint/reuse_cli.py",
    "actions/pool-select/select_pool.py",
    "actions/app-signing-macos/sign_notarize.py",
)


class EnvHygieneTest(unittest.TestCase):
    def test_migrated_hotspots_have_zero_raw_env_calls(self) -> None:
        offenders: list[str] = []
        for rel in _MIGRATED_MODULES:
            path = ROOT / rel
            tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
            for node in ast.walk(tree):
                if (
                    isinstance(node, ast.Attribute)
                    and isinstance(node.value, ast.Name)
                    and node.value.id == "os"
                    and node.attr in _RAW_ENV_ATTRS
                ):
                    offenders.append(f"{rel}:{node.lineno}: os.{node.attr}")
                if isinstance(node, ast.ImportFrom) and node.module == "os":
                    for alias in node.names:
                        if alias.name in _RAW_ENV_ATTRS:
                            offenders.append(f"{rel}:{node.lineno}: from os import {alias.name}")
        self.assertEqual(offenders, [], f"raw env access in migrated hotspots: {offenders}")

    def test_docs_env_json_matches_env_key_enum(self) -> None:
        raw: object = json.loads((ROOT / "docs" / "env.json").read_text(encoding="utf-8"))
        self.assertIsInstance(raw, list)
        assert isinstance(raw, list)
        json_names: set[str] = set()
        for entry in raw:
            self.assertIsInstance(entry, dict)
            assert isinstance(entry, dict)
            name = entry.get("name")
            self.assertIsInstance(name, str)
            assert isinstance(name, str)
            json_names.add(name)
        enum_names = {key.value for key in EnvKey}
        self.assertEqual(json_names, enum_names)

    def test_parse_bool_canonical_values(self) -> None:
        for truthy in ("1", "true", "TRUE", "yes", "on", " True "):
            self.assertTrue(_env.parse_bool(truthy))
        for falsy in ("0", "false", "FALSE", "no", "off", "", None, "invalid"):
            self.assertFalse(_env.parse_bool(falsy))
        self.assertTrue(_env.parse_bool(None, default=True))
        self.assertTrue(_env.parse_bool("", default=True))
        self.assertFalse(_env.parse_bool("false", default=True))


if __name__ == "__main__":
    unittest.main()
