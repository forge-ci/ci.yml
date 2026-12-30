"""GEN-035 -- ci_lint/rules/env_registry.py (forge-ci/ci.yml#558):
environment-variable keys must come from a declared registry across Rust,
Python, TS/JS, workflow YAML, and shell, with merge-base ratchet and enforce
modes."""

from __future__ import annotations

import io
import json
import re
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from unittest.mock import patch

from ci_lint.cli import main as cli_main
from ci_lint.finding import Status
from ci_lint.precheck import GROUP_LABELS, run_precheck
from ci_lint.proc import run_captured
from ci_lint.py_lexer import strip_comments as strip_py_comments
from ci_lint.rules.env_registry import (
    RULE,
    EnvRegistry,
    EnvRegistryEntry,
    _check_dead_and_docs,
    check_gen_035,
    load_registry,
    parse_registry_text,
    scan_env_registry,
    scan_js,
    scan_python,
    scan_rust,
    scan_shell,
    scan_yaml,
)
from ci_lint.rust_lexer import cfg_test_ranges
from ci_lint.rust_lexer import strip_comments as strip_rust_comments
from ci_lint.schema import EnvConfig, load_ci_toml
from ci_lint.tests.helpers import fixture

_BASE_CI_TOML = """\
schema = 3
profile = "rust-cli"
linter = "forge-ci/ci.yml@0123456789abcdef0123456789abcdef01234567"

[platforms.linux-x64]
target = "x86_64-unknown-linux-gnu"
runs-on = "ubuntu-24.04"
group = "linux"

[suites.unit]
run = "soldr cargo test --locked"
required = true

[flow.pr]
platforms = ["linux-x64"]
suites = ["unit"]

[flow.main]
extends = "pr"

[tags]

[cache]
budget = "1 GB"
write-on = ["main"]
never = ["target"]
retired = []

[cache.family]

[cache.pr]
mode = "none"
families = []
max-per-pr = "0 MB"
budget = "0 MB"
trim = "none"

[local]
runner = "bosn"
lanes = ["fast"]
cache = "none"

[allow]
workflows = { "ci.yml" = ["pull_request", "push"] }
actions = []
tools = ["soldr"]
secrets = []
platform-selector = "cfg"
platform-code = []

[allow.setup-soldr]
only-in = ".github/actions/setup"
require = {}

[publish]
"""


def _write(root: Path, rel: str, content: str) -> Path:
    path = root / rel
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content, encoding="utf-8")
    return path


def _git(repo: Path, *args: str) -> str:
    proc = run_captured(["git", *args], cwd=repo, timeout=30)
    if not proc.ok:
        raise AssertionError(f"git {' '.join(args)} failed ({proc.returncode}): {proc.stderr}")
    return proc.stdout.strip()


def _init_git_repo(repo: Path) -> None:
    _git(repo, "init", "-b", "main")
    _git(repo, "config", "user.email", "test@example.com")
    _git(repo, "config", "user.name", "Test User")


def _commit_all(repo: Path, message: str) -> str:
    _git(repo, "add", "-A")
    _git(repo, "commit", "-m", message)
    return _git(repo, "rev-parse", "HEAD")


class LexerHelpersTest(unittest.TestCase):
    def test_rust_strip_comments_preserves_strings_and_lines(self) -> None:
        src = (
            'let url = "http://example.com"; // comment "SOLDR_FAKE"\n'
            "/* outer /* nested */ still comment\n"
            '   env::var("SOLDR_BLOCK") */\n'
            'let raw = r#"// not a comment"#;\n'
            'let v = std::env::var("SOLDR_REAL");\n'
        )
        cleaned = strip_rust_comments(src)
        self.assertEqual(len(src.splitlines()), len(cleaned.splitlines()))
        self.assertIn('"http://example.com"', cleaned)
        self.assertIn('r#"// not a comment"#', cleaned)
        self.assertIn('"SOLDR_REAL"', cleaned)
        self.assertNotIn("SOLDR_FAKE", cleaned)
        self.assertNotIn("SOLDR_BLOCK", cleaned)

    def test_rust_cfg_test_ranges_bounds_inline_mod_only(self) -> None:
        src = (
            "#[cfg(test)]\nmod external;\n"
            '#[cfg(not(test))]\nfn prod() { std::env::var("SOLDR_PROD"); }\n'
            '#[cfg(test)]\nmod tests {\n    fn t() { std::env::var("SOLDR_TEST"); }\n}\n'
        )
        ranges = cfg_test_ranges(src)
        self.assertEqual(1, len(ranges))
        chunk = src[ranges[0].start : ranges[0].end]
        self.assertIn("SOLDR_TEST", chunk)
        self.assertNotIn("SOLDR_PROD", chunk)

    def test_python_strip_comments_preserves_strings_and_lines(self) -> None:
        src = 'x = "# keep me"  # drop SOLDR_COMMENT\ny = os.getenv("SOLDR_REAL")\n'
        cleaned = strip_py_comments(src)
        self.assertEqual(len(src.splitlines()), len(cleaned.splitlines()))
        self.assertIn('"# keep me"', cleaned)
        self.assertIn('"SOLDR_REAL"', cleaned)
        self.assertNotIn("SOLDR_COMMENT", cleaned)


class EnvSchemaTest(unittest.TestCase):
    def test_absent_env_table_loads_none(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _write(root, "ci.toml", _BASE_CI_TOML)
            loaded = load_ci_toml(root)
            self.assertEqual([], loaded.findings)
            assert loaded.ci is not None
            self.assertIsNone(loaded.ci.env)

    def test_minimal_and_full_env_tables_load(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _write(
                root,
                "ci.toml",
                _BASE_CI_TOML + '\n[env]\nregistry = "docs/env.json"\nprefixes = ["SOLDR_", "ZCCACHE_"]\n',
            )
            loaded = load_ci_toml(root)
            self.assertEqual([], loaded.findings)
            assert loaded.ci is not None and loaded.ci.env is not None
            self.assertEqual("docs/env.json", loaded.ci.env.registry)
            self.assertEqual(("SOLDR_", "ZCCACHE_"), loaded.ci.env.prefixes)
            self.assertEqual("enforce", loaded.ci.env.mode)
            self.assertEqual("origin/main", loaded.ci.env.base_ref)
            self.assertEqual((), loaded.ci.env.rust_registry)
            self.assertEqual((), loaded.ci.env.docs)

            _write(
                root,
                "ci.toml",
                _BASE_CI_TOML
                + '\n[env]\nregistry = "docs/env.json"\nprefixes = ["SOLDR_"]\n'
                + 'mode = "ratchet"\nbase-ref = "origin/release"\n'
                + 'rust-registry = "crates/soldr-core/src/core/env"\n'
                + 'docs = ["docs/ENV.md", "README.md"]\n',
            )
            loaded2 = load_ci_toml(root)
            self.assertEqual([], loaded2.findings)
            assert loaded2.ci is not None and loaded2.ci.env is not None
            self.assertEqual("ratchet", loaded2.ci.env.mode)
            self.assertEqual("origin/release", loaded2.ci.env.base_ref)
            self.assertEqual(("crates/soldr-core/src/core/env",), loaded2.ci.env.rust_registry)
            self.assertEqual(("docs/ENV.md", "README.md"), loaded2.ci.env.docs)

    def test_env_table_rejects_unknown_key_and_bad_values(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _write(
                root,
                "ci.toml",
                _BASE_CI_TOML + '\n[env]\nregistry = ""\nprefixes = []\nmode = "bogus"\nextra_key = 1\n',
            )
            loaded = load_ci_toml(root)
            rules = [f.rule for f in loaded.findings]
            self.assertIn("CT-001", rules)
            self.assertIn("CT-002", rules)


class RegistryLoaderTest(unittest.TestCase):
    def test_accepts_array_and_wrapped_zccache_shapes(self) -> None:
        arr = json.dumps(
            [
                {"name": "SOLDR_CACHE_DIR", "type": "path", "default": None, "owner": "owned", "visibility": "public"},
                {"name": "RUSTUP_TOOLCHAIN", "type": "string", "owner": "foreign", "visibility": "public"},
            ]
        )
        res = parse_registry_text(arr, "docs/env.json")
        self.assertEqual((), res.findings)
        assert res.registry is not None
        self.assertIn("SOLDR_CACHE_DIR", res.registry.by_name)
        self.assertEqual("foreign", res.registry.by_name["RUSTUP_TOOLCHAIN"].owner)

        wrapped = json.dumps(
            {
                "schema_version": 1,
                "keys": [{"name": "ZCCACHE_DISABLE", "kind": "OwnedBoolean", "help": "Disable zccache."}],
            }
        )
        res2 = parse_registry_text(wrapped, "docs/env.json")
        self.assertEqual((), res2.findings)
        assert res2.registry is not None
        entry = res2.registry.by_name["ZCCACHE_DISABLE"]
        self.assertEqual("OwnedBoolean", entry.kind)
        self.assertEqual("owned", entry.owner)
        self.assertEqual("internal", entry.visibility)

    def test_invalid_registry_reports_violations(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            missing = load_registry(Path(tmp), "docs/env.json")
            self.assertIsNone(missing.registry)
            self.assertEqual(1, len(missing.findings))
            self.assertEqual(RULE, missing.findings[0].rule)

        bad_json = parse_registry_text("{not json", "docs/env.json")
        self.assertIsNone(bad_json.registry)
        self.assertEqual(1, len(bad_json.findings))

        dups_and_bad = json.dumps(
            [
                {"name": "SOLDR_A", "owner": "owned", "visibility": "public"},
                {"name": "SOLDR_A", "owner": "owned", "visibility": "public"},
                {"name": "SOLDR_B", "owner": "third_party"},
                {"name": "SOLDR_C", "visibility": "secret"},
            ]
        )
        res = parse_registry_text(dups_and_bad, "docs/env.json")
        self.assertEqual(3, len(res.findings))
        self.assertTrue(all(f.rule == RULE and f.status == Status.VIOLATION for f in res.findings))


class CrossLanguageScannerTest(unittest.TestCase):
    def test_rust_key_positions_comments_and_tests(self) -> None:
        src = (
            "fn run() {\n"
            '    let _ = std::env::var("SOLDR_VAR");\n'
            "    let _ = env::var_os(\n"
            '        "SOLDR_VAR_OS",\n'
            "    );\n"
            '    std::env::set_var("SOLDR_SET", "1");\n'
            '    std::env::remove_var("SOLDR_REM");\n'
            '    cmd.env("SOLDR_CMD", "1").env_remove("SOLDR_CMD_REM");\n'
            '    cmd.envs([("SOLDR_ENVS_A", "1"), ("SOLDR_ENVS_B", "2")]);\n'
            '    let _ = std::ffi::OsStr::new("SOLDR_OSSTR");\n'
            '    // std::env::var("SOLDR_IN_COMMENT")\n'
            '    /* cmd.env("SOLDR_IN_BLOCK", "1"); */\n'
            '    let _ = std::env::var("SOLDR_ALLOWED"); // ci-lint: allow GEN-035 legacy test\n'
            "}\n"
            "#[cfg(test)]\n"
            "mod tests {\n"
            '    fn t() { let _ = std::env::var("SOLDR_IN_TEST"); }\n'
            "}\n"
        )
        refs = scan_rust(src, "crates/app/src/lib.rs")
        keys = {r.key for r in refs}
        self.assertEqual(
            {
                "SOLDR_VAR",
                "SOLDR_VAR_OS",
                "SOLDR_SET",
                "SOLDR_REM",
                "SOLDR_CMD",
                "SOLDR_CMD_REM",
                "SOLDR_ENVS_A",
                "SOLDR_ENVS_B",
                "SOLDR_OSSTR",
                "SOLDR_IN_TEST",
            },
            keys,
        )
        by_key = {r.key: r for r in refs}
        self.assertFalse(by_key["SOLDR_VAR"].in_test)
        self.assertTrue(by_key["SOLDR_IN_TEST"].in_test)

    def test_python_key_positions_docstrings_and_fallback(self) -> None:
        src = (
            '"""Module docstring mentioning os.getenv("SOLDR_DOCSTRING")."""\n'
            "import os\n"
            "from os import environ as E, getenv\n"
            'a = os.environ["SOLDR_SUB"]\n'
            'b = os.environ.get("SOLDR_GET")\n'
            'c = E.pop("SOLDR_POP", None)\n'
            'd = getenv("SOLDR_GETENV")\n'
            'e = "SOLDR_IN" in os.environ\n'
            'run(cmd, env={"SOLDR_DICT": "1"})\n'
            '# os.getenv("SOLDR_COMMENT")\n'
            'ok = os.getenv("SOLDR_ALLOWED")  # ci-lint: allow GEN-035 shim\n'
        )
        keys = {r.key for r in scan_python(src)}
        self.assertEqual({"SOLDR_SUB", "SOLDR_GET", "SOLDR_POP", "SOLDR_GETENV", "SOLDR_IN", "SOLDR_DICT"}, keys)

        broken = 'def f(:\n    x = os.getenv("SOLDR_BROKEN")\n    # os.getenv("SOLDR_COMMENT")\n'
        self.assertEqual(["SOLDR_BROKEN"], [r.key for r in scan_python(broken)])

    def test_js_key_positions_and_comments(self) -> None:
        src = (
            "const a = process.env.SOLDR_DOT;\n"
            'const b = process.env["SOLDR_DQ"];\n'
            "const c = process.env['SOLDR_SQ'];\n"
            "const d = process.env[`SOLDR_TQ`];\n"
            "const { SOLDR_DESTR, OTHER: x } = process.env;\n"
            "// process.env.SOLDR_LINE_COMMENT\n"
            '/* process.env["SOLDR_BLOCK_COMMENT"] */\n'
            "const ok = process.env.SOLDR_ALLOWED; // ci-lint: allow GEN-035 compat\n"
        )
        keys = {r.key for r in scan_js(src)}
        self.assertEqual({"SOLDR_DOT", "SOLDR_DQ", "SOLDR_SQ", "SOLDR_TQ", "SOLDR_DESTR", "OTHER"}, keys)

    def test_yaml_env_blocks_expressions_and_run_steps(self) -> None:
        src = (
            "env:\n"
            '  SOLDR_TOP: "1"\n'
            '  # SOLDR_COMMENTED: "1"\n'
            '  SOLDR_ALLOWED: "1"  # ci-lint: allow GEN-035 intentional\n'
            "jobs:\n"
            "  build:\n"
            "    if: ${{ env.SOLDR_EXPR == '1' }}\n"
            '    env: { SOLDR_INLINE: "yes" }\n'
            "    steps:\n"
            "      - run: export SOLDR_RUN_ONE=1\n"
            "      - run: |\n"
            '          echo "${SOLDR_RUN_BLOCK}"\n'
            '          # echo "$SOLDR_RUN_COMMENT"\n'
            "      - shell: pwsh\n"
            "        run: echo $env:SOLDR_PWSH\n"
        )
        keys = {r.key for r in scan_yaml(src)}
        self.assertEqual(
            {"SOLDR_TOP", "SOLDR_EXPR", "SOLDR_INLINE", "SOLDR_RUN_ONE", "SOLDR_RUN_BLOCK", "SOLDR_PWSH"},
            keys,
        )

    def test_shell_key_positions_quotes_and_comments(self) -> None:
        src = (
            "#!/usr/bin/env bash\n"
            'echo "$SOLDR_BARE" "${SOLDR_BRACED:-fallback}"\n'
            "export SOLDR_EXPORT=1\n"
            "unset SOLDR_UNSET\n"
            "SOLDR_INLINE_ASSIGN=1 soldr test\n"
            "echo '$SOLDR_SINGLE_QUOTED'\n"
            "# export SOLDR_COMMENT=1\n"
            'echo "$SOLDR_ALLOWED"  # ci-lint: allow GEN-035 debug\n'
        )
        keys = {r.key for r in scan_shell(src)}
        self.assertEqual(
            {"SOLDR_BARE", "SOLDR_BRACED", "SOLDR_EXPORT", "SOLDR_UNSET", "SOLDR_INLINE_ASSIGN"},
            keys,
        )


class ReferenceIndexTest(unittest.TestCase):
    def test_whole_corpus_scans_do_not_scale_with_registry_size(self) -> None:
        entries = tuple(EnvRegistryEntry(f"APP_KEY_{n}", visibility="public") for n in range(50))
        registry = EnvRegistry(entries, {entry.name: entry for entry in entries})
        cfg = EnvConfig(registry="keys.json", prefixes=("APP_",), rust_registry=("keys.rs",))
        text = "noise " * 1000
        with (
            patch("ci_lint.rules.env_registry.re.search", wraps=re.search) as search,
            patch("ci_lint.rules.env_registry.re.finditer", wraps=re.finditer) as scans,
        ):
            findings = _check_dead_and_docs(Path("."), [], cfg, registry, [text], [text])
        self.assertEqual(len(findings), 100)
        self.assertLessEqual(sum(call.args[1] == text for call in scans.call_args_list), 3)
        self.assertEqual(sum(call.args[1] == text for call in search.call_args_list), 0)

    def test_boundaries_qualified_symbols_and_visibility(self) -> None:
        entries = (
            EnvRegistryEntry("APP_PUBLIC", visibility="public"),
            EnvRegistryEntry("APP_RAW", symbol="config.raw"),
            EnvRegistryEntry("APP_FAST_MODE"),
            EnvRegistryEntry("APP_USE_CACHE"),
            EnvRegistryEntry("APP_OTHER"),
            EnvRegistryEntry("APP_BARE"),
            EnvRegistryEntry("APP_UNICODE", symbol="Zoë"),
        )
        registry = EnvRegistry(entries, {entry.name: entry for entry in entries})
        cfg = EnvConfig(registry="keys.json", prefixes=("APP_",), rust_registry=("keys.rs",))
        rust = "Env::FastMode, Env::AppUseCache, crate::app_other, Bare, Env::Bareß"
        code = "APP_PUBLIC config.raw αAPP_BARE APP_BARE_ Zoë"
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _write(root, "README.md", "APP_PUBLICπ")
            findings = _check_dead_and_docs(root, ["README.md"], cfg, registry, [rust, code], [rust])
        self.assertEqual(len(findings), 2)
        self.assertIn("public env key `APP_PUBLIC`", findings[0].message)
        self.assertIn("env key `APP_BARE`", findings[1].message)


class Gen035VerdictsTest(unittest.TestCase):
    def _env_cfg(self, *, rust_registry: tuple[str, ...] = (), docs: tuple[str, ...] = ()) -> EnvConfig:
        return EnvConfig(
            registry="docs/env.json",
            prefixes=("SOLDR_", "ZCCACHE_"),
            mode="enforce",
            rust_registry=rust_registry,
            docs=docs,
        )

    def test_unregistered_keys_across_all_languages(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _write(
                root,
                "docs/env.json",
                json.dumps([{"name": "SOLDR_KNOWN", "type": "bool", "owner": "owned", "visibility": "public"}]),
            )
            _write(root, "docs/ENV.md", "# Env\n- `SOLDR_KNOWN`\n")
            _write(
                root,
                "src/lib.rs",
                'fn f() { let _ = std::env::var("SOLDR_BAD_RS"); let _ = std::env::var("SOLDR_KNOWN"); }\n',
            )
            _write(root, "scripts/run.py", 'import os\nx = os.getenv("SOLDR_BAD_PY")\n')
            _write(root, "action/index.ts", "const x = process.env.SOLDR_BAD_TS;\n")
            _write(root, ".github/workflows/ci.yml", 'env:\n  SOLDR_BAD_YAML: "1"\n')
            _write(root, "scripts/helper.sh", "export SOLDR_BAD_SH=1\n")
            _write(root, "scripts/extless", '#!/bin/sh\necho "$SOLDR_BAD_SHEBANG"\n')

            res = scan_env_registry(self._env_cfg(), root)
            violations = [f for f in res.findings if f.status == Status.VIOLATION]
            reviews = [f for f in res.findings if f.status == Status.NEEDS_REVIEW]
            self.assertEqual([], reviews)
            by_path = {f.path: f.message for f in violations}
            self.assertEqual(
                {
                    "src/lib.rs",
                    "scripts/run.py",
                    "action/index.ts",
                    ".github/workflows/ci.yml",
                    "scripts/helper.sh",
                    "scripts/extless",
                },
                set(by_path),
            )
            self.assertIn("SOLDR_BAD_RS", by_path["src/lib.rs"])
            self.assertIn("SOLDR_BAD_PY", by_path["scripts/run.py"])
            self.assertIn("SOLDR_BAD_TS", by_path["action/index.ts"])
            self.assertIn("SOLDR_BAD_YAML", by_path[".github/workflows/ci.yml"])
            self.assertIn("SOLDR_BAD_SH", by_path["scripts/helper.sh"])
            self.assertIn("SOLDR_BAD_SHEBANG", by_path["scripts/extless"])

    def test_rust_registry_crosscheck_exempts_registry_and_tests(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _write(
                root,
                "docs/env.json",
                json.dumps(
                    [
                        {"name": "SOLDR_CACHE_DIR", "type": "path", "owner": "owned", "visibility": "internal"},
                        {"name": "RUSTUP_TOOLCHAIN", "type": "string", "owner": "foreign", "visibility": "internal"},
                    ]
                ),
            )
            _write(
                root,
                "crates/core/src/env.rs",
                "pub enum EnvKey { CacheDir, RustupToolchain }\n"
                'pub fn read() { let _ = std::env::var("SOLDR_CACHE_DIR"); }\n',
            )
            _write(
                root,
                "crates/app/src/main.rs",
                "fn bad() {\n"
                '    let _ = std::env::var("SOLDR_CACHE_DIR");\n'
                '    let _ = std::env::var("RUSTUP_TOOLCHAIN");\n'
                '    let _ = std::ffi::OsStr::new("UTF8");\n'
                "    let _ = EnvKey::CacheDir;\n"
                "}\n"
                "#[cfg(test)]\n"
                "mod tests {\n"
                '    fn ok() { let _ = std::env::var("SOLDR_CACHE_DIR"); }\n'
                "}\n",
            )
            _write(root, "crates/app/tests/integ.rs", 'fn ok() { let _ = std::env::var("SOLDR_CACHE_DIR"); }\n')
            _write(root, "crates/app/src/helper_tests.rs", 'fn ok() { let _ = std::env::var("SOLDR_CACHE_DIR"); }\n')

            res = scan_env_registry(self._env_cfg(rust_registry=("crates/core/src/env.rs",)), root)
            violations = [f for f in res.findings if f.status == Status.VIOLATION]
            self.assertEqual(2, len(violations))
            self.assertTrue(all(f.path == "crates/app/src/main.rs" for f in violations))
            self.assertEqual([2, 3], [f.line for f in violations])

    def test_dead_key_and_undocumented_public_key_are_needs_review(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _write(
                root,
                "docs/env.json",
                json.dumps(
                    [
                        {"name": "SOLDR_LIVE_PUBLIC", "type": "bool", "owner": "owned", "visibility": "public"},
                        {"name": "SOLDR_UNDOC_PUBLIC", "type": "bool", "owner": "owned", "visibility": "public"},
                        {"name": "SOLDR_DEAD_KEY", "type": "string", "owner": "owned", "visibility": "internal"},
                        {"name": "SOLDR_RUST_ENUM", "type": "bool", "owner": "owned", "visibility": "internal"},
                    ]
                ),
            )
            _write(root, "docs/ENV.md", "# Vars\n- `SOLDR_LIVE_PUBLIC`\n- `SOLDR_DEAD_KEY` (stale doc)\n")
            _write(root, "crates/core/src/env.rs", 'const DEAD: &str = "SOLDR_DEAD_KEY";\n')
            _write(
                root,
                "crates/app/src/lib.rs",
                "// SOLDR_DEAD_KEY comment must not count as a reference\nfn f() { let _ = EnvKey::RustEnum; }\n",
            )
            _write(root, "app.py", 'import os\nos.getenv("SOLDR_LIVE_PUBLIC")\nos.getenv("SOLDR_UNDOC_PUBLIC")\n')

            res = scan_env_registry(
                self._env_cfg(rust_registry=("crates/core/src/env.rs",), docs=("docs/ENV.md",)),
                root,
            )
            self.assertEqual([], [f for f in res.findings if f.status == Status.VIOLATION])
            reviews = [f for f in res.findings if f.status == Status.NEEDS_REVIEW]
            messages = [f.message for f in reviews]
            self.assertEqual(2, len(reviews), messages)
            self.assertTrue(any("SOLDR_DEAD_KEY" in m and "no code reference" in m for m in messages))
            self.assertTrue(
                any("SOLDR_UNDOC_PUBLIC" in m and "missing from the repository's env docs" in m for m in messages)
            )

    def test_allow_comment_requires_reason(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _write(root, "docs/env.json", "[]")
            _write(
                root,
                "a.py",
                "import os\n"
                'x = os.getenv("SOLDR_OK")  # ci-lint: allow GEN-035 temporary migration\n'
                'y = os.getenv("SOLDR_NO_REASON")  # ci-lint: allow GEN-035\n',
            )
            res = scan_env_registry(self._env_cfg(), root)
            violations = [f for f in res.findings if f.status == Status.VIOLATION]
            self.assertEqual(1, len(violations))
            self.assertEqual(3, violations[0].line)
            self.assertIn("SOLDR_NO_REASON", violations[0].message)


class Gen035RatchetTest(unittest.TestCase):
    def _make_git_fixture(self, root: Path) -> str:
        _init_git_repo(root)
        _write(
            root,
            "docs/env.json",
            json.dumps([{"name": "SOLDR_GOOD", "type": "bool", "owner": "owned", "visibility": "internal"}]),
        )
        _write(root, "legacy.py", 'import os\na = os.getenv("SOLDR_OLD_1")\nb = os.getenv("SOLDR_OLD_2")\n')
        _write(root, "clean.py", 'import os\nx = os.getenv("SOLDR_GOOD")\n')
        return _commit_all(root, "base commit")

    def test_ratchet_allows_unchanged_and_shrinking_and_flags_growth(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            base_sha = self._make_git_fixture(root)
            cfg = EnvConfig(registry="docs/env.json", prefixes=("SOLDR_",), mode="ratchet", base_ref="main")

            # Unchanged branch: legacy violations ratcheted away.
            res_same = scan_env_registry(cfg, root, base_sha=base_sha)
            self.assertEqual([], [f for f in res_same.findings if f.status == Status.VIOLATION])
            self.assertEqual(2, res_same.suppressed_by_ratchet)

            # Shrinking 2 -> 1: still passes.
            _write(root, "legacy.py", 'import os\na = os.getenv("SOLDR_OLD_1")\n')
            res_shrink = scan_env_registry(cfg, root, base_sha=base_sha)
            self.assertEqual([], [f for f in res_shrink.findings if f.status == Status.VIOLATION])

            # Growing 2 -> 3: only the newly introduced site fails.
            _write(
                root,
                "legacy.py",
                'import os\na = os.getenv("SOLDR_OLD_1")\nb = os.getenv("SOLDR_OLD_2")\nc = os.getenv("SOLDR_NEW")\n',
            )
            res_grow = scan_env_registry(cfg, root, base_sha=base_sha)
            viols = [f for f in res_grow.findings if f.status == Status.VIOLATION]
            self.assertEqual(1, len(viols))
            self.assertEqual("legacy.py", viols[0].path)
            self.assertEqual(4, viols[0].line)
            self.assertIn("SOLDR_NEW", viols[0].message)
            self.assertIn("grew 2 -> 3", viols[0].message)

            # Flipping to enforce flags all 3.
            res_enforce = scan_env_registry(cfg, root, base_sha=base_sha, mode_override="enforce")
            self.assertEqual(3, len([f for f in res_enforce.findings if f.status == Status.VIOLATION]))

    def test_ratchet_flags_new_file_and_tracks_renames_and_registry_deletions(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            base_sha = self._make_git_fixture(root)
            cfg = EnvConfig(registry="docs/env.json", prefixes=("SOLDR_",), mode="ratchet", base_ref="main")

            # New file starts at baseline 0.
            _write(root, "brand_new.py", 'import os\nx = os.getenv("SOLDR_BRAND_NEW")\n')
            res_new = scan_env_registry(cfg, root, base_sha=base_sha)
            viols = [f for f in res_new.findings if f.status == Status.VIOLATION]
            self.assertEqual(1, len(viols))
            self.assertEqual("brand_new.py", viols[0].path)
            (root / "brand_new.py").unlink()

            # Rename legacy.py -> moved.py without adding violations: still suppressed.
            _git(root, "mv", "legacy.py", "moved.py")
            res_mv = scan_env_registry(cfg, root, base_sha=base_sha)
            self.assertEqual([], [f for f in res_mv.findings if f.status == Status.VIOLATION])

            # Deleting SOLDR_GOOD from docs/env.json breaks clean.py (0 -> 1): caught by ratchet!
            _write(root, "docs/env.json", "[]")
            res_del = scan_env_registry(cfg, root, base_sha=base_sha)
            del_viols = [f for f in res_del.findings if f.status == Status.VIOLATION]
            self.assertEqual(1, len(del_viols))
            self.assertEqual("clean.py", del_viols[0].path)
            self.assertIn("SOLDR_GOOD", del_viols[0].message)

    def test_ratchet_unreachable_base_fails_closed_as_needs_review(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _write(root, "docs/env.json", "[]")
            _write(root, "a.py", 'import os\nx = os.getenv("SOLDR_X")\n')
            cfg = EnvConfig(
                registry="docs/env.json", prefixes=("SOLDR_",), mode="ratchet", base_ref="origin/nonexistent"
            )
            res = scan_env_registry(cfg, root)
            reviews = [f for f in res.findings if f.status == Status.NEEDS_REVIEW]
            self.assertEqual(1, len(reviews))
            self.assertIn("could not resolve base commit", reviews[0].message)


class PrecheckAndCliIntegrationTest(unittest.TestCase):
    def test_precheck_runs_gen_035_and_group_label_exists(self) -> None:
        self.assertIn(23, GROUP_LABELS)
        self.assertIn("GEN-035", GROUP_LABELS[23])
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _write(
                root,
                "ci.toml",
                _BASE_CI_TOML + '\n[env]\nregistry = "docs/env.json"\nprefixes = ["SOLDR_"]\n',
            )
            _write(root, "docs/env.json", "[]")
            _write(root, "scripts/check.py", 'import os\nos.getenv("SOLDR_UNDECLARED")\n')
            result = run_precheck(root, local=True)
            gen035 = [f for f in result.findings if f.rule == RULE]
            self.assertEqual(1, len(gen035))
            self.assertEqual(Status.VIOLATION, gen035[0].status)
            self.assertIn("SOLDR_UNDECLARED", gen035[0].message)

    def test_cli_env_registry_subcommand(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _write(
                root,
                "ci.toml",
                _BASE_CI_TOML + '\n[env]\nregistry = "docs/env.json"\nprefixes = ["SOLDR_"]\n',
            )
            _write(root, "docs/env.json", "[]")
            _write(root, "app.py", 'import os\nos.getenv("SOLDR_MISSING")\n')
            buf = io.StringIO()
            with redirect_stdout(buf):
                rc = cli_main(["env-registry", "--repo", str(root), "--json"])
            self.assertEqual(1, rc)
            payload = json.loads(buf.getvalue())
            self.assertEqual(RULE, payload["rule"])
            self.assertEqual(1, len(payload["findings"]))
            self.assertEqual("SOLDR_MISSING", payload["findings"][0]["message"].split("`")[1])


class Gen035FixtureTest(unittest.TestCase):
    def test_green_fixture_has_no_findings(self) -> None:
        repo = fixture("GEN-035", "green")
        loaded = load_ci_toml(repo)
        self.assertEqual([], loaded.findings)
        assert loaded.ci is not None
        self.assertEqual([], check_gen_035(loaded.ci, repo))

    def test_red_fixture_flags_all_five_languages_dead_key_and_missing_doc(self) -> None:
        repo = fixture("GEN-035", "red")
        loaded = load_ci_toml(repo)
        self.assertEqual([], loaded.findings)
        assert loaded.ci is not None
        findings = check_gen_035(loaded.ci, repo)
        violations = [f for f in findings if f.status == Status.VIOLATION]
        reviews = [f for f in findings if f.status == Status.NEEDS_REVIEW]
        self.assertEqual(
            {
                "src/lib.rs",
                "scripts/run.py",
                "action/index.ts",
                ".github/workflows/ci.yml",
                "scripts/check.sh",
            },
            {f.path for f in violations},
        )
        self.assertEqual(2, len(reviews))
        self.assertTrue(any("SOLDR_DEAD_KEY" in f.message and "no code reference" in f.message for f in reviews))
        self.assertTrue(
            any(
                "SOLDR_DEAD_KEY" in f.message and "missing from the repository's env docs" in f.message for f in reviews
            )
        )


if __name__ == "__main__":
    unittest.main()
