"""GEN-039 beyond the basics (forge-ci/soldr#5337): Dylint, helper-hidden
calls, shipped instructions, Rust argvs, covered `extra` tools, and "a new
direct call fails, an existing one does not"."""

from __future__ import annotations

import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from ci_lint.exceptions import UNWAIVABLE_RULES
from ci_lint.finding import Finding, Status
from ci_lint.proc import run_captured
from ci_lint.rules.lint_entrypoint import check_gen_039

ALLOW = "ci-lint: allow GEN-039"


class _Repo(unittest.TestCase):
    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)

    def write(self, rel: str, content: str) -> None:
        path = self.root / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content, encoding="utf-8")

    def hits(self) -> list[str]:
        """`path:line tool` of every finding."""

        found = sorted(check_gen_039(self.root, env={}), key=lambda f: (f.path or "", f.line or 0))
        return [f"{f.location()} {f.message.split('`')[1]}" for f in found]


_DIRECT_FORMS: tuple[tuple[str, str], ...] = (
    ("soldr dylint --all", "soldr dylint"),
    ("soldr clippy --workspace", "soldr clippy"),
    ("soldr cargo clippy --workspace", "soldr cargo clippy"),
    ("soldr cargo dylint --all", "soldr cargo dylint"),
    ("cargo clippy --workspace", "cargo clippy"),
    ("ruff check .", "ruff"),
    ("pyrighter .", "pyrighter"),
)


class EntryPointMatrixTests(_Repo):
    """Each direct form, on each surface a repository runs commands from."""

    def surfaces(self, command: str) -> tuple[tuple[str, str], ...]:
        return (
            (".github/workflows/ci.yml", f"jobs:\n  l:\n    steps:\n      - run: {command}\n"),
            ("ci/lint.sh", f"#!/usr/bin/env bash\n{command}\n"),
            ("ci/lint.py", f"import subprocess\nsubprocess.run({json.dumps(command.split())}, check=True)\n"),
        )

    def test_every_direct_form_says_to_run_soldr_lint_and_why(self) -> None:
        for command, tool in _DIRECT_FORMS:
            for rel, content in self.surfaces(command):
                with self.subTest(command=command, surface=rel), tempfile.TemporaryDirectory() as tmp:
                    self.root = Path(tmp)
                    self.write(rel, content)
                    findings = check_gen_039(self.root, env={})
                    self.assertEqual([tool], [f.message.split("`")[1] for f in findings])
                    self.assertIn("run `soldr lint` instead", findings[0].message)
                    self.assertIn("attestation", findings[0].message)

    def test_a_soldr_binary_named_by_a_variable_is_still_soldr(self) -> None:
        self.write(
            "ci/lint.sh",
            '"$SOLDR" cargo dylint --all\n'
            "${SOLDR_BIN} clippy --workspace\n"
            'env X=1 "$soldr" dylint --all\n'
            '"$SOLDR" lint\n'
            '"$SOLDR" cargo test\n'
            '"$SOLDR_DIR/tool" clippy\n'
            '"$OTHER" clippy\n',
        )
        self.assertEqual(
            ["ci/lint.sh:1 soldr cargo dylint", "ci/lint.sh:2 soldr clippy", "ci/lint.sh:3 soldr dylint"],
            self.hits(),
        )

    def test_lint_and_dylint_ui_tests_stay_allowed(self) -> None:
        self.write(
            "ci/run.sh",
            "soldr lint\n"
            "soldr lint rust --check --cross-dylint\n"
            "soldr cargo test --manifest-path dylints/x/Cargo.toml\n"
            "soldr cargo nextest run -p my_dylint\n"
            "soldr clippy --version\n",
        )
        self.write("dylints/x/tests/ui.rs", 'fn t() { Command::new("cargo").args(["dylint", "--all"]); }\n')
        self.assertEqual([], self.hits())


class DylintTests(_Repo):
    def test_every_soldr_dylint_form_is_reported(self) -> None:
        self.write(
            "scripts/x.sh",
            "soldr dylint --all -- --workspace\n"
            "env -u RUSTUP_TOOLCHAIN soldr dylint prepare 2>&1 | tee log\n"
            "soldr dylint cook --workspace\n"
            "soldr dylint list --all\n"
            "soldr cargo dylint --all\n"
            "soldr lint rust --cross-dylint\n",
        )
        self.assertEqual(
            [f"scripts/x.sh:{n} soldr dylint" for n in (1, 2, 3, 4)] + ["scripts/x.sh:5 soldr cargo dylint"],
            self.hits(),
        )


class HelperTests(_Repo):
    def test_a_script_told_to_lint_is_reported(self) -> None:
        self.write(
            ".github/workflows/ci.yml",
            "jobs:\n  l:\n    steps:\n"
            "      - run: '\"$VENV_PY\" -m ci.xbuild clippy --target x'\n"
            "      - run: uv run --no-project python ci/xbuild.py dylint\n"
            "      - run: python -m ci.xbuild wheel --target x\n",
        )
        self.assertEqual(
            [".github/workflows/ci.yml:4 ci.xbuild clippy", ".github/workflows/ci.yml:5 ci/xbuild.py dylint"],
            self.hits(),
        )

    def test_argv_without_its_program_is_reported(self) -> None:
        self.write(
            "ci/lint.py",
            'ARGS = ("fmt", "--all", "--check")\n'
            'base = cargo_argv(["clippy"], target)\n'
            'step = Step((*xbuild, "clippy", *common))\n'
            'run([*CARGO, "dylint", "--all"])\n'
            'run(soldr_argv(["dylint", "prepare"]))\n',
        )
        self.assertEqual(
            ["ci/lint.py:1 cargo fmt", "ci/lint.py:2 cargo clippy", "ci/lint.py:3 cargo clippy"]
            + ["ci/lint.py:4 cargo dylint", "ci/lint.py:5 soldr dylint"],
            self.hits(),
        )

    def test_names_and_parsers_are_not_calls(self) -> None:
        self.write(
            "ci/guard.py",
            'STEPS = ["fmt", "clippy", "dylint"]\n'
            'GATES = ["python/all/basedpyright", "python/all/ruff-check"]\n'
            'RUSTUP = ["rustup", "component", "add", "clippy"]\n'
            'if argv[:3] == ["soldr", "cargo", "clippy"] or argv[:2] in (("cargo", "fmt"), ("soldr", "dylint")):\n'
            '    raise SystemExit("blocked")\n',
        )
        self.assertEqual([], self.hits())


class InstructionTests(_Repo):
    def test_command_blocks_and_inline_commands_are_reported(self) -> None:
        self.write("CLAUDE.md", "# Dev\n\n```bash\n./test\nsoldr cargo clippy --workspace  # lint\n```\n")
        self.write("AGENTS.md", "Run `soldr cargo test` and `soldr cargo fmt --all`.\n")
        self.write("crates/a/README.md", "```sh\n$ soldr cargo fmt --all -- --check\n```\n")
        self.write("assets/skills/x/SKILL.md", "First `soldr dylint prepare --target <triple>` then push.\n")
        self.write(
            "assets/workflows/run.js",
            "const GATE = `normally \\`soldr dylint --all -- --workspace\\` first`\n"
            "const CMD = 'cargo clippy --workspace'\n",
        )
        self.assertEqual(
            [
                "AGENTS.md:1 soldr cargo fmt",
                "CLAUDE.md:5 soldr cargo clippy",
                "assets/skills/x/SKILL.md:1 soldr dylint",
                "assets/workflows/run.js:1 soldr dylint",
                "assets/workflows/run.js:2 cargo clippy",
                "crates/a/README.md:2 soldr cargo fmt",
            ],
            self.hits(),
        )

    def test_prose_is_not_a_command(self) -> None:
        self.write(
            "AGENTS.md",
            "`bash lint` replaces `cargo fmt`, `cargo clippy` and `ruff`.\n"
            "Never run `soldr cargo clippy --workspace` or\n`soldr dylint --all` yourself.\n"
            "Use `soldr lint --only clippy` instead of `cargo clippy --fix`.\n"
            "Call tools as `soldr rustfmt ...`.\n"
            f"Bench: `soldr cargo clippy -p a` <!-- {ALLOW} measures the command -->\n"
            '```toml\nextra = ["ruff check ."]\n```\n',
        )
        self.write("README.md", "CI once ran `cargo clippy --workspace` here.\n")
        self.write("docs/README.md", "```sh\ncargo clippy\n```\n")
        self.write("vendor/x/README.md", "```sh\ncargo clippy\n```\n")
        self.write("CHANGELOG.md", "```sh\ncargo clippy\n```\n")
        self.write("assets/workflows/run.js", "// 'cargo clippy --workspace'\nconst L = 'soldr lint rust'\n")
        self.assertEqual([], self.hits())

    def test_a_symlinked_instruction_file_reports_once(self) -> None:
        self.write("AGENTS.md", "```sh\ncargo clippy\n```\n")
        (self.root / "CLAUDE.md").symlink_to("AGENTS.md")
        self.assertEqual(["AGENTS.md:2 cargo clippy"], self.hits())


class RustTests(_Repo):
    def test_argv_builders_are_reported(self) -> None:
        self.write(
            "crates/a/src/gate.rs",
            "fn detect() {\n"
            '    push("fmt", &["soldr", "cargo", "fmt", "--all"]);\n'
            "    push(&[\n"
            '        "soldr",\n'
            '        "cargo",\n'
            '        "clippy",\n'
            "    ]);\n"
            '    let ruff = vec!["ruff".to_string(), "check".into(), path];\n'
            '    Command::new("cargo").arg("clippy").args(["--workspace"]).status();\n'
            '    run_cargo(&["fmt", "--check"]);\n'
            "}\n",
        )
        self.assertEqual(
            ["crates/a/src/gate.rs:2 soldr cargo fmt", "crates/a/src/gate.rs:3 soldr cargo clippy"]
            + [
                "crates/a/src/gate.rs:8 ruff",
                "crates/a/src/gate.rs:9 cargo clippy",
                "crates/a/src/gate.rs:10 cargo fmt",
            ],
            sorted(self.hits(), key=lambda hit: int(hit.split(":")[1].split()[0])),
        )

    def test_tests_parsers_and_names_are_not_reported(self) -> None:
        self.write(
            "crates/a/src/block.rs",
            '// &["cargo", "clippy", "--all"]\n'
            'const TOOLS: &[&str] = &["ruff", "shellcheck"];\n'
            'const STEPS: &[&str] = &["fmt", "clippy", "dylint"];\n'
            "fn blocked(argv: &[&str]) -> bool {\n"
            '    if argv == ["cargo", "fmt"] || argv.starts_with(&["cargo", "clippy"]) {\n        return true;\n    }\n'
            '    match argv {\n        ["cargo", "clippy", ..] => true,\n        ["soldr", "dylint"] => true,\n'
            '        ["ruff", "check"] | ["ruff", "format"] => true,\n        _ => false,\n    }\n}\n'
            f'const BENCH: &[&str] = &["cargo", "clippy", "-q"]; // {ALLOW} measures it\n'
            '#[cfg(test)]\nmod tests {\n    fn t() { run(&["cargo", "clippy", "-q"]); }\n}\n',
        )
        self.write("crates/a/tests/e2e.rs", 'fn t() { run(&["cargo", "clippy", "-q"]); }\n')
        self.write("crates/a/src/gate_tests.rs", 'fn t() { run(&["cargo", "clippy", "-q"]); }\n')
        self.assertEqual([], self.hits())

    def test_soldr_itself_implements_the_linters(self) -> None:
        self.write("crates/soldr-cli/Cargo.toml", '[package]\nname = "soldr-cli"\n')
        self.write("crates/soldr-cli/src/lint.rs", 'fn r() { run(&["cargo", "clippy", "-q"]); }\n')
        self.write("ci/x.sh", "soldr cargo clippy\n")
        self.assertEqual(["ci/x.sh:1 soldr cargo clippy"], self.hits())


class ExtraTests(_Repo):
    def setUp(self) -> None:
        super().setUp()
        self.write(
            "Cargo.toml",
            "[workspace]\nmembers = []\n[workspace.metadata.soldr.lint]\n"
            'extra = [["python3", "-m", "ci.extras"], ["uvx", "ruff", "check", "."], ["cargo", "deny", "check"]]\n',
        )

    def test_extra_never_covers_what_soldr_lint_runs(self) -> None:
        tools = ("cargo", "fmt"), ("cargo", "clippy"), ("soldr", "dylint"), ("ruff", "."), ("basedpyright", "x")
        argvs = [json.dumps([*tool]) for tool in (*tools, ("shellcheck", "a.sh"))]
        self.write("ci/extras.py", "".join(f"run({argv})\n" for argv in argvs))
        self.write("ci/x.sh", "uvx ruff check .\n")
        self.assertEqual(7, len(self.hits()), self.hits())

    def test_extra_covers_the_other_tools(self) -> None:
        self.write("ci/extras.py", 'run(["mypy", "src"])\nrun(["actionlint", "-x"])\n')
        self.write("ci/x.sh", "cargo deny check\n")
        self.assertEqual([], self.hits())


class AllowTests(_Repo):
    def test_only_an_allow_with_a_reason_excuses(self) -> None:
        self.write(
            "scripts/x.sh",
            f"cargo fmt  # {ALLOW}\ncargo fmt  # {ALLOW} -\ncargo fmt  # {ALLOW} measures the raw command\n",
        )
        self.write("AGENTS.md", f"Run `cargo clippy --fix` <!-- {ALLOW} -->\n")
        self.assertEqual(
            ["AGENTS.md:1 cargo clippy", "scripts/x.sh:1 cargo fmt", "scripts/x.sh:2 cargo fmt"], self.hits()
        )

    def test_ci_toml_exceptions_cannot_waive_it(self) -> None:
        self.assertIn("GEN-039", UNWAIVABLE_RULES)


class NewCallTests(_Repo):
    """A repository whose `main` already holds direct calls."""

    def setUp(self) -> None:
        super().setUp()
        self.git("init", "-q", "-b", "main")
        self.write("ci/a.sh", "soldr cargo clippy\n")
        self.write("ci/b.sh", "ruff check .\n")
        self.base = self.commit()
        self.git("update-ref", "refs/remotes/origin/main", self.base)
        self.git("checkout", "-q", "-b", "topic")

    def git(self, *args: str) -> str:
        identity = ("-c", "user.name=t", "-c", "user.email=t@example.invalid", "-c", "commit.gpgsign=false")
        done = run_captured(["git", *identity, "-c", "core.hooksPath=/dev/null", *args], cwd=self.root)
        self.assertTrue(done.ok, done.stderr)
        return done.stdout.strip()

    def commit(self) -> str:
        self.git("add", "-A")
        self.git("commit", "-q", "-m", "x")
        return self.git("rev-parse", "HEAD")

    def pull_request(self, base_sha: str) -> dict[str, str]:
        event = Path(self.root).parent / f"{self.root.name}-event.json"
        event.write_text(json.dumps({"pull_request": {"base": {"sha": base_sha}}}), encoding="utf-8")
        self.addCleanup(os.unlink, event)
        return {"GITHUB_ACTIONS": "true", "GITHUB_EVENT_NAME": "pull_request", "GITHUB_EVENT_PATH": str(event)}

    def new(self, env: dict[str, str] | None = None) -> list[str]:
        return [f.location() for f in self.check(env) if f.status == Status.VIOLATION]

    def check(self, env: dict[str, str] | None = None) -> list[Finding]:
        return check_gen_039(self.root, env=env or {})

    def test_existing_calls_do_not_fail_an_unrelated_change(self) -> None:
        self.write("src.txt", "x")
        self.write("ci/a.sh", "# moved down\n\nsoldr cargo clippy --all-targets\n")
        self.commit()
        for env in (None, self.pull_request(self.base)):
            self.assertEqual([], self.new(env))
            self.assertEqual(2, len(self.check(env)))

    def test_a_new_call_fails_in_an_old_and_in_a_new_file(self) -> None:
        self.write("ci/b.sh", "ruff check .\nshellcheck a.sh\n")
        self.write("AGENTS.md", "Run `soldr cargo fmt --all`.\n")
        self.commit()
        self.assertEqual(["AGENTS.md:1", "ci/b.sh:2"], self.new(self.pull_request(self.base)))

    def test_direct_ci_lint_blocks_a_pr_and_soldr_lint_clears_it(self) -> None:
        workflow = ".github/workflows/ci.yml"
        env = self.pull_request(self.base)
        self.write(workflow, "jobs:\n  lint:\n    steps:\n      - run: uvx ci-lint precheck\n")
        self.commit()
        self.assertEqual([f"{workflow}:4"], self.new(env))
        self.write(workflow, "jobs:\n  lint:\n    steps:\n      - run: soldr lint\n")
        self.commit()
        self.assertEqual([], self.new(env))

    def test_a_second_call_of_a_known_kind_fails(self) -> None:
        self.write("ci/a.sh", "soldr cargo clippy\nsoldr cargo clippy -p x\n")
        self.commit()
        findings = [f for f in self.check() if f.status == Status.VIOLATION]
        self.assertEqual(["ci/a.sh:1", "ci/a.sh:2"], [f.location() for f in findings])
        self.assertIn("had 1 at the merge base, now 2", findings[0].message)

    def test_a_removed_call_cannot_come_back(self) -> None:
        self.write("ci/a.sh", "soldr lint\n")
        self.git("update-ref", "refs/remotes/origin/main", self.commit())
        self.write("ci/a.sh", "soldr cargo clippy\n")
        self.commit()
        self.assertEqual(["ci/a.sh:1"], self.new())

    def test_a_rename_keeps_its_calls(self) -> None:
        self.git("mv", "ci/a.sh", "ci/renamed.sh")
        self.commit()
        self.assertEqual([], self.new())

    def test_a_branch_behind_main_is_not_charged_for_fixes_on_main(self) -> None:
        self.write("src.txt", "x")
        self.commit()
        self.git("checkout", "-q", "main")
        self.write("ci/a.sh", "soldr lint\n")
        fixed = self.commit()
        self.git("checkout", "-q", "topic")
        self.assertEqual([], self.new(self.pull_request(fixed)))

    def test_an_unknown_base_fails_a_pull_request_and_reports_elsewhere(self) -> None:
        self.git("update-ref", "-d", "refs/remotes/origin/main")
        self.assertEqual([], self.new())
        env = self.pull_request("0" * 40)
        self.assertEqual(["<repo>"], self.new(env))
        self.assertIn("fetch-depth: 0", self.check(env)[0].fix)

    def test_a_base_that_exists_but_cannot_be_read_is_not_an_empty_one(self) -> None:
        blob = self.git("rev-parse", "main:ci/a.sh")
        (self.root / ".git" / "objects" / blob[:2] / blob[2:]).unlink()
        self.assertEqual(["<repo>"], self.new(self.pull_request(self.base)))

    def test_the_number_of_git_processes_does_not_grow_with_the_files(self) -> None:
        with mock.patch("ci_lint.rules.new_since_base.run_captured", side_effect=run_captured) as spawned:
            for index in range(5):
                self.write(f"ci/{index}.sh", "cargo clippy\nruff check \xe9\n")
            self.assertEqual(10, len(self.new()))
        self.assertEqual(2, spawned.call_count)

    def test_a_clean_repository_needs_no_base(self) -> None:
        self.write("ci/a.sh", "soldr lint\n")
        self.write("ci/b.sh", "soldr lint python\n")
        self.assertEqual([], self.check(self.pull_request("0" * 40)))


if __name__ == "__main__":
    unittest.main()


class RetiredCiCommands(_Repo):
    def test_reject_retired_commands_but_keep_native_lint_and_verification(self) -> None:
        self.write(
            "ci/check.sh",
            "soldr ci-lint\n"
            "env CI=1 soldr lint ci --check\n"
            "soldr lint gate run\n"
            "soldr lint\n"
            "soldr lint --ci-only\n"
            "soldr lint gate verify --trust\n"
            "ci-lint local-gate verify --trust\n",
        )
        self.assertEqual(
            self.hits(),
            ["ci/check.sh:1 soldr ci-lint", "ci/check.sh:2 soldr lint ci", "ci/check.sh:3 soldr lint gate run"],
        )


class StandaloneCiLint(_Repo):
    def test_workflows_and_actions(self) -> None:
        commands = (
            "ci-lint precheck --repo .",
            "uvx --from git+https://github.com/forge-ci/ci.yml@abc ci-lint py lint --root .",
            "python3 -m ci_lint local-gate lint --repo .",
            "uv run --no-project --module ci_lint precheck",
            "env CI=1 python3.13 -I -m ci_lint lint-entrypoint",
            "bash -lc 'python3 .github/scripts/ci_lint.py --check'",
            "./ci/ci_lint.py",
            "scripts/ci_lint.py lint",
            "uv tool run --from ci-lint ci-lint precheck",
            "uv run python ci/ci_lint.py",
            "ci_lint precheck",
        )
        for n, command in enumerate(commands):
            self.write(f".github/actions/check{n}/action.yaml", f"runs:\n  steps:\n    - run: {command}\n")
        self.assertEqual(len(commands), len(self.hits()), self.hits())

    def test_real_gate_argv(self) -> None:
        self.write(
            "ci/local_gate.py",
            'a = (*CI_LINT_UVX_PREFIX, "ci-lint", "py", "lint", "--root", ".")\n'
            'b = (*CI_LINT_UVX_PREFIX, "ci-lint", "local-gate", "lint", "--repo", ".")\n'
            'c = (*CI_LINT_UVX_PREFIX, "ci-lint", "lint-entrypoint", "--repo", ".")\n'
            'd = [sys.executable, "-m", "ci_lint", "precheck"]\n',
        )
        self.assertEqual(4, len(self.hits()), self.hits())

    def test_maintenance_and_prose(self) -> None:
        self.write(
            "ci/check.sh",
            "python3 -m ci_lint cache janitor --repo .\n"
            "python3 -m ci_lint local-gate verify --trust\n"
            "ci-lint attest sign\n"
            "ci-lint local-gate run\n"
            "ci-lint --version\n"
            "ci-lint precheck --help\n"
            "uvx --from repo ci-lint reuse-check\n"
            "echo ci-lint precheck\n"
            "# python ci_lint.py\n"
            "soldr lint --only ci\n"
            "soldr lint --only ci-lint\n"
            "python build.py ci_lint.py\n",
        )
        self.assertEqual([], self.hits())
