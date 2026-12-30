"""Consumer regressions for #810, including alternate CI entrypoints."""

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from ci_lint.rules.build_parallelism import check_gen_012
from ci_lint.rules.cache_static import check_cache_010
from ci_lint.rules.rust_nocapture import check_rust_017
from ci_lint.rules.soldr_cache import check_gen_048
from ci_lint.schema import load_ci_toml
from ci_lint.tests.helpers import fixture


class SoldrDefaultsTest(unittest.TestCase):
    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.ci = load_ci_toml(fixture("CACHE-010", "red")).ci

    def write(self, path: str, text: str) -> None:
        target = self.root / path
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(text, encoding="utf-8")

    def workflow(self, cmd: str) -> None:
        self.write(
            ".github/workflows/release.yml", "jobs:\n  release:\n    steps:\n      - run: |\n          " + cmd + "\n"
        )

    def test_scheduler_and_frontend(self) -> None:
        for cmd in (
            'soldr --jobs "${{ inputs.jobs }}" lint',
            'soldr cargo build -j"$JOBS"',
            "soldr build -- --jobs=$(nproc)",
            "bash -lc 'soldr build --jobs=$N'",
            'echo "SOLDR_JOBS=$count" >> "$GITHUB_ENV"',
            "$env:CARGO_BUILD_JOBS = $count",
            'export RUSTFLAGS="-Zthreads=1"',
            "soldr rustc -Z threads=1",
            "export ZCCACHE_MAX_PARALLEL_COMPILES=2",
            "SOLDR_ADAPTIVE_ADMISSION=0 soldr lint",
            'soldr cargo build \\\n            --jobs "$count"',
        ):
            with self.subTest(cmd=cmd):
                self.workflow(cmd)
                self.assertTrue(check_gen_012(self.root))

    def test_cache_shell(self) -> None:
        for cmd in (
            "env ZCCACHE_DISABLE=true soldr lint",
            "export SOLDR_CACHE_ENABLED=0",
            'echo "SOLDR_NO_CACHE=1" >> "$GITHUB_ENV"',
            '$env:SOLDR_DYLINT_NO_CACHE = "yes"',
            'bash -c "soldr --no-cache build"',
        ):
            with self.subTest(cmd=cmd):
                self.workflow(cmd)
                self.assertTrue(check_cache_010(self.ci, self.root))

    def test_python_argv_and_assignments(self) -> None:
        self.write(
            "ci/build.py",
            """run(["soldr", "cargo", "build", "--jobs", str(jobs)])
run(["soldr", "lint", f"-j{jobs}"])
env["SOLDR_JOBS"] = str(n)
env["ZCCACHE_DISABLE"] = "1"
run(["soldr", "--no-cache", "lint"])
""",
        )
        self.assertEqual([1, 2, 3], [f.line for f in check_gen_012(self.root)])
        self.assertEqual([4, 5], sorted(f.line for f in check_cache_010(self.ci, self.root)))

    def test_gate_and_delegated_script(self) -> None:
        self.write("local-gate.toml", '[gate]\nrun = ["soldr", "lint", "--jobs", "2"]')
        self.workflow("bash tools/release.sh")
        self.write("tools/release.sh", "soldr cargo build -j$N\nexport SOLDR_NO_CACHE=1")
        self.assertEqual({"local-gate.toml", "tools/release.sh"}, {f.path for f in check_gen_012(self.root)})
        self.assertTrue(check_cache_010(self.ci, self.root))

    def test_config_overrides(self) -> None:
        self.write(
            ".cargo/config.toml", '[build]\njobs = 4\nrustflags = ["-Zthreads=1"]\n[env]\nSOLDR_CACHE_ENABLED = "0"'
        )
        self.write(".soldr/config.toml", "[jobs]\nadaptive = false\nmax_parallel_compiles = 1")
        self.assertEqual(4, len(check_gen_012(self.root)))
        self.assertEqual(1, len(check_cache_010(self.ci, self.root)))

    def test_alternate_argv(self) -> None:
        self.write(
            "scripts/release.py",
            """output(soldr, "build", "--jobs", jobs)
run(["soldr", "cargo", "build", *["--jobs", str(n)]])
run(["soldr", "cargo", "rustc", "--", "-Zthreads=1"])
""",
        )
        self.assertEqual([1, 2, 3], [f.line for f in check_gen_012(self.root)])

    def test_composite(self) -> None:
        self.write(
            "actions/build/action.yml",
            """runs:
  using: composite
  steps:
    - env: {SOLDR_CACHE_ENABLED: 'false', SOLDR_JOBS: '${{ inputs.jobs }}'}
      run: soldr build
      shell: bash
""",
        )
        self.assertEqual(1, len(check_gen_012(self.root)))
        self.assertEqual(1, len(check_cache_010(self.ci, self.root)))

    def test_controls(self) -> None:
        self.write(
            "ci/build.py",
            """env.pop("SOLDR_JOBS", None)
env["SOLDR_CACHE_ENABLED"] = "1"
run(["uv", "pip", "install", "--no-cache", "soldr"])
run(["make", "-j2"])
""",
        )
        for cmd in (
            "soldr lint && make -j2",
            'echo "SOLDR_JOBS=4"',
            'echo "SOLDR_CACHE_ENABLED=0"',
            "soldr --no-cache-states lint",
            "soldr cargo test -- --jobs=1",
            "python3 tool.py --jobs=1",
            'export NOT_RUSTFLAGS="-Zthreads=1"',
            "soldr build --jobs 1 # ci-lint: allow GEN-012 benchmark requires one core",
            'echo "soldr --no-cache build --jobs 2"',
            "soldr cargo run -- --jobs 1 --no-cache",
            "unset SOLDR_JOBS ZCCACHE_DISABLE",
            'export SOLDR_JOBS=""',
            "env -u CARGO_BUILD_JOBS soldr build",
            "ZCCACHE_DISABLE=0 soldr --no-cache-states lint",
            "soldr cargo test -- --test-threads=1 # ci-lint: allow RUST-017 shared port",
            'RUSTFLAGS="-Copt-level=2" soldr build',
            'RUSTFLAGS="-Zthreads=1" soldr dylint # ci-lint: allow GEN-012 Dylint 6.6.0 crash',
        ):
            with self.subTest(cmd=cmd):
                self.workflow(cmd)
                self.assertFalse(check_gen_012(self.root))
                self.assertFalse(check_cache_010(self.ci, self.root))

    def test_nested_env(self) -> None:
        self.workflow("bash -lc 'SOLDR_JOBS=$N SOLDR_CACHE_ENABLED=0 soldr lint'")
        self.assertEqual(1, len(check_gen_012(self.root)))
        self.assertEqual(1, len(check_cache_010(self.ci, self.root)))

    def test_negative_controls(self) -> None:
        self.write(
            "ci/check.py",
            """if argv == ["soldr", "--jobs", "2"]: raise ValueError
if argv == ["soldr", "--no-cache"]: raise ValueError
expected = {"SOLDR_JOBS": "1", "SOLDR_CACHE_ENABLED": "0"}
""",
        )
        self.assertFalse(check_gen_012(self.root))
        self.assertFalse(check_cache_010(self.ci, self.root))

    def test_distinct_writes(self) -> None:
        self.write(
            ".github/workflows/lint.yml",
            """env:
  ZCCACHE_DISABLE: "1"
jobs:
  lint:
    steps:
      - run: export ZCCACHE_DISABLE=1
""",
        )
        self.assertEqual(2, len(check_cache_010(self.ci, self.root)))

    def test_pyzest_and_zccache(self) -> None:
        self.write(
            "ci/check.sh",
            """export CARGO_BUILD_JOBS=${CARGO_BUILD_JOBS:-2}
soldr cargo build --release -j 2
""",
        )
        self.write(
            ".github/actions/build-target/action.yml",
            """runs:
  using: composite
  steps:
    - shell: bash
      run: |
        cargo_build=(soldr build --jobs 1 -j 1)
        other=(make -j 1)
""",
        )
        self.assertEqual([6, 1, 2], [f.line for f in check_gen_012(self.root)])

    def test_kernal_and_canary(self) -> None:
        self.write(
            ".github/workflows/release.yml",
            """jobs:
  release:
    env:
      ZCCACHE_DISABLE: ${{ contains(matrix.target, 'apple') && '1' || '0' }}
      SOLDR_NATIVE_CACHE: "0"
    steps:
      - run: SOLDR_PATH_REMAP=off soldr build
      - run: if [[ "$target" == *apple* ]]; then export ZCCACHE_DISABLE=1; fi
""",
        )
        self.assertEqual([4, 5, 7, 8], sorted(f.line for f in check_cache_010(self.ci, self.root)))

    def test_frontend_controls(self) -> None:
        self.write(
            "ci/check.sh",
            r"""export ZCCACHE_FRONTEND_JOBS=1
soldr build --jobs-frontend 1
soldr build --jobs-frontend=$N
export CARGO_ENCODED_RUSTFLAGS=$'-Copt-level=2\x1f-Zthreads=1'
export CARGO_ENCODED_RUSTFLAGS=$'-Z\x1fthreads=1'
export RUSTFLAGS="-Z threads=1"
zccache daemon --jobs-frontend 1
unset ZCCACHE_FRONTEND_JOBS CARGO_ENCODED_RUSTFLAGS SOLDR_NATIVE_CACHE
env -u SOLDR_PATH_REMAP soldr build
other --jobs-frontend 1 -Zthreads=1
export SOLDR_NATIVE_CACHE=1 SOLDR_PATH_REMAP=on
""",
        )
        self.assertEqual(list(range(1, 8)), [f.line for f in check_gen_012(self.root)])
        self.assertFalse(check_cache_010(self.ci, self.root))

    def test_lane_exception_scope(self) -> None:
        self.write(
            "local-gate.toml",
            """[gate]
tools = ["soldr"]
[[gate.lanes]]
run = ["soldr", "build", "-j1"] # ci-lint: allow GEN-012 benchmark
[[gate.lanes]]
run = ["soldr", "build", "-j1"]
[[gate.lanes]]
run = ['soldr', 'lint', '--jobs', '2']
""",
        )
        self.assertEqual([6, 8], [f.line for f in check_gen_012(self.root)])

    def test_multiline_array(self) -> None:
        self.write(
            "ci/check.sh",
            """argv=(
  soldr build
  --jobs 1
  --no-cache
)
other=(
  make -j1
)
""",
        )
        for check in (check_gen_012, check_gen_048):
            self.assertEqual([1], [f.line for f in check(self.root)])
        self.assertEqual([1], [f.line for f in check_cache_010(self.ci, self.root)])

    def test_positive_conditional(self) -> None:
        self.write(
            "action.yml",
            """runs:
  using: composite
  steps:
    - env:
        SOLDR_NATIVE_CACHE: ${{ matrix.apple && '0' || '1' }}
        SOLDR_PATH_REMAP: ${{ inputs.enabled && 'on' || 'off' }}
        SOLDR_CACHE_ENABLED: ${{ inputs.test && '1' || 'true' }}
      run: soldr lint
""",
        )
        self.assertEqual([5, 6], [f.line for f in check_gen_048(self.root)])
        self.assertEqual([5, 6], [f.line for f in check_cache_010(self.ci, self.root)])

    def test_explicit_overrides(self) -> None:
        self.write(
            "ci/check.sh",
            """soldr cargo build --config build.jobs=1
soldr cargo check --config=build.jobs=$N
RUSTFLAGS="-Zthreads=4" soldr build
RUSTFLAGS="-Z threads=12" soldr build
make --config build.jobs=1
""",
        )
        self.assertEqual([1, 2, 3, 4], [f.line for f in check_gen_012(self.root)])

    def test_cargo_structured_values(self) -> None:
        self.write(
            ".cargo/config.toml",
            """[build]
rustflags = [
  "-Zthreads=1",
]
[env]
SOLDR_NATIVE_CACHE={value="0", force=true}
CARGO_BUILD_JOBS={value="2", force=true}
""",
        )
        self.assertEqual([2, 7], [f.line for f in check_gen_012(self.root)])
        self.assertEqual([6], [f.line for f in check_gen_048(self.root)])

    def test_serial_script(self) -> None:
        self.workflow("bash ci/check.sh")
        self.write(
            "ci/check.sh",
            """soldr cargo test -- --test-threads=1
export RUST_TEST_THREADS=1
unset RUST_TEST_THREADS
soldr cargo test -- --test-threads=1 # ci-lint: allow RUST-017 shared port
export RUST_TEST_THREADS=1 # ci-lint: allow RUST-017 fixed socket
other --test-threads=1
""",
        )
        self.assertEqual([1, 2], sorted(f.line for f in check_rust_017(self.root)))

    def test_unset_then_override(self) -> None:
        self.workflow("env -u CARGO_BUILD_JOBS SOLDR_NATIVE_CACHE=0 soldr build")
        self.write("ci/check.py", 'run(cmd, env=dict(os.environ, SOLDR_NATIVE_CACHE="0", SOLDR_JOBS="1"))')
        self.assertEqual(["ci/check.py"], [f.path for f in check_gen_012(self.root)])
        self.assertEqual(2, len(check_gen_048(self.root)))

    def test_array_is_one_command(self) -> None:
        self.workflow("bash ci/run.sh")
        self.write(
            "ci/run.sh",
            """argv=(
  soldr build --jobs 1 --no-cache
)
""",
        )
        self.assertEqual([1], [f.line for f in check_gen_012(self.root)])
        self.assertEqual([1], [f.line for f in check_gen_048(self.root)])

    def test_other_serial_defaults(self) -> None:
        self.write(
            ".config/nextest.toml",
            """[profile.default]
test-threads = 1
[profile.ports]
test-threads = 1 # ci-lint: allow RUST-017 shared port
[test-groups.database]
max-threads = 1
""",
        )
        self.write(
            "scripts/run.sh",
            """soldr test -- --test-threads=1
soldr nextest run --test-threads 1
soldr cargo run -- other cargo test -- --test-threads 1
""",
        )
        self.assertEqual(
            [(".config/nextest.toml", 2), ("scripts/run.sh", 1), ("scripts/run.sh", 2)],
            sorted((f.path, f.line) for f in check_rust_017(self.root)),
        )

    def test_array_substitution(self) -> None:
        self.write(
            "ci/check.sh",
            """argv=(soldr build
   --jobs $(nproc)
   --no-cache
)
""",
        )
        self.assertEqual([1], [f.line for f in check_gen_048(self.root)])
        self.assertEqual([1], [f.line for f in check_cache_010(self.ci, self.root)])

    def test_command_after_array(self) -> None:
        self.write(
            "ci/check.sh",
            """args=(foo); soldr build --jobs 1 --no-cache
args=(
  foo
); soldr build -j1 --no-cache
""",
        )
        self.assertEqual([1, 4], [f.line for f in check_gen_012(self.root)])
        self.assertEqual([1, 4], [f.line for f in check_gen_048(self.root)])

    def test_two_jobs(self) -> None:
        self.write(
            ".github/workflows/check.yml",
            """jobs:
  ports:
    steps:
      - run: soldr cargo test -- --test-threads=1 # ci-lint: allow RUST-017 shared port
  ordinary:
    steps:
      - run: soldr cargo test -- --test-threads=1
""",
        )
        self.assertEqual(["jobs.ordinary.steps[0]"], [f.message.split(":")[0] for f in check_rust_017(self.root)])

    def test_yaml_aliases_and_child(self) -> None:
        self.write(
            ".github/workflows/check.yml",
            """jobs:
  check:
    steps:
      - run: soldr test -- --test-threads=1
      - run: soldr nextest run --test-threads 1
      - run: soldr cargo run -- other cargo test -- --test-threads 1
""",
        )
        self.write(
            "action.yml",
            """runs:
  using: composite
  steps:
    - run: soldr test -- --test-threads=1
    - run: soldr test -- --test-threads=1 # ci-lint: allow RUST-017 fixed socket
""",
        )
        self.assertEqual(
            ["jobs.check.steps[0]", "jobs.check.steps[1]", "runs.steps[0]"],
            [f.message.split(":")[0] for f in check_rust_017(self.root)],
        )

    def test_substitutions(self) -> None:
        self.write(
            "ci/check.sh",
            """output="$(soldr build --jobs 1 --no-cache)"
echo "$(echo "$(soldr build -j1 --no-cache)")"
echo '$(soldr build --jobs 1 --no-cache)'
# $(soldr build --jobs 1 --no-cache)
""",
        )
        for check in (check_gen_012, check_gen_048):
            self.assertEqual([1, 2], [f.line for f in check(self.root)])
        self.assertEqual([1, 2], [f.line for f in check_cache_010(self.ci, self.root)])

    def assert_overrides(self) -> None:
        self.assertEqual(
            [1, 1, 1, 1],
            [len(check(self.root)) for check in (check_gen_012, check_gen_048, check_rust_017)]
            + [len(check_cache_010(self.ci, self.root))],
        )

    def test_printf_env(self) -> None:
        self.workflow(r'printf "%s\n" CARGO_BUILD_JOBS=1 SOLDR_CACHE_ENABLED=0 RUST_TEST_THREADS=1 >> "$GITHUB_ENV"')
        self.assert_overrides()

    def test_environment_annotations(self) -> None:
        for annotation in ("", ": dict[str, str]"):
            with self.subTest(annotation=annotation):
                self.write(
                    "ci/check.py",
                    "env"
                    + annotation
                    + """ = {
    "SOLDR_CACHE_ENABLED": "0",
    "CARGO_BUILD_JOBS": "1",
    "RUST_TEST_THREADS": "1",
}
subprocess.run(["soldr","cargo","test"],env=env)
""",
                )
                self.assert_overrides()

    def test_frontend_indirect(self) -> None:
        self.write(
            ".github/workflows/check.yml",
            """env:
  SOLDR_ADAPTIVE_ADMISSION: ${{ github.ref == 'refs/heads/main' && '0' || '1' }}
jobs:
  check:
    steps:
      - run: soldr cargo build --config 'build.rustflags=["-Zthreads=1"]'
      - run: soldr cargo build --config='target.x86_64-linux-gnu.rustflags=["-Z", "threads=4"]'
""",
        )
        self.assertEqual([2, 6, 7], [f.line for f in check_gen_012(self.root)])

    def test_console_and_other_commands(self) -> None:
        self.write(
            "ci/check.sh",
            r"""printf "%s\n" CARGO_BUILD_JOBS=1 SOLDR_CACHE_ENABLED=0 RUST_TEST_THREADS=1
printf "%s\n" CARGO_BUILD_JOBS=1 SOLDR_CACHE_ENABLED=0 RUST_TEST_THREADS=1 >> "$GITHUB_OUTPUT"
echo "\$(soldr build -j1 --no-cache)"
soldr build "$(make -j1 --no-cache)"
other --config 'build.rustflags=["-Zthreads=1"]'
soldr cargo run -- other --config 'build.rustflags=["-Zthreads=1"]'
""",
        )
        self.write("ci/check.py", 'expected: dict[str,str] = {"SOLDR_JOBS":"1","SOLDR_NATIVE_CACHE":"0"}')
        self.workflow('echo "CARGO_BUILD_JOBS=1" ; echo "OK=1" >> "$GITHUB_ENV"')
        self.assertFalse(check_gen_012(self.root))
        self.assertFalse(check_gen_048(self.root))
        self.assertFalse(check_rust_017(self.root))

    def test_nested_test_alias(self) -> None:
        self.workflow('summary="$(soldr test -- --test-threads=1)"')
        self.assertEqual(1, len(check_rust_017(self.root)))

    def test_inline_shell_aliases(self) -> None:
        self.workflow("bash -lc 'soldr test -- --test-threads=1'")
        self.assertEqual(1, len(check_rust_017(self.root)))
        self.workflow("bash -lc 'soldr test -- --test-threads=1' # ci-lint: allow RUST-017 port")
        self.assertFalse(check_rust_017(self.root))

    def test_literal_redirect(self) -> None:
        self.workflow(r"""printf '%s\n' SOLDR_CACHE_ENABLED=0 '>> $GITHUB_ENV'""")
        self.assertFalse(check_gen_048(self.root))

    def test_verified_controls(self) -> None:
        self.write(
            "ci/check.sh",
            """export SOLDR_PARALLEL_FRONTEND=0
export ZCCACHE_FRONTEND_JOBS=adaptive
export ZCCACHE_FRONTEND_JOBS=1
export ZCCACHE_FRONTEND_JOBS=4
export SOLDR_CACHE_ENABLED=0
export SOLDR_CACHE_ENABLED=1
""",
        )
        self.assertEqual([3, 4], [f.line for f in check_gen_012(self.root)])
        self.assertEqual([5], [f.line for f in check_gen_048(self.root)])
        self.assertEqual([5], [f.line for f in check_cache_010(self.ci, self.root)])

    def test_wrapper_separators(self) -> None:
        self.write(
            "ci/run.sh",
            """uv run -- soldr --no-cache cargo build --jobs "$N"
env -- soldr --no-cache cargo build -j1
env -- soldr test -- --test-threads=1
uv run -- env -- soldr cargo run -- other --no-cache -j1
env -- make -j1 --no-cache
""",
        )
        for check in (check_gen_012, check_gen_048):
            self.assertEqual([1, 2], [f.line for f in check(self.root)])
        self.assertEqual([3], [f.line for f in check_rust_017(self.root)])

    def test_global_options(self) -> None:
        self.write(
            "ci/check.sh",
            """soldr cargo +nightly rustc -- -Zthreads=1
soldr cargo --color always rustc -- -Zthreads=1
soldr cargo --color never run -- other -Zthreads=1
soldr cargo +nightly --color always test -- --test-threads=1
""",
        )
        self.assertEqual([1, 2], [f.line for f in check_gen_012(self.root)])
        self.assertEqual([4], [f.line for f in check_rust_017(self.root)])

    def test_delegated_serial(self) -> None:
        self.workflow("python tools/run.py")
        self.write(
            "tools/run.py",
            """subprocess.run(["soldr","cargo","test","--","--test-threads=1"])
subprocess.run(["soldr","test","--","--test-threads=1"]) # ci-lint: allow RUST-017 shared port
""",
        )
        self.write(
            "action.yml",
            """runs:
  using: composite
  steps:
    - run: |
        cmd=(soldr cargo test -- --test-threads=1)
        "${cmd[@]}"
""",
        )
        self.assertEqual(
            [("action.yml", 5), ("tools/run.py", 1)], sorted((f.path, f.line) for f in check_rust_017(self.root))
        )

    def test_quoted_exception(self) -> None:
        self.write(
            "ci/check.sh",
            """soldr cargo build -j1; echo "# ci-lint: allow GEN-012 example"
soldr cargo test -- --test-threads=1; echo "# ci-lint: allow RUST-017 example"
soldr build -j1 # ci-lint: allow GEN-012 timing
""",
        )
        self.assertEqual([1], [f.line for f in check_gen_012(self.root)])
        self.assertEqual([2], [f.line for f in check_rust_017(self.root)])

    def test_folded_env_and_payload(self) -> None:
        self.write(
            ".github/workflows/check.yml",
            """env:
  SOLDR_CACHE_ENABLED: >-
    0
  SOLDR_PARALLEL_FRONTEND: >-
    0
  RUST_TEST_THREADS: >-
    1
jobs:
  check:
    steps:
      - run: |
          echo '{"SOLDR_CACHE_ENABLED":"0","SOLDR_JOBS":"1","RUST_TEST_THREADS":"1"}'
""",
        )
        self.assertEqual([2], [f.line for f in check_gen_048(self.root)])
        self.assertEqual([6], [f.line for f in check_rust_017(self.root)])
        self.assertFalse(check_gen_012(self.root))
        self.assertEqual(1, len(check_cache_010(self.ci, self.root)))

    def test_nested_config(self) -> None:
        self.write("lib/.cargo/config.toml", '[build]\njobs = 1\nrustflags = ["-Zthreads=1"]')
        self.write("unused/.cargo/config.toml", "[build]\njobs = 2")
        self.workflow("cd lib && soldr cargo build")
        self.assertEqual([2, 3], [f.line for f in check_gen_012(self.root)])
        self.write(
            ".github/workflows/release.yml",
            """jobs:
  check:
    steps:
      - working-directory: lib/sub
        run: soldr cargo build
      - working-directory: unused
        run: make
""",
        )
        self.assertEqual([2, 3], [f.line for f in check_gen_012(self.root)])

    def test_inherited_directory(self) -> None:
        self.write("lib/.cargo/config.toml", "[build]\njobs = 1")
        self.write("lib/tools/run.py", 'subprocess.run(["soldr","cargo","build","--no-cache"])')
        self.workflow("cd lib && python tools/run.py")
        self.assertEqual(["lib/.cargo/config.toml"], [f.path for f in check_gen_012(self.root)])
        self.assertEqual(["lib/tools/run.py"], [f.path for f in check_gen_048(self.root)])

    def test_config_precedence(self) -> None:
        self.write("lib/.cargo/config", "[build]\ntarget-dir = 'target'")
        self.write("lib/.cargo/config.toml", "[build]\njobs = 1")
        self.workflow("cd lib && soldr build")
        self.assertFalse(check_gen_012(self.root))

    def test_wrapped_script(self) -> None:
        self.workflow("env -- ./tools/run.sh")
        self.write("tools/run.sh", "soldr --no-cache build -j1")
        for check in (check_gen_012, check_gen_048):
            self.assertEqual(["tools/run.sh"], [f.path for f in check(self.root)])

    def test_subshells(self) -> None:
        self.workflow("""(soldr cargo build -j1)
          (export SOLDR_CACHE_ENABLED=0; soldr cargo build)
          (export ZCCACHE_FRONTEND_JOBS=1; soldr cargo build)
          (soldr cargo test -- --test-threads=1)
          echo '(soldr build -j1 --no-cache)'
          true && (soldr build -j2)""")
        self.assertEqual([5, 7, 10], [f.line for f in check_gen_012(self.root)])
        self.assertEqual([6], [f.line for f in check_gen_048(self.root)])
        self.assertEqual([6], [f.line for f in check_cache_010(self.ci, self.root)])
        self.assertEqual(1, len(check_rust_017(self.root)))

    def test_nextest_concurrency(self) -> None:
        self.workflow("""soldr cargo nextest run --build-jobs 1
          soldr nextest run --build-jobs=$N
          soldr cargo nextest run -j 4
          soldr cargo nextest run -j 1 # ci-lint: allow RUST-017 exclusive device
          soldr cargo nextest run -j 1
          soldr nextest run -j1
          soldr cargo test -j1
          soldr cargo nextest run -- -j1""")
        self.assertEqual([5, 6, 11], [f.line for f in check_gen_012(self.root)])
        self.assertEqual(2, len(check_rust_017(self.root)))

    def test_quoted_run_comment(self) -> None:
        self.write(
            ".github/workflows/check.yml",
            """jobs:
  x:
    steps:
      - run: 'soldr cargo build -j1 # ci-lint: allow GEN-012 device'
      - run: 'soldr build -j1; echo "# ci-lint: allow GEN-012 fake"'
      - run: 'export CARGO_BUILD_JOBS=1 # ci-lint: allow GEN-012 device'
      - run: 'export RUST_TEST_THREADS=1 # ci-lint: allow RUST-017 device'
""",
        )
        self.assertEqual([5], [f.line for f in check_gen_012(self.root)])

        self.assertFalse(check_rust_017(self.root))

    def test_flow_run(self) -> None:
        self.write(
            ".github/workflows/check.yml",
            """jobs:
  x:
    steps:
      - {run: soldr --no-cache cargo build -j1}
      - {run: 'soldr build -j1 # ci-lint: allow GEN-012 device'}
      - {run: 'echo "soldr --no-cache build -j1"'}
""",
        )
        for check in (check_gen_012, check_gen_048):
            self.assertEqual([4], [f.line for f in check(self.root)])
        self.assertEqual([4], [f.line for f in check_cache_010(self.ci, self.root)])

    def test_subshell_directory(self) -> None:
        self.write("lib/.cargo/config.toml", "[build]\njobs = 1")
        self.write("tools/check.sh", "soldr build --no-cache")
        self.workflow("(cd lib && echo ok); bash tools/check.sh; soldr build")
        self.assertFalse(check_gen_012(self.root))
        self.assertEqual(["tools/check.sh"], [f.path for f in check_gen_048(self.root)])
        self.workflow("(cd lib && soldr build); bash tools/check.sh")
        self.assertEqual(["lib/.cargo/config.toml"], [f.path for f in check_gen_012(self.root)])
        self.assertEqual(["tools/check.sh"], [f.path for f in check_gen_048(self.root)])

    def test_nextest_capture_tail(self) -> None:
        for flag in ("--nocapture", "--no-capture"):
            with self.subTest(flag=flag):
                cmd = f"soldr cargo nextest run -- {flag}"
                self.workflow(cmd)
                self.assertEqual(1, len(check_rust_017(self.root)))
                self.workflow(cmd + " # ci-lint: allow RUST-017 exclusive device")
                self.assertFalse(check_rust_017(self.root))

    def test_nextest_local_jobs(self) -> None:
        for cmd in (
            "soldr cargo nextest run",
            "soldr nextest run",
            "soldr cargo +nightly nextest -P ci r",
            "soldr ci-test --",
            "soldr test --",
        ):
            with self.subTest(cmd=cmd):
                self.workflow(f"""{cmd} --jobs=4
          {cmd} --jobs=1
          {cmd} --jobs 1 # ci-lint: allow RUST-017 exclusive device
          {cmd} --jobs=1 # ci-lint: allow GEN-012 low memory""")
                self.assertFalse(check_gen_012(self.root))
                self.assertEqual(2, len(check_rust_017(self.root)))

    def test_nextest_global_jobs(self) -> None:
        self.workflow("""soldr --jobs 1 cargo nextest run --jobs 4
          soldr --jobs=4 nextest r -j4
          soldr test -- --build-jobs=1
          soldr cargo nextest list --build-jobs 1
          soldr cargo nextest run -- --jobs=1
          soldr cargo run -- other nextest run --jobs 1""")
        self.assertEqual([5, 6, 7, 8], [f.line for f in check_gen_012(self.root)])
        self.assertFalse(check_rust_017(self.root))

    def test_cargo_short_test(self) -> None:
        self.workflow("""soldr cargo t -j1 -- --test-threads 1
          soldr cargo +nightly --color always t -- --nocapture
          soldr cargo t -- --jobs 1
          soldr cargo nextest r --test-threads 1""")
        self.assertEqual([5], [f.line for f in check_gen_012(self.root)])
        self.assertEqual(3, len(check_rust_017(self.root)))

    def test_python_putenv(self) -> None:
        self.workflow("python3 ci/build.py")
        self.write(
            "ci/build.py",
            """import os, subprocess
from os import putenv as put
import os as system
os.putenv("SOLDR_CACHE_ENABLED", "0")
os.putenv("CARGO_BUILD_JOBS", "2")
system.putenv("ZCCACHE_FRONTEND_JOBS", "1")
put("RUST_TEST_THREADS", "1")
os.unsetenv("SOLDR_CACHE_ENABLED")
os.putenv("SOLDR_CACHE_ENABLED", "1")
other.putenv("SOLDR_CACHE_ENABLED", "0")
os.putenv("ZCCACHE_FRONTEND_JOBS", "adaptive")
subprocess.run(["soldr", "cargo", "test"], check=True)
""",
        )
        self.assertEqual([4], [f.line for f in check_gen_048(self.root)])
        self.assertEqual([4], [f.line for f in check_cache_010(self.ci, self.root)])
        self.assertEqual([5, 6], [f.line for f in check_gen_012(self.root)])
        self.assertEqual([7], [f.line for f in check_rust_017(self.root)])

    def test_python_bytes_environment(self) -> None:
        self.workflow("python3 ci/build.py")
        self.write(
            "ci/build.py",
            """import os
os.putenv(b"SOLDR_CACHE_ENABLED", b"0")
os.environb[b"ZCCACHE_FRONTEND_JOBS"] = b"1"
os.environb.update({b"RUST_TEST_THREADS": b"1"})
os.environ |= {"CARGO_BUILD_JOBS": "1"}
os.unsetenv(b"SOLDR_CACHE_ENABLED")
os.putenv(b"SOLDR_CACHE_ENABLED", b"1")
""",
        )
        self.assertEqual([2], [f.line for f in check_gen_048(self.root)])
        self.assertEqual([2], [f.line for f in check_cache_010(self.ci, self.root)])
        self.assertEqual([3, 5], [f.line for f in check_gen_012(self.root)])
        self.assertEqual([4], [f.line for f in check_rust_017(self.root)])

    def test_command_builtin(self) -> None:
        self.workflow("""command soldr cargo build -j1
          command soldr cargo nextest run --no-capture
          command -- soldr --no-cache build
          command -p -- env SOLDR_CACHE_ENABLED=0 soldr build
          builtin command soldr test -- --jobs=1
          command -v soldr cargo build -j1
          command -V soldr --no-cache cargo test -- --nocapture
          command -pv env SOLDR_CACHE_ENABLED=0 soldr build
          command soldr cargo run -- tool -j1 --no-cache""")
        self.assertEqual([5], [f.line for f in check_gen_012(self.root)])
        self.assertEqual(2, len(check_rust_017(self.root)))
        self.assertEqual([7, 8], [f.line for f in check_gen_048(self.root)])
        self.assertEqual([7, 8], sorted(f.line for f in check_cache_010(self.ci, self.root)))

    def test_mapping_union(self) -> None:
        self.workflow("python3 ci/build.py")
        self.write(
            "ci/build.py",
            """import os, subprocess
subprocess.run(["soldr", "cargo", "nextest", "run"], env=os.environ | {
    "SOLDR_CACHE_ENABLED": "0",
    "CARGO_BUILD_JOBS": "1",
    "ZCCACHE_FRONTEND_JOBS": "1",
    "NEXTEST_TEST_THREADS": "1",
})
extra_env = os.environ | dict(SOLDR_NATIVE_CACHE="0") | {"SOLDR_NATIVE_CACHE":"1"}
subprocess.run(["soldr","build"], env=dict(os.environ | {"SOLDR_CACHE_ENABLED":"0"}, SOLDR_CACHE_ENABLED="1"))
subprocess.run(["soldr","build"], env={**{"CARGO_BUILD_JOBS":"1"}, "CARGO_BUILD_JOBS":""})
unrelated = {"SOLDR_CACHE_ENABLED":"0"} | {}
""",
        )
        self.assertEqual([3], [f.line for f in check_gen_048(self.root)])
        self.assertEqual([3], [f.line for f in check_cache_010(self.ci, self.root)])
        self.assertEqual([4, 5], [f.line for f in check_gen_012(self.root)])
        self.assertEqual([6], [f.line for f in check_rust_017(self.root)])

    def test_grouped_jobs(self) -> None:
        self.workflow("""soldr cargo build -vj1
          soldr cargo check -qrj 2
          soldr cargo t -vvj=$N
          soldr cargo nextest run -vj1
          soldr nextest r -rj 1
          soldr cargo nextest run -vj4
          soldr nextest run -vj1 # ci-lint: allow RUST-017 exclusive device
          soldr cargo build -pjob -Fvj1
          soldr cargo nextest run -Etestj1
          soldr cargo run -- tool -vj1
          other -vj1""")
        self.assertEqual([5, 6, 7], [f.line for f in check_gen_012(self.root)])
        self.assertEqual(2, len(check_rust_017(self.root)))

    def test_literal_fallback(self) -> None:
        self.workflow("""export SOLDR_CACHE_ENABLED=${SOLDR_CACHE_ENABLED:-0}
          export SOLDR_NATIVE_CACHE="${CACHE_DEFAULT-off}"
          export SOLDR_PATH_REMAP=${REMAP:=false}
          export ZCCACHE_DISABLE=${DISABLE:-1}
          export NEXTEST_TEST_THREADS=${THREADS:-1}
          export SOLDR_CACHE_ENABLED=${CACHE_DEFAULT:-1}
          export ZCCACHE_DISABLE=${DISABLE:-0}
          echo 'SOLDR_CACHE_ENABLED=${CACHE_DEFAULT:-0}'
          unset SOLDR_CACHE_ENABLED
          export SOLDR_CACHE_ENABLED='${CACHE_DEFAULT:-0}'
          export SOLDR_CACHE_ENABLED=${CACHE_DEFAULT:-$DYNAMIC}
          soldr lint""")
        self.assertEqual([5, 6, 7], [f.line for f in check_gen_048(self.root)])
        self.assertEqual([5, 6, 7, 8], sorted(f.line for f in check_cache_010(self.ci, self.root)))
        self.assertEqual(1, len(check_rust_017(self.root)))

    def test_fallback_quotes(self) -> None:
        self.workflow(r"""export SOLDR_CACHE_ENABLED=${CACHE:-0}; echo '${CACHE:-0}'
          export 'SOLDR_CACHE_ENABLED=${CACHE:-0}'
          echo 'SOLDR_CACHE_ENABLED=${CACHE:-0}' >> "$GITHUB_ENV"
          export SOLDR_CACHE_ENABLED=\${CACHE:-0}
          echo "SOLDR_CACHE_ENABLED=${CACHE:-0}" >> "$GITHUB_ENV"
          bash -c 'export SOLDR_CACHE_ENABLED=${CACHE:-0}; soldr lint'""")
        self.assertEqual([5, 9, 10], [f.line for f in check_gen_048(self.root)])
        self.assertEqual([5, 9, 10], sorted(f.line for f in check_cache_010(self.ci, self.root)))

    def test_shell_options(self) -> None:
        shells = (
            "bash -ceu",
            "bash -euc",
            "bash -uce",
            "bash -c -eu",
            "bash -c --",
            "bash -ceuo pipefail",
            "bash -o pipefail -ce",
            "sh -ce",
            "dash -c",
            "bash --norc -c",
            "bash -c 'sh -c \"{}\"'",
        )
        cmd = "SOLDR_CACHE_ENABLED=0 soldr cargo test -j1 -- --test-threads=1"
        commands = [s.format(cmd) if "{}" in s else f"{s} '{cmd}'" for s in shells]
        commands += [f"{s} '{cmd}'" for s in ("bash --norc", "bash script.sh -c", "sh -- -c", "bash -nc", "echo")]
        self.workflow("\n          ".join(commands))
        expected = list(range(5, 5 + len(shells)))
        for check in (check_gen_012, check_gen_048):
            self.assertEqual(expected, [f.line for f in check(self.root)])
        self.assertEqual(expected, sorted(f.line for f in check_cache_010(self.ci, self.root)))
        self.assertEqual(len(expected), len(check_rust_017(self.root)))

    def test_copied_mapping(self) -> None:
        self.workflow("python3 ci/build.py")
        self.write(
            "ci/build.py",
            """import os, subprocess
child = os.environ.copy()
child["SOLDR_CACHE_ENABLED"] = "0"
child.update(CARGO_BUILD_JOBS="1")
child |= {"NEXTEST_TEST_THREADS":"1"}
subprocess.run(["soldr","cargo","test"], env=child)
child = {}
child["SOLDR_CACHE_ENABLED"] = "0"
def build():
    options: dict[str,str] = dict(os.environ)
    options["ZCCACHE_FRONTEND_JOBS"] = "1"
    subprocess.run(["soldr","build"], env=options)
def unrelated():
    options = {}
    options.update(SOLDR_CACHE_ENABLED="0")
    child = options.copy()
    child["SOLDR_CACHE_ENABLED"] = "0"
""",
        )
        self.assertEqual([3], [f.line for f in check_gen_048(self.root)])
        self.assertEqual([3], [f.line for f in check_cache_010(self.ci, self.root)])
        self.assertEqual([4, 11], [f.line for f in check_gen_012(self.root)])
        self.assertEqual([5], [f.line for f in check_rust_017(self.root)])

    def test_update_order(self) -> None:
        self.workflow("python3 ci/build.py")
        self.write(
            "ci/build.py",
            """import os
os.environ.update({"SOLDR_CACHE_ENABLED":"0"}, SOLDR_CACHE_ENABLED="1")
os.environ.update({"SOLDR_NATIVE_CACHE":"1"}, SOLDR_NATIVE_CACHE="0")
os.environ.update({"RUST_TEST_THREADS":"1"}, **{"RUST_TEST_THREADS":"4"})
os.environ.update({"ZCCACHE_FRONTEND_JOBS":"1"}, ZCCACHE_FRONTEND_JOBS="adaptive")
""",
        )
        self.assertEqual([3], [f.line for f in check_gen_048(self.root)])
        self.assertEqual([3], [f.line for f in check_cache_010(self.ci, self.root)])
        self.assertFalse(check_gen_012(self.root))
        self.assertFalse(check_rust_017(self.root))

    def test_frontend_append(self) -> None:
        self.workflow(r"""export RUSTFLAGS='-Zunstable-options --jobs-frontend=1'
          export RUSTFLAGS+=" -Zthreads=1"
          export CARGO_ENCODED_RUSTFLAGS=$'-Zunstable-options\x1f--jobs-frontend\x1f2'
          CARGO_ENCODED_RUSTFLAGS+=$'\037-Zthreads=4'
          export CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_RUSTFLAGS+=" --jobs-frontend 1"
          export RUSTFLAGS+=" -Cdebuginfo=0"
          export OTHER_FLAGS+=" --jobs-frontend 1"
          echo 'RUSTFLAGS+=-Zthreads=1'
          soldr cargo check""")
        self.assertEqual([5, 6, 7, 8, 9], [f.line for f in check_gen_012(self.root)])

    def test_unpacked_environment_copy(self) -> None:
        self.workflow("python3 ci/build.py")
        self.write(
            "ci/build.py",
            """import os, subprocess
for_build = {**os.environ}
for_build["SOLDR_CACHE_ENABLED"] = "0"
subprocess.run(["soldr", "build"], env=for_build)
for_test = dict(**os.environ)
for_test.update(SOLDR_NATIVE_CACHE="0")
subprocess.run(["soldr", "test"], env=for_test)
unrelated = {**settings}
unrelated["SOLDR_CACHE_ENABLED"] = "0"
other = dict(**settings)
other.update(SOLDR_NATIVE_CACHE="0")
""",
        )
        self.assertEqual([3, 6], [f.line for f in check_gen_048(self.root)])
        self.assertEqual([3, 6], sorted(f.line for f in check_cache_010(self.ci, self.root)))

    def test_launcher_options(self) -> None:
        wrappers = (
            "env -C .",
            "env -C.",
            "env --chdir=.",
            "env --chdir .",
            "env -iC .",
            "env -a alias -u SOLDR_JOBS --",
            "command -p -- env -C .",
            "exec -a alias env",
            "exec -laalias env",
            "timeout 60 env",
            "time env",
            "nice -n 5 env",
            "timeout -k 5 60 env",
            "env -S 'env -C .'",
        )
        cmd = "SOLDR_CACHE_ENABLED=0 soldr cargo test -j1 -- --test-threads=1"
        self.workflow("\n          ".join(f"{prefix} {cmd}" for prefix in wrappers))
        expected = list(range(5, 5 + len(wrappers)))
        for check in (check_gen_012, check_gen_048):
            self.assertEqual(expected, [f.line for f in check(self.root)])
        self.assertEqual(expected, sorted(f.line for f in check_cache_010(self.ci, self.root)))
        self.assertEqual(len(expected), len(check_rust_017(self.root)))

    def test_launcher_assignments(self) -> None:
        self.workflow("""timeout 60 env SOLDR_CACHE_ENABLED=0 soldr status --json
          time env CARGO_BUILD_JOBS=1 RUST_TEST_THREADS=1 soldr cargo test
          time env ZCCACHE_FRONTEND_JOBS=1 soldr cargo build
          command -v env SOLDR_CACHE_ENABLED=0 soldr build -j1
          env -u CARGO_BUILD_JOBS --unset=SOLDR_CACHE_ENABLED soldr build
          env -a SOLDR_CACHE_ENABLED=0 soldr build
          exec -a CARGO_BUILD_JOBS=1 soldr build
          env -C . soldr cargo run -- env SOLDR_CACHE_ENABLED=0 tool -j1
          echo env SOLDR_CACHE_ENABLED=0 soldr build -j1""")
        self.assertEqual([5], [f.line for f in check_gen_048(self.root)])
        self.assertEqual([5], [f.line for f in check_cache_010(self.ci, self.root)])
        self.assertEqual([6, 7], [f.line for f in check_gen_012(self.root)])
        self.assertEqual([6], [f.line for f in check_rust_017(self.root)])

    def test_launcher_directory(self) -> None:
        self.write("lib/.cargo/config.toml", "[build]\njobs=1")
        self.write("lib/tools/run.sh", "soldr --no-cache build")
        self.workflow("env -C lib echo ok; soldr build")
        self.assertFalse(check_gen_012(self.root))
        for cmd in (
            "env -C lib soldr build",
            "timeout 60 env --chdir lib soldr cargo check",
            "env -Clib bash -c 'soldr build'",
            "env -C lib env -C tools bash run.sh",
        ):
            with self.subTest(cmd=cmd):
                self.workflow(cmd)
                self.assertEqual(["lib/.cargo/config.toml"], [f.path for f in check_gen_012(self.root)])
        self.assertEqual(["lib/tools/run.sh"], [f.path for f in check_gen_048(self.root)])

    def test_iterable_writes(self) -> None:
        self.workflow("python3 ci/build.py")
        self.write(
            "ci/build.py",
            """import os, subprocess
os.environ.setdefault("RUSTFLAGS", "")
os.environ["RUSTFLAGS"] += " -Zthreads=1"
os.environ.update([("SOLDR_CACHE_ENABLED", "0")])
child = os.environ.copy()
child.update((("ZCCACHE_FRONTEND_JOBS","1"), ("RUST_TEST_THREADS","1")))
child.update([["SOLDR_NATIVE_CACHE","0"], ["SOLDR_NATIVE_CACHE","1"]])
child.update([("SOLDR_CACHE_ENABLED","0")], SOLDR_CACHE_ENABLED="1")
child["CARGO_ENCODED_RUSTFLAGS"] += "\\x1f--jobs-frontend=1"
other.update([("SOLDR_CACHE_ENABLED","0")])
other["RUSTFLAGS"] += " -Zthreads=1"
subprocess.run(["soldr","cargo","build"], env=child)
""",
        )
        self.assertEqual([3, 6, 9], [f.line for f in check_gen_012(self.root)])
        self.assertEqual([4], [f.line for f in check_gen_048(self.root)])
        self.assertEqual([4], [f.line for f in check_cache_010(self.ci, self.root)])
        self.assertEqual([6], [f.line for f in check_rust_017(self.root)])

    def test_launcher_split_string(self) -> None:
        self.workflow("""env -S 'soldr --no-cache cargo build -j1'
          env --split-string='SOLDR_CACHE_ENABLED=0 soldr cargo test -- --test-threads=1'
          env -S 'soldr cargo run -- other --no-cache -j1'
          env --help SOLDR_CACHE_ENABLED=0 soldr --no-cache build -j1""")
        self.assertEqual([5, 6], [f.line for f in check_gen_048(self.root)])
        self.assertEqual([5, 6], sorted(f.line for f in check_cache_010(self.ci, self.root)))
        self.assertEqual([5], [f.line for f in check_gen_012(self.root)])
        self.assertEqual(1, len(check_rust_017(self.root)))

    def test_launcher_overrides(self) -> None:
        self.workflow("""SOLDR_CACHE_ENABLED=0 env -u SOLDR_CACHE_ENABLED soldr build
          env CARGO_BUILD_JOBS=1 env --unset=CARGO_BUILD_JOBS soldr build
          SOLDR_CACHE_ENABLED=0 env -i soldr build
          SOLDR_CACHE_ENABLED=0 exec -c soldr build
          env SOLDR_CACHE_ENABLED=0 SOLDR_CACHE_ENABLED=1 soldr build
          env RUST_TEST_THREADS=1 env --ignore-environment soldr test""")
        self.assertFalse(check_gen_048(self.root))
        self.assertFalse(check_cache_010(self.ci, self.root))
        self.assertFalse(check_gen_012(self.root))
        self.assertFalse(check_rust_017(self.root))

    def test_launcher_output(self) -> None:
        self.workflow(r"""command printf '%s\n' SOLDR_CACHE_ENABLED=0 >> "$GITHUB_ENV"
          command printf '%s\n' SOLDR_CACHE_ENABLED=0""")
        self.assertEqual([5], [f.line for f in check_gen_048(self.root)])

    def test_launcher_shell_directory(self) -> None:
        self.write("lib/nested/tools/run.sh", "soldr build -j1")
        self.write("tools/run.sh", "soldr --no-cache build")
        self.workflow("env -C lib sh -c 'cd nested && bash tools/run.sh'; bash tools/run.sh")
        self.assertEqual(["lib/nested/tools/run.sh"], [f.path for f in check_gen_012(self.root)])
        self.assertEqual(["tools/run.sh"], [f.path for f in check_gen_048(self.root)])

    def test_redirect_segments(self) -> None:
        cmd = "soldr --no-cache cargo test -j1 -- --test-threads=1"
        prefixes = (
            "2>&1",
            ">build.log",
            "2> errors.log",
            ">>'build log'",
            "< /dev/null",
            "&>output",
            "3>&- 2>&1",
            "true && 2>&1",
            "true&&2>&1",
            "env -C . 2>&1",
        )
        lines = [f"{prefix} {cmd}" for prefix in prefixes]
        lines += [
            f"echo '2>&1 {cmd}'",
            f"echo '>build.log' {cmd}",
            f"'>build.log' {cmd}",
            "soldr cargo build >'-j1'",
            "soldr cargo build 2> --no-cache",
            "soldr cargo run -- other 2>&1 -j1 --no-cache",
            "echo '2>&1' soldr build -j1",
        ]
        self.workflow("\n          ".join(lines))
        expected = list(range(5, 5 + len(prefixes)))
        for check in (check_gen_012, check_gen_048):
            self.assertEqual(expected, [f.line for f in check(self.root)])
        self.assertEqual(expected, sorted(f.line for f in check_cache_010(self.ci, self.root)))
        self.assertEqual(len(expected), len(check_rust_017(self.root)))

    def test_explicit_mapping(self) -> None:
        self.workflow("python3 ci/build.py")
        self.write(
            "ci/build.py",
            """import os, subprocess
child = {"PATH": os.environ["PATH"], "HOME": os.environ["HOME"]}
child["SOLDR_CACHE_ENABLED"] = "0"
child["RUST_TEST_THREADS"] = "1"
child["CARGO_BUILD_JOBS"] = "1"
subprocess.run(["soldr", "cargo", "test"], env=child, check=True)
child = {"SOLDR_CACHE_ENABLED": "0"}
other.run(["other"], env=child)
def unrelated():
    child = {"SOLDR_CACHE_ENABLED": "0"}
    child["CARGO_BUILD_JOBS"] = "1"
def build():
    options: dict[str, str] = dict(SOLDR_NATIVE_CACHE="0")
    options.update(ZCCACHE_FRONTEND_JOBS="1")
    subprocess.Popen(["soldr","build"], env=options)
""",
        )
        self.assertEqual([3, 13], [f.line for f in check_gen_048(self.root)])
        self.assertEqual([3, 13], sorted(f.line for f in check_cache_010(self.ci, self.root)))
        self.assertEqual([5, 14], [f.line for f in check_gen_012(self.root)])
        self.assertEqual([4], [f.line for f in check_rust_017(self.root)])

    def test_subprocess_directory(self) -> None:
        self.workflow("python3 ci/build.py")
        config = '[build]\njobs = 1\n[env]\nRUST_TEST_THREADS = "1"'
        for name in ("sub", "sibling", "sub/nested"):
            self.write(f"{name}/.cargo/config.toml", config)
        self.write(
            "ci/build.py",
            """import subprocess
subprocess.run(["soldr", "cargo", "test"], cwd="sub", check=True)
subprocess.run(["soldr", "cargo", "test"])
subprocess.run(["echo", "ok"], cwd="sibling")
""",
        )
        for check in (check_gen_012, check_rust_017):
            self.assertEqual(["sub/.cargo/config.toml"], [f.path for f in check(self.root)])
        self.write(
            "ci/build.py",
            """import subprocess
subprocess.check_call(["sh","-c","soldr cargo check"], cwd="sub/nested")
""",
        )
        self.assertEqual(
            ["sub/.cargo/config.toml", "sub/nested/.cargo/config.toml"], [f.path for f in check_gen_012(self.root)]
        )

    def test_explicit_mapping_lifetime(self) -> None:
        self.workflow("python3 ci/build.py")
        self.write(
            "ci/build.py",
            """import subprocess
child = {}
child["SOLDR_CACHE_ENABLED"] = "0"
child |= {"PATH": "."}
subprocess.run(["soldr","build"], env=child)
child["CARGO_BUILD_JOBS"] = "1"
other = {}
subprocess.run(["soldr","build"], env=other)
other["SOLDR_NATIVE_CACHE"] = "0"
""",
        )
        self.assertEqual([3], [f.line for f in check_gen_048(self.root)])
        self.assertFalse(check_gen_012(self.root))

    def test_buffering_and_functions(self) -> None:
        cmd = "soldr --no-cache cargo test -j1 -- --test-threads=1"
        lines = [
            f"stdbuf -oL {cmd}",
            f"stdbuf -i 0 -o L -e0 -- {cmd}",
            f"stdbuf --output=L --error 0 {cmd}",
            f"build() {{ {cmd}; }}; build",
            f"function build {{ {cmd}; }}; build",
            f"true && build () {{ {cmd}; }}; build",
            f"echo 'build() {{ {cmd}; }}; build'",
            f"echo 'stdbuf -oL {cmd}'",
            f"soldr cargo run -- other stdbuf -oL {cmd}",
            f"stdbuf -oL echo {cmd}",
            f"echo 'build()' '{{' {cmd}",
        ]
        self.workflow("\n          ".join(lines))
        expected = list(range(5, 11))
        for check in (check_gen_012, check_gen_048):
            self.assertEqual(expected, [f.line for f in check(self.root)])
        self.assertEqual(expected, sorted(f.line for f in check_cache_010(self.ci, self.root)))
        self.assertEqual(len(expected), len(check_rust_017(self.root)))

    def test_literal_python_shell(self) -> None:
        self.workflow("python3 ci/build.py")
        self.write(
            "ci/build.py",
            """import subprocess
from subprocess import check_call as launch
subprocess.run(
    "SOLDR_CACHE_ENABLED=0 CARGO_BUILD_JOBS=1 "
    "RUST_TEST_THREADS=1 soldr cargo test",
    shell=True, check=True)
subprocess.Popen('RUSTFLAGS="-Zthreads=1" soldr cargo check', shell=True)
launch(args="SOLDR_NATIVE_CACHE=0 soldr build", shell=True)
subprocess.run(["echo", "SOLDR_CACHE_ENABLED=0 soldr cargo test"], check=True)
subprocess.run("echo 'SOLDR_CACHE_ENABLED=0 soldr build'",shell=True)
subprocess.run("SOLDR_CACHE_ENABLED=0 soldr build",shell=False)
other.run("SOLDR_CACHE_ENABLED=0 soldr build",shell=True)
""",
        )
        self.assertEqual([3, 7], [f.line for f in check_gen_012(self.root)])
        self.assertEqual([3, 8], [f.line for f in check_gen_048(self.root)])
        self.assertEqual([3, 8], sorted(f.line for f in check_cache_010(self.ci, self.root)))
        self.assertEqual([3], [f.line for f in check_rust_017(self.root)])

    def test_exact_destination(self) -> None:
        self.workflow(r"""echo SOLDR_CACHE_ENABLED=0 >> "${GITHUB_ENV}.bak"
          echo SOLDR_CACHE_ENABLED=0 >> "$GITHUB_ENV.bak"
          echo SOLDR_CACHE_ENABLED=0 >> '$GITHUB_ENV'
          echo SOLDR_CACHE_ENABLED=0 >> "$GITHUB_ENV_COPY"
          echo SOLDR_CACHE_ENABLED=0 >> "prefix/${GITHUB_ENV}"
          echo SOLDR_CACHE_ENABLED=0 >> "$GITHUB_ENV"
          echo SOLDR_CACHE_ENABLED=0 >> ${GITHUB_ENV}
          printf '%s\n' SOLDR_CACHE_ENABLED=0 >> "$GITHUB_ENV"
          echo SOLDR_CACHE_ENABLED=0 2>> "$GITHUB_ENV"
          echo SOLDR_CACHE_ENABLED=0 >> "$GITHUB_ENV" > /dev/null
          soldr cargo test""")
        self.assertEqual([10, 11, 12], [f.line for f in check_gen_048(self.root)])
        self.assertEqual([10, 11, 12], sorted(f.line for f in check_cache_010(self.ci, self.root)))

    def test_exact_out_file_destination(self) -> None:
        self.workflow(r"""echo SOLDR_CACHE_ENABLED=0 | Out-File -Append -FilePath prefix/$env:GITHUB_ENV
          echo SOLDR_CACHE_ENABLED=0; echo ok | Out-File -Append -FilePath "$env:GITHUB_ENV"
          echo SOLDR_CACHE_ENABLED=0 | Out-File -Append "$env:GITHUB_ENV.bak"
          echo SOLDR_CACHE_ENABLED=0 | Out-File -Append -FilePath "$env:GITHUB_ENV"
          Write-Output SOLDR_CACHE_ENABLED=0 | Out-File -Encoding utf8 -Append $env:GITHUB_ENV
          echo 'SOLDR_CACHE_ENABLED=0 | Out-File -Append $env:GITHUB_ENV'""")
        self.assertEqual([8, 9], [f.line for f in check_gen_048(self.root)])
        self.assertEqual([8, 9], sorted(f.line for f in check_cache_010(self.ci, self.root)))

    def test_group_writes(self) -> None:
        self.workflow("bash ci/setup.sh")
        self.write(
            "ci/setup.sh",
            r"""echo SOLDR_CACHE_ENABLED=0
{
  echo SOLDR_CACHE_ENABLED=0
  echo CARGO_BUILD_JOBS=1
  echo RUST_TEST_THREADS=1
  echo SOLDR_NATIVE_CACHE=0 > /dev/null
  echo CARGO_BUILD_JOBS=2 | cat
  { echo SOLDR_PATH_REMAP=off; } >> "${GITHUB_ENV}.bak"
  printf '%s\n' ZCCACHE_FRONTEND_JOBS=1
} >> "$GITHUB_ENV"
echo SOLDR_CACHE_ENABLED=0
{ echo SOLDR_NATIVE_CACHE=0; echo CARGO_BUILD_JOBS=3; } >> ${GITHUB_ENV}
{ echo SOLDR_NATIVE_CACHE=0 >> "$GITHUB_ENV"; } >other
""",
        )
        self.assertEqual([3, 12, 13], [f.line for f in check_gen_048(self.root)])
        self.assertEqual([3, 12, 13], sorted(f.line for f in check_cache_010(self.ci, self.root)))
        self.assertEqual([4, 9, 12], [f.line for f in check_gen_012(self.root)])
        self.assertEqual([5], [f.line for f in check_rust_017(self.root)])

    def test_tee_writes(self) -> None:
        self.workflow(r"""echo SOLDR_CACHE_ENABLED=0 | tee -a "$GITHUB_ENV"
          printf '%s\n' CARGO_BUILD_JOBS=1 | tee --append ${GITHUB_ENV} >/dev/null
          { echo RUST_TEST_THREADS=1; } | tee -a "$GITHUB_ENV"
          echo SOLDR_NATIVE_CACHE=0 | tee -a "${GITHUB_ENV}.bak"
          echo SOLDR_NATIVE_CACHE=0 | tee -a '$GITHUB_ENV'
          echo SOLDR_NATIVE_CACHE=0 >/dev/null | tee -a "$GITHUB_ENV"
          echo 'SOLDR_NATIVE_CACHE=0 | tee -a "$GITHUB_ENV"'
          echo SOLDR_CACHE_ENABLED=0; echo ok | tee -a "$GITHUB_ENV" """)
        self.assertEqual([5], [f.line for f in check_gen_048(self.root)])
        self.assertEqual([5], [f.line for f in check_cache_010(self.ci, self.root)])
        self.assertEqual([6], [f.line for f in check_gen_012(self.root)])
        self.assertEqual(1, len(check_rust_017(self.root)))

    def test_posix_case(self) -> None:
        self.workflow("""export cargo_build_jobs=1
          export soldr_cache_enabled=0
          export rust_test_threads=1
          env Soldr_Native_Cache=0 RustFlags=-Zthreads=1 soldr build
          echo soldr_cache_enabled=0 >> "$GITHUB_ENV"
          export CARGO_BUILD_JOBS=1
          export SOLDR_CACHE_ENABLED=0
          export RUST_TEST_THREADS=1""")
        self.assertEqual([10], [f.line for f in check_gen_012(self.root)])
        self.assertEqual([11], [f.line for f in check_gen_048(self.root)])
        self.assertEqual([11], [f.line for f in check_cache_010(self.ci, self.root)])
        self.assertEqual(1, len(check_rust_017(self.root)))

    def test_subshell_group_writes(self) -> None:
        self.workflow("""(echo SOLDR_CACHE_ENABLED=0) >> "$GITHUB_ENV"
          {
            (echo SOLDR_CACHE_ENABLED=0) > /dev/null
            saved=$(echo SOLDR_NATIVE_CACHE=0)
          } >> "$GITHUB_ENV" """)
        self.assertEqual([5], [f.line for f in check_gen_048(self.root)])
        self.assertEqual([5], [f.line for f in check_cache_010(self.ci, self.root)])

    def test_function_and_split_group_writes(self) -> None:
        self.workflow("""setup() { echo SOLDR_CACHE_ENABLED=0; } >> "$GITHUB_ENV"
          setup
          echo SOLDR_NATIVE_CACHE=0 |
            tee -a "$GITHUB_ENV"
          echo SOLDR_NATIVE_CACHE=0 |
            tee -a other""")
        self.assertEqual([5, 7], [f.line for f in check_gen_048(self.root)])
        self.assertEqual([5, 7], sorted(f.line for f in check_cache_010(self.ci, self.root)))

    def test_followup_case(self) -> None:
        self.workflow("""case "$RUNNER_OS" in
            Linux) SOLDR_CACHE_ENABLED=0 soldr cargo build -j1 ;;
            Darwin|BSD) ZCCACHE_FRONTEND_JOBS=1 soldr cargo nextest run --jobs 1 ;;
            *) echo 'Linux) soldr cargo build -j1' ;;
          esac""")
        self.assertEqual([6, 7], [f.line for f in check_gen_012(self.root)])
        self.assertEqual([6], [f.line for f in check_gen_048(self.root)])
        self.assertEqual([6], [f.line for f in check_cache_010(self.ci, self.root)])
        self.assertEqual(1, len(check_rust_017(self.root)))

    def test_followup_pipeline(self) -> None:
        self.workflow("""soldr cargo build -j1 |
            tee build.log; soldr cargo test -j1 # ci-lint: allow GEN-012 test-only memory limit
          soldr cargo nextest run -j1 |
            tee log; soldr test -- --test-threads=1 # ci-lint: allow RUST-017 device""")
        self.assertEqual([5], [f.line for f in check_gen_012(self.root)])
        self.assertEqual(1, len(check_rust_017(self.root)))

    def test_followup_container(self) -> None:
        self.write(
            ".github/workflows/release.yml",
            """jobs:
  release:
    container:
      image: ubuntu:24.04
      env:
        SOLDR_CACHE_ENABLED: "0"
        CARGO_BUILD_JOBS: "1"
        ZCCACHE_FRONTEND_JOBS: "1"
        NEXTEST_TEST_THREADS: "1"
    services:
      db:
        image: postgres
        env: {SOLDR_CACHE_ENABLED: "0", CARGO_BUILD_JOBS: "1", RUST_TEST_THREADS: "1"}
    steps:
      - run: soldr cargo test
""",
        )
        self.assertEqual([7, 8], [f.line for f in check_gen_012(self.root)])
        self.assertEqual([6], [f.line for f in check_gen_048(self.root)])
        self.assertEqual([6], [f.line for f in check_cache_010(self.ci, self.root)])
        self.assertEqual([9], [f.line for f in check_rust_017(self.root)])

    def test_followup_printf(self) -> None:
        self.workflow(r"""printf 'SOLDR_CACHE_ENABLED=%d\n' 0 >> "$GITHUB_ENV"
          printf '%s=%i\n' SOLDR_NATIVE_CACHE 0 >> "$GITHUB_ENV"
          printf 'SOLDR_CACHE_ENABLED=%d\n' 1 >> "$GITHUB_ENV"
          printf 'SOLDR_CACHE_ENABLED=%d\n' 0""")
        self.assertEqual([5, 6], [f.line for f in check_gen_048(self.root)])

    def test_followup_tee(self) -> None:
        self.workflow("""echo SOLDR_CACHE_ENABLED=0 | tee -a build.log "$GITHUB_ENV"
          echo SOLDR_NATIVE_CACHE=0 |
            tee "other log" ${GITHUB_ENV}
          echo SOLDR_NATIVE_CACHE=0 | tee log '${GITHUB_ENV}'
          echo SOLDR_NATIVE_CACHE=0 | tee log; echo "$GITHUB_ENV" """)
        self.assertEqual([5, 6], [f.line for f in check_gen_048(self.root)])

    def test_followup_heredoc(self) -> None:
        self.workflow("bash ci/setup.sh")
        self.write(
            "ci/setup.sh",
            """cat <<'END' >> "${GITHUB_ENV}.bak"
SOLDR_CACHE_ENABLED=0
RUST_TEST_THREADS=1
CARGO_BUILD_JOBS=1
soldr build -j1
END
cat >> "$GITHUB_ENV" <<'END'
SOLDR_CACHE_ENABLED=0
RUST_TEST_THREADS=1
CARGO_BUILD_JOBS=1
END
""",
        )
        self.assertEqual([8], [f.line for f in check_gen_048(self.root)])
        self.assertEqual([8], [f.line for f in check_cache_010(self.ci, self.root)])
        self.assertEqual([9], [f.line for f in check_rust_017(self.root)])
        self.assertEqual([10], [f.line for f in check_gen_012(self.root)])

    def test_followup_data(self) -> None:
        self.workflow("""cat <<'EOF' >> "${GITHUB_ENV}.bak"
          soldr cargo nextest run --jobs 1
          SOLDR_CACHE_ENABLED=0
          EOF
          echo SOLDR_CACHE_ENABLED=0 ||
            tee "$GITHUB_ENV"
          echo SOLDR_CACHE_ENABLED=0 |
            tee log # "$GITHUB_ENV" """)
        self.assertFalse(check_rust_017(self.root))
        self.assertFalse(check_gen_048(self.root))

    def test_followup_numeric_and_substitution(self) -> None:
        self.workflow(r"""printf 'SOLDR_CACHE_ENABLED=%d\n' 00 >> "$GITHUB_ENV"
          printf 'SOLDR_NATIVE_CACHE=%d\n' >> "$GITHUB_ENV"
          cat <<END > backup
          $(soldr cargo build -j1)
          END
          cat <<'END' > backup
          $(soldr cargo build -j1)
          END""")
        self.assertEqual([8], [f.line for f in check_gen_012(self.root)])
        self.assertEqual([5, 6], [f.line for f in check_gen_048(self.root)])

    def test_followup_case_redirect(self) -> None:
        self.workflow("""case "$RUNNER_OS" in
            Linux) 2>&1 SOLDR_CACHE_ENABLED=0 soldr cargo build -j1 ;;
          esac
          cat <<'BACKUP-EOF' > "${GITHUB_ENV}.bak"
          SOLDR_CACHE_ENABLED=0
          BACKUP-EOF""")
        self.assertEqual([6], [f.line for f in check_gen_048(self.root)])
        self.assertEqual([6], [f.line for f in check_gen_012(self.root)])

    def test_folded_paragraph_sites(self) -> None:
        self.write(
            ".github/workflows/check.yml",
            """jobs:
  check:
    steps:
      - shell: bash
        run: >-
          echo preparing
          soldr build -j2

          SOLDR_CACHE_ENABLED=0 ZCCACHE_FRONTEND_JOBS=1 soldr cargo build -j1

          soldr cargo
          test -j2 # ci-lint: allow GEN-012 device

          soldr cargo test -j2
      - run: soldr build -j3
""",
        )
        self.assertEqual([9], [f.line for f in check_gen_048(self.root)])
        self.assertEqual([9], [f.line for f in check_cache_010(self.ci, self.root)])
        self.assertEqual({9, 14, 15}, {f.line for f in check_gen_012(self.root)})

    def test_folded_exception_scope(self) -> None:
        self.write(
            ".github/actions/check-build/action.yml",
            """runs:
  using: composite
  steps:
    - shell: bash
      run: >+
        soldr build -j1 # ci-lint: allow GEN-012 shared device

        soldr build -j1
          SOLDR_NATIVE_CACHE=0 soldr cargo check
        echo finished
""",
        )
        self.assertEqual([8], [f.line for f in check_gen_012(self.root)])
        self.assertEqual([9], [f.line for f in check_gen_048(self.root)])

    def test_adjacent_heredoc_redirects(self) -> None:
        self.workflow("bash ci/check.sh")
        self.write(
            "ci/check.sh",
            """cat <<'EOF'>>backup
SOLDR_CACHE_ENABLED=0
soldr cargo build -j1
soldr cargo nextest run -j1
EOF
cat<<'EOF'>>"$GITHUB_ENV"
SOLDR_CACHE_ENABLED=0
CARGO_BUILD_JOBS=1
RUST_TEST_THREADS=1
EOF
soldr build -j1
""",
        )
        self.assertEqual([7], [f.line for f in check_gen_048(self.root)])
        self.assertEqual([7], [f.line for f in check_cache_010(self.ci, self.root)])
        self.assertEqual([8, 11], [f.line for f in check_gen_012(self.root)])
        self.assertEqual([9], [f.line for f in check_rust_017(self.root)])

    def test_shell_input_heredocs(self) -> None:
        self.workflow("bash ci/check.sh")
        for header in (
            "cat <<'EOF'|bash",
            "cat <<'EOF' | sh",
            "cat <<EOF | env bash -eu",
            "cat <<'EOF' |& bash",
            "cat - <<'EOF' | sh",
            "bash <<'EOF'",
            "sh -s -- arg <<EOF",
        ):
            with self.subTest(header=header):
                self.write(
                    "ci/check.sh",
                    header
                    + """
export SOLDR_CACHE_ENABLED=0
export CARGO_BUILD_JOBS=1
export RUST_TEST_THREADS=1
soldr cargo test
EOF
""",
                )
                self.assertEqual([2], [f.line for f in check_gen_048(self.root)])
                self.assertEqual([2], [f.line for f in check_cache_010(self.ci, self.root)])
                self.assertEqual([3], [f.line for f in check_gen_012(self.root)])
                self.assertEqual([4], [f.line for f in check_rust_017(self.root)])

    def test_shell_input_data_controls(self) -> None:
        self.workflow("bash ci/check.sh")
        for header in (
            "cat <<'EOF' >>backup",
            "cat <<'EOF' >backup | bash",
            "cat <<'EOF' | bash </dev/null",
            "cat /dev/null <<'EOF' | bash",
            "bash <<'EOF' </dev/null",
            "cat <<'EOF' | bash -n",
            "cat <<'EOF' | bash -c cat",
            "cat <<'EOF' | sh script.sh",
            "bash -n <<'EOF'",
            "sh script.sh <<'EOF'",
            "bash -c cat <<'EOF'",
        ):
            with self.subTest(header=header):
                self.write(
                    "ci/check.sh",
                    header
                    + """
export SOLDR_CACHE_ENABLED=0
soldr cargo test -j1 -- --test-threads=1
EOF
""",
                )
                self.assertFalse(check_gen_012(self.root))
                self.assertFalse(check_gen_048(self.root))
                self.assertFalse(check_cache_010(self.ci, self.root))
                self.assertFalse(check_rust_017(self.root))

    def test_shell_input_workflow(self) -> None:
        self.workflow("""cat <<'EOF' | /bin/bash -s
          soldr build -j1 # ci-lint: allow GEN-012 shared device
          soldr build -j1
          soldr cargo nextest run -j1
          EOF""")
        self.assertEqual([7], [f.line for f in check_gen_012(self.root)])
        self.assertEqual(1, len(check_rust_017(self.root)))

    def test_forwarded_build_config(self) -> None:
        self.workflow("""soldr build -- --config 'build.rustflags=["-Zthreads=1"]'
          env -- soldr build --release -- --config='build.rustflags=["-Zthreads=2"]'
          soldr cargo build --config 'build.rustflags=["-Zthreads=1"]'
          soldr cargo run -- --config 'build.rustflags=["-Zthreads=1"]'
          soldr test -- --config 'build.rustflags=["-Zthreads=1"]'
          soldr check -- --config 'build.rustflags=["-Zthreads=1"]'
          soldr build -- -- --config 'build.rustflags=["-Zthreads=1"]'""")
        self.assertEqual([5, 6, 7], [f.line for f in check_gen_012(self.root)])

    def test_literal_here_strings(self) -> None:
        self.workflow("""bash <<< 'SOLDR_CACHE_ENABLED=0 CARGO_BUILD_JOBS=1 RUST_TEST_THREADS=1 soldr cargo test'
          env bash -eu 0<<<"soldr cargo build -j1"
          cat <<< 'soldr nextest run -j1' | bash
          bash -n <<< 'soldr build -j1'
          bash -c cat <<< 'soldr build -j1'
          bash <<< 'soldr build -j1' </dev/null
          cat <<< 'soldr build -j1' >backup
          echo "bash <<< 'soldr build -j1'" """)
        self.assertEqual([5, 6], [f.line for f in check_gen_012(self.root)])
        self.assertEqual([5], [f.line for f in check_gen_048(self.root)])
        self.assertEqual([5], [f.line for f in check_cache_010(self.ci, self.root)])
        self.assertEqual(2, len(check_rust_017(self.root)))

    def test_tab_heredoc_destinations(self) -> None:
        self.workflow("bash ci/check.sh")
        self.write(
            "ci/check.sh",
            """cat <<- 'EOF' >backup
SOLDR_CACHE_ENABLED=0
CARGO_BUILD_JOBS=1
RUST_TEST_THREADS=1
EOF
cat <<- "EOF" >> "$GITHUB_ENV"
\tSOLDR_CACHE_ENABLED=0
\tEOF
cat <<-EOF|bash
\tsoldr test -- --test-threads=1
\tEOF
""",
        )
        self.assertEqual([], check_gen_012(self.root))
        self.assertEqual([7], [f.line for f in check_gen_048(self.root)])
        self.assertEqual([7], [f.line for f in check_cache_010(self.ci, self.root)])
        self.assertEqual([10], [f.line for f in check_rust_017(self.root)])

    def test_explicit_cargo_config_files(self) -> None:
        self.workflow("""soldr cargo build --config ci/build.toml
          env -C lib soldr build -- --config='ci/extra flags'
          soldr cargo run -- --config ci/unused.toml
          other --config ci/unused.toml""")
        self.write("ci/build.toml", "[build]\njobs = 1\n")
        self.write("lib/ci/extra flags", '[build]\nrustflags=["-Zthreads=1"]\n')
        self.write("ci/unused.toml", "[build]\njobs=1")
        self.assertEqual(
            [("ci/build.toml", 2), ("lib/ci/extra flags", 2)],
            sorted((f.path, f.line) for f in check_gen_012(self.root)),
        )

    def test_config_file_working_directory(self) -> None:
        self.write(
            ".github/workflows/check.yml",
            """jobs:
  check:
    steps:
      - working-directory: lib
        run: soldr cargo --config ../ci/custom.toml test
""",
        )
        self.write("ci/custom.toml", '[env]\nSOLDR_CACHE_ENABLED="0"\nRUST_TEST_THREADS="1"\n')
        self.assertEqual([2], [f.line for f in check_gen_048(self.root)])
        self.assertEqual([2], [f.line for f in check_cache_010(self.ci, self.root)])
        self.assertEqual([3], [f.line for f in check_rust_017(self.root)])

    def test_config_path_controls(self) -> None:
        self.workflow("""cd lib && soldr cargo build --config local.toml
          soldr cargo run -- --config local.toml
          soldr cargo build --config missing.toml
          soldr cargo build --config "$CONFIG"
          unrelated --config local.toml""")
        self.write("local.toml", "[build]\njobs=1")
        self.write("lib/local.toml", "[build]\nrustflags=['--cfg','example']")
        self.assertFalse(check_gen_012(self.root))

    def test_scalar_here_strings(self) -> None:
        self.write(
            ".github/workflows/check.yml",
            r"""jobs:
  check:
    steps:
      - run: bash <<< 'SOLDR_CACHE_ENABLED=0 CARGO_BUILD_JOBS=1 RUST_TEST_THREADS=1 soldr cargo test'
      - run: "bash <<< 'echo ok'; bash <<< 'export CARGO_BUILD_JOBS=1'"
      - run: |
          bash <<< $'echo ok\nexport CARGO_BUILD_JOBS=1'
          bash -n <<< $'export CARGO_BUILD_JOBS=1'
          bash <<< 'echo ok' && bash <<< 'soldr build -j2'
""",
        )
        self.assertEqual([4, 5, 7, 9], sorted(f.line for f in check_gen_012(self.root)))
        self.assertEqual([4], [f.line for f in check_gen_048(self.root)])
        self.assertEqual([4], [f.line for f in check_cache_010(self.ci, self.root)])
        self.assertEqual([4], [f.line for f in check_rust_017(self.root)])

    def test_mixed_declaration_operands(self) -> None:
        self.workflow("""export PATH SOLDR_CACHE_ENABLED=0 CARGO_BUILD_JOBS=1 RUST_TEST_THREADS=1 ZCCACHE_FRONTEND_JOBS=1
          declare -x PATH ZCCACHE_FRONTEND_JOBS=1
          typeset -x HOME SOLDR_NATIVE_CACHE=0
          readonly PATH CARGO_BUILD_JOBS=1
          builtin export PATH RUST_TEST_THREADS=1
          command export -- HOME SOLDR_CACHE_ENABLED=0
          other PATH CARGO_BUILD_JOBS=1
          unset PATH RUST_TEST_THREADS
          env PATH=/bin other SOLDR_CACHE_ENABLED=0
          export -n PATH CARGO_BUILD_JOBS=1
          soldr cargo test""")
        self.assertEqual([5, 6, 8], [f.line for f in check_gen_012(self.root)])
        self.assertEqual([5, 7, 10], [f.line for f in check_gen_048(self.root)])
        self.assertEqual([5, 7, 10], sorted(f.line for f in check_cache_010(self.ci, self.root)))
        self.assertEqual([5, 9], [f.line for f in check_rust_017(self.root)])

    def test_blank_environment_records(self) -> None:
        self.workflow(r"""printf '\nSOLDR_CACHE_ENABLED=0\nCARGO_BUILD_JOBS=1\nRUST_TEST_THREADS=1\n' >> "$GITHUB_ENV"
          printf '%s\n' '' SOLDR_NATIVE_CACHE=0 '' ZCCACHE_FRONTEND_JOBS=1 | tee -a "$GITHUB_ENV"
          printf '\nSOLDR_CACHE_ENABLED=0\n' >> "${GITHUB_ENV}.bak"
          printf '\nCARGO_BUILD_JOBS=1\n'
          echo "note CARGO_BUILD_JOBS=1" >> "$GITHUB_ENV" """)
        self.assertEqual([5, 6], [f.line for f in check_gen_012(self.root)])
        self.assertEqual([5, 6], [f.line for f in check_gen_048(self.root)])
        self.assertEqual([5, 6], sorted(f.line for f in check_cache_010(self.ci, self.root)))
        self.assertEqual([5], [f.line for f in check_rust_017(self.root)])

    def test_continued_exception_sites(self) -> None:
        self.workflow("bash ci/check.sh")
        for op in ("|", "&&", "||", ";"):
            with self.subTest(op=op):
                self.write(
                    "ci/check.sh",
                    f"""soldr cargo build -j1 {op} \\
  tee build.log; soldr cargo test -j1 # ci-lint: allow GEN-012 test-only memory
soldr cargo nextest run -j1 {op} \\
  tee test.log; soldr test -- --test-threads=1 # ci-lint: allow RUST-017 device
echo ok {op} \\
  soldr build -j2
""",
                )
                self.assertEqual([1, 6], [f.line for f in check_gen_012(self.root)])
                self.assertEqual([3], [f.line for f in check_rust_017(self.root)])

    def test_continued_workflow_sites(self) -> None:
        self.workflow(r"""soldr cargo build -j1 | \
            tee build.log; soldr cargo test -j1 # ci-lint: allow GEN-012 test-only memory
          soldr cargo nextest run -j1 | \
            tee log; soldr test -- --test-threads=1 # ci-lint: allow RUST-017 device
          export PATH CARGO_BUILD_\
          JOBS=1
          echo SOLDR_CACHE_ENABLED=0 | \
            tee -a "$GITHUB_ENV" """)
        self.assertEqual([5, 9], [f.line for f in check_gen_012(self.root)])
        self.assertEqual(1, len(check_rust_017(self.root)))
        self.assertEqual([11], [f.line for f in check_gen_048(self.root)])

    def test_environment_record_boundaries(self) -> None:
        self.workflow(r"""echo -n CARGO_BUILD_JOBS=1 >> "$GITHUB_ENV"
          echo -e '\nCARGO_BUILD_JOBS=1' >> "$GITHUB_ENV"
          printf '%s' 'note=' 'CARGO_BUILD_JOBS=1' >> "$GITHUB_ENV"
          printf '%s' 'CARGO_BUILD_JOBS=' '1' >> "$GITHUB_ENV"
          printf '%b' '\nRUST_TEST_THREADS=1\n' >> "$GITHUB_ENV"
          echo -E '\nSOLDR_CACHE_ENABLED=0' >> "$GITHUB_ENV"
          echo -e '\nSOLDR_CACHE_ENABLED=0' >> "${GITHUB_ENV}.bak" """)
        self.assertEqual([5, 6, 8], [f.line for f in check_gen_012(self.root)])
        self.assertEqual([9], [f.line for f in check_rust_017(self.root)])
        self.assertFalse(check_gen_048(self.root))

    def test_comment_backslash_and_printf_options(self) -> None:
        self.workflow(r"""echo ok # prepare \
          export PATH CARGO_BUILD_JOBS=1
          # setup \
          export RUST_TEST_THREADS=1
          printf -- '\nSOLDR_CACHE_ENABLED=0\n' >> "$GITHUB_ENV"
          printf -v record 'CARGO_BUILD_JOBS=1' >> "$GITHUB_ENV"
          echo "# literal" && export \
            PATH ZCCACHE_FRONTEND_JOBS=1""")
        self.assertEqual([6, 11], [f.line for f in check_gen_012(self.root)])
        self.assertEqual([8], [f.line for f in check_rust_017(self.root)])
        self.assertEqual([9], [f.line for f in check_gen_048(self.root)])

    def test_declaration_option_controls(self) -> None:
        self.workflow("""export -np CARGO_BUILD_JOBS=1
          declare +x SOLDR_CACHE_ENABLED=0
          typeset +x RUST_TEST_THREADS=1
          export -p PATH CARGO_BUILD_JOBS=1""")
        self.assertEqual([8], [f.line for f in check_gen_012(self.root)])
        self.assertFalse(check_gen_048(self.root))
        self.assertFalse(check_rust_017(self.root))

    def test_python_heredoc_environment(self) -> None:
        self.workflow("""python3 - <<'PY'
          import os, subprocess
          os.environ.update(CARGO_BUILD_JOBS="1", SOLDR_CACHE_ENABLED="0")
          if True:
              subprocess.run(["soldr", "cargo", "test", "--", "--test-threads=1"])
          PY""")
        self.assertEqual([7], [f.line for f in check_gen_012(self.root)])
        self.assertEqual([7], [f.line for f in check_gen_048(self.root)])
        self.assertEqual([7], [f.line for f in check_cache_010(self.ci, self.root)])
        self.assertEqual([9], [f.line for f in check_rust_017(self.root)])

    def test_python_heredoc_launchers(self) -> None:
        self.workflow("bash ci/check.sh")
        for header in ("python <<PY", "env python3 -u - <<'PY'", "cat <<'PY' | python3 -"):
            with self.subTest(header=header):
                self.write(
                    "ci/check.sh",
                    header
                    + """
import subprocess
subprocess.run([
    "soldr", "--no-cache", "cargo", "build", "-j1"
])
PY
""",
                )
                self.assertEqual([3], [f.line for f in check_gen_012(self.root)])
                self.assertEqual([3], [f.line for f in check_gen_048(self.root)])

    def test_python_heredoc_data(self) -> None:
        self.workflow("bash ci/check.sh")
        for header in (
            "python3 other.py <<PY",
            "python3 -c pass <<PY",
            "python3 -m json.tool <<PY",
            "cat <<PY >backup",
            "python3 - <<PY </dev/null",
        ):
            with self.subTest(header=header):
                self.write(
                    "ci/check.sh",
                    header
                    + """
import os
os.environ.update(CARGO_BUILD_JOBS="1", SOLDR_CACHE_ENABLED="0")
PY
""",
                )
                self.assertFalse(check_gen_012(self.root))
                self.assertFalse(check_gen_048(self.root))

    def test_delegated_negative_data(self) -> None:
        self.workflow("bash ci/check.sh")
        self.write("ci/check.sh", "python3 ci/test_scheduling.py")
        self.write(
            "ci/test_scheduling.py",
            """import os, subprocess
for command in (
    "ZCCACHE_DISABLE=1",
    "SOLDR_NATIVE_CACHE=0",
    "ZCCACHE_FRONTEND_JOBS=1",
    "soldr cargo build -j1",
):
    assert violations(command)
examples = ["CARGO_BUILD_JOBS=1", "RUST_TEST_THREADS=1"]
for example in examples:
    assert violations(example)
os.environ["SOLDR_CACHE_ENABLED"] = "0"
subprocess.run(["soldr", "cargo", "build", "-j1"])
""",
        )
        self.assertEqual([13], [f.line for f in check_gen_012(self.root)])
        self.assertEqual([12], [f.line for f in check_gen_048(self.root)])
        self.assertEqual([12], [f.line for f in check_cache_010(self.ci, self.root)])
        self.assertFalse(check_rust_017(self.root))

    def test_python_input_command_environment(self) -> None:
        self.write(
            ".github/workflows/check.yml",
            """jobs:
  ci:
    steps:
      - run: |
          python3 - <<'PY'
          import subprocess
          subprocess.run("CARGO_BUILD_JOBS=1 soldr build", shell=True)
          subprocess.run(["env", "SOLDR_CACHE_ENABLED=0", "soldr", "build"])
          PY
      - run: python3 - <<< 'import os; os.environ.update(RUST_TEST_THREADS="1")'
""",
        )
        self.assertEqual([7], [f.line for f in check_gen_012(self.root)])
        self.assertEqual([8], [f.line for f in check_gen_048(self.root)])
        self.assertEqual([10], [f.line for f in check_rust_017(self.root)])

    def test_python_iterated_argv(self) -> None:
        self.write(
            "ci/check.py",
            """import subprocess
for command in (["soldr", "--no-cache", "build", "-j1"], ["soldr", "test"]):
    assert violations(command)
for argv in (["soldr", "build", "-j2"], ["soldr", "test"]):
    subprocess.run(argv)
""",
        )
        self.assertEqual([4], [f.line for f in check_gen_012(self.root)])
        self.assertFalse(check_gen_048(self.root))

    def test_python_aliased_loop_launcher(self) -> None:
        self.write(
            "ci/check.py",
            """from subprocess import run as go
for argv in (["soldr", "--no-cache", "build", "-j2"], ["soldr", "test"]):
    go(argv)
""",
        )
        self.assertEqual([2], [f.line for f in check_gen_012(self.root)])
        self.assertEqual([2], [f.line for f in check_gen_048(self.root)])
