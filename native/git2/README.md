# Optional Git2 reader for `ci-lint selftest`

The suite uses real disposable repositories. Its hottest tests ask for the same commit metadata and files many times. This Rust extension uses `git2` in the test process instead of starting another Git executable for each read. It is **not** part of normal verification, precheck, publication, or the Python package's dependencies.

From a trusted source checkout, build once with Soldr. On Linux:

```sh
PYO3_BUILD_EXTENSION_MODULE=1 soldr cargo build --release --locked --manifest-path native/git2/Cargo.toml
uv run --no-project --with pyyaml --with ruff==0.16.10 python3 -m ci_lint selftest --git-backend git2
```

`auto` (default) uses the release extension from this checkout's `native/git2/target/release` when available. There is no compilation or download during selftest. `--git-backend cli` runs the suite with the original Git backend. `--git-backend git2` fails at startup if the module cannot be loaded. Rebuild after Rust changes. `--jobs 1` works with either backend. The summary counts native reads, not attempts. The native parity tests compare the extension directly with Git when built.

## Scope and assumptions

- `GitBackend` is selected at the CLI boundary. `GitRead` validates a closed operation, one full SHA-1 commit ID or `HEAD`, and exactly the path or second revision that operation needs. The PyO3 adapter maps the enum by name. Rust receives a request struct and an operation enum, not a program name or an argument vector.
- Only selftest sessions opt in. The adapter recognizes a small set of raw reads from existing callers for ordinary repositories under the test temporary root. It assumes ordinary test Git configuration and UTF-8 commit messages. It reopens the repository on every request so checkout, reset and amend are visible. No revision or file contents are cached.
- Unsupported argument shapes, pathspecs, shallow repositories, linked worktrees, replacement refs and native lookup errors fall back to Git. A successful empty result is distinct from fallback. Explicit environments, stdin and timeouts stay on the existing process transport. Writes, hooks and network operations always use Git.
- The extension does not launch processes. It releases the Python GIL while reading local objects. It does not implement an async command transport or replace the trust decisions under test.

For changes to the adapter, run both backends. Keep the full-suite timing separate from the one-time build cost. Compare results and skipped tests, not just elapsed time.
