# Python repository & type-checking CI policy

Apply this policy together with the [general code repository policy](policy-general.md). A Rust+Python repository stacks this policy with the [Rust repository policy](policy-rust.md).

The "Status" column in the rule catalog distinguishes what `ci_lint` checks mechanically today from decided policy and candidate rules.

## Primary Python lint and type-checking stack (`GEN-004`, `GATE-020`)

Every repository with tracked Python sources standardizes on three checks:

1. **Static type checking:** [`forge-ci/pyrighter`](https://github.com/forge-ci/pyrighter) (`basedpyright` is still accepted by `GEN-004` and `GATE-020` during the transition).
2. **Lint and import sorting:** `ruff check` with `I` (isort) rules selected.
3. **Formatting:** `ruff format --check`.

Legacy standalone Python linters and type checkers (`pylint`, `black`, `isort`, `mypy`, `flake8`, and upstream `pyright`) are banned as primary lint tools (`GEN-004`, `GATE-020`). Type-checker configuration lives in `[tool.pyrighter]`, `[tool.basedpyright]`, or `pyrightconfig.json`. On Rust+Python repositories, wire Python checks through `soldr lint` (`[workspace.metadata.soldr.lint]` `steps = [..., "python"]` or `extra`; `GEN-039`, `RUST-034`).

## `soldr lint` is the only lint entry point (`GEN-039`)

Plain `soldr lint` runs all three: pyrighter and Ruff (soldr 0.9.70 and older run `basedpyright` in pyrighter's place). Always run `soldr lint`, because it is the attestation run: it records the proof for the exact tree that CI accepts instead of repeating the work. Never call `ruff`, `pyrighter` or `basedpyright` directly to check code, in a shell, a workflow, a script or a document. If `soldr lint` cannot do something, report the gap. The full rule, its scope and its one escape are in [policy-rust.md](policy-rust.md#soldr-lint-is-the-only-lint-entry-point-gen-039); it applies to pure-Python repositories too.

## Parallel type checking (`--threads`) is the fleet default (`PY-006`)

Upstream `basedpyright` runs single-threaded unless `--threads` is passed. Live profiling on [`forge-ci/soldr#5559`](https://github.com/forge-ci/soldr/issues/5559) (`basedpyright==1.40.0`) measured a **4.0× speedup** when parallelizing type checking with bounded threads:

| Invocation | Wall-clock time | Speedup vs single-threaded |
| --- | ---: | ---: |
| `basedpyright` (default, 1 thread) | `27.31s` (`23.6–23.9s` in `local_gate.py --lane py-static`) | `1.0×` |
| `basedpyright --threads` (uncapped `auto`) | `12.59s` | `2.2×` |
| `basedpyright --threads 4` | `10.25s` | `2.7×` |
| `basedpyright --threads 8` | `6.90s` | **`4.0×`** (~20s saved per run) |

Uncapped `--threads` (`auto`) spawns one Node.js worker process per logical CPU, which oversubscribes high-core Dell CI runners and workstations (`12.59s` vs `6.90s` at 8 threads).

**Fleet default (`PY-006`):**

- The type checker runs in parallel, bounded to `min(cpu_count, 8)`. Plain `soldr lint` runs it (pyrighter, with Ruff) and passes `--threads`; workflows, lint scripts and `ci/*.py` call `soldr lint`, never the type checker itself (`GEN-039`).
- Never pin `--threads 1` (or `--threads=1`) on `basedpyright` or `pyrighter` without an explicit same-line `# ci-lint: allow PY-006 <reason>` justification.
- Flagged invocations that omit `--threads` on `basedpyright` report `PY-006` (`needs_review` during rollout); explicit `--threads 1` without an allow comment is a `PY-006` `violation`.
- Probes (`--version`, `--help`) and flags incompatible with multi-threading (`--watch`, `--stats`, `--dependencies`, `--verifytypes`, `--createstub`) are exempt.
- **`forge-ci/pyrighter` (`>= 0.2.0`) enables parallel `--threads` by default** (capped at `min(cpu_count, 8)` for hosts with `>= 4` CPUs and `>= 4` tracked files, while honoring explicit `--threads <N>` overrides and falling back to single-threaded for incompatible flags), so bare `pyrighter` satisfies `PY-006` with zero extra CLI flags.

## Fleet transition: `basedpyright` to `forge-ci/pyrighter`

The `forge-ci` fleet is transitioning from `basedpyright` to [**`forge-ci/pyrighter`**](https://github.com/forge-ci/pyrighter) (PyPI: [`pyrighter`](https://pypi.org/project/pyrighter/), latest release **`v0.2.0`**, based on `basedpyright 1.40.3` / `pyright 1.1.414`).

Why the fleet is moving to `forge-ci/pyrighter`:

- **Parallel by default (`v0.2.0`):** Ships the `min(cpu_count, 8)` `--threads` default out of the box (matching the `27.31s -> 6.90s` 4.0× speedup from [`forge-ci/soldr#5559`](https://github.com/forge-ci/soldr/issues/5559)).
- **Native coding-agent quality rules:** Enforces `reportSysPathMutation`, `reportDictRecord` / `reportTupleRecord` (porting `ci_lint`'s `PY-002` typed-record rules directly inside the type checker), and `reportStringlyTyped` under the default `pyrighter` mode.
- **Drop-in adoption:** Reads `[tool.pyrighter]` first and falls back seamlessly to `[tool.basedpyright]` / `[tool.pyright]` / `pyrightconfig.json`; existing repositories adopt via `uvx pyrighter --writebaseline` so only new violations fail.
- **First-party maintenance:** Upstream `basedpyright` entered maintenance mode; `forge-ci/pyrighter` is maintained under `forge-ci` with PyPI Trusted Publishing.

### Rollout phases

1. **Phase 1 (Active now — `--threads` default on `basedpyright`, dual recognition in `ci_lint`):** Pass `--threads` by default wherever `soldr lint` runs `basedpyright` (`GEN-039` allows no other caller). `ci_lint` accepts both `basedpyright` and `pyrighter` (and `[tool.pyrighter]` alongside `[tool.basedpyright]` / `pyrightconfig.json`) in `GEN-004`, `GATE-020`, `GATE-016`, and `GEN-039`.
2. **Phase 2 (Repository migration to `pyrighter >= 0.2.0`):** Switch repositories and `soldr lint`'s built-in Python step from `basedpyright` to `pyrighter>=0.2.0` with a one-time baseline (`uvx pyrighter --writebaseline`) where existing debt exists.
3. **Phase 3 (Steady state):** `pyrighter` becomes the sole primary fleet type checker and legacy `basedpyright` call sites are retired once fleet migration completes.

## Python code quality and safety rules (`PY-001`..`PY-006`)

For growing option sets, use a typed dataclass as the input record ([GEN-045](structured-function-inputs.md)). The same pattern applies to related output fields.

Numbered integer codes are enum members, and adjacent integer settings are one frozen record ([GEN-049](policy-general.md#named-integer-groups-gen-049)).

- **`PY-001` (Typed benchmark records):** Benchmark scripts under `[suites.perf].run` use frozen `@dataclass` inputs/results rather than raw `dict` / `typing.Any`.
- **`PY-002` (Typed dataclass records):** Internal Python records are frozen `@dataclass` types, never positional tuples or raw `dict` records (`ci-lint py lint`; natively enforced in `forge-ci/pyrighter` as `reportDictRecord` / `reportTupleRecord`).
- **`PY-003` (No capture-then-wait subprocess output):** Never call `subprocess.run(..., capture_output=True)` / `stdout=PIPE` / `check_output` / `getoutput`; stream pipes or use `running-process` / `ci_lint.proc.run_captured`.
- **`PY-004` (Function complexity & subprocess timeouts):** Enforce Ruff `C901` complexity ceilings with per-function `# noqa: C901` waivers only (`ci_lint.rules.complexity`) and pass explicit `timeout=` to `subprocess.run(...)` (`ci_lint.rules.py_safety`).
- **`PY-005` (No `O(N^2)` regex string slicing in loops):** Compile regexes and pass the offset (`pattern.match(text, i)`) instead of slicing `text[i:]` inside a loop (`ci_lint.rules.py_safety`).
- **`PY-006` (Parallel type checking by default):** the type checker runs in parallel through plain `soldr lint` (bounded to `min(cpu_count, 8)`). `ci_lint` also reports a direct `basedpyright` call without `--threads` (which `GEN-039` forbids in any case); neither `basedpyright` nor `pyrighter` pins `--threads 1` without a same-line `# ci-lint: allow PY-006 <reason>` justification (`ci_lint.rules.py_threads`).

## Typed boundaries inside ci_lint

**Required for new checker code.** Follow [Soldr's quality rules](https://github.com/forge-ci/soldr/blob/main/docs/QUALITY_POLICIES.md) and the [typed command policy](https://github.com/forge-ci/ci.yml/issues/737). Run `python3 -m ci_lint.typed_boundaries` locally. The same AST guard runs in `ci-lint selftest`. Add `--inventory` to see legacy sites with source lines and remedies.

- **STR001–005:** parse closed sets once. Pass plain `Enum` members, not string tags, `StrEnum`, a `str` mixin or multi-string `Literal`. Compare members directly. Keep `.name`/`.value` conversion at a wire boundary.
- **DICT001 and PY-002:** use frozen dataclasses for input and result records. Dictionaries are for actual indexes and typed serialization, not for passing a bag of fields to another function. The expression check supplements the annotation checker. A parser's name is not an exemption for its local records.
- **CMD001–002:** expose named operations with validated inputs. Never pass arbitrary argv through a new API or assemble tool commands in callers. A single registered manifest owns argument order, flags and executable choice. New process-backed operations require a managed async transport, one deadline, bounded output, cancellation and cleanup, and typed outcomes. A list passed to `run_captured` is not a typed interface. The original synchronous transport and callers remain migration work, not a template for new launchers.

For example, the [selftest Git reader](../native/git2/README.md) decodes legacy syntax into `GitRead` and `Operation`. Its Rust boundary takes typed fields and an enum, never command text. This is an in-process library read, not an async process-launch implementation.

**Scope:** production Python in `ci_lint/`, not test fixtures or downstream repositories. The inventory in `ci_lint/tests/typed_boundaries_baseline.txt` is the intersection of pre-change sites at `cfced7d` with the surviving sites. Entries identify file, enclosing scope, rule and expression fingerprint. New and changed sites fail, duplicates consume separate entries, and stale entries must be removed. Do not add allowances to make a change pass. Fix the reported code or improve the detector and its tests. No dependency on a hosted checker or Rust toolchain is needed.

This is a syntactic guard, not a proof of dynamic dispatch, all enum types, or process lifecycle semantics. It catches direct subprocess calls, common aliases, and raw command helpers. Review indirect invocation and serialization manually. Fleet enforcement and proof obligations remain tracked separately in [#738](https://github.com/forge-ci/ci.yml/issues/738).

## Rule catalog

| Rule ID | Mechanical signal | Status |
| --- | --- | --- |
| `GEN-004` | Repository with tracked `*.py` files runs plain `soldr lint` (pyrighter, `ruff check` with `I`, `ruff format --check`) in its lint/fast job, and invokes no legacy standalone linter (`black`, `flake8`, `isort`, `mypy`, `pylint`, upstream `pyright`). The checker still counts a direct `basedpyright`/`pyrighter`/`ruff` call as running the tool; `GEN-039` rejects that call. | Enforced by ci-lint (static precheck, `ci_lint.rules.tools.check_gen_004`) |
| `GATE-020` | Tracked Python repo configures `[tool.pyrighter]`/`[tool.basedpyright]`/`pyrightconfig.json`, wires `basedpyright`/`pyrighter` + `ruff check -I` + `ruff format --check` (and local `py-lint`/`lint_stringly` parity when baselines exist), and declares Python attestation gates when `ci-attestations.yml` is present; unattested PRs dispatch cleanly to CI. | Enforced by ci-lint (static precheck & `local-gate lint`, `ci_lint.python_attestation.check_gate_020`) |
| `PY-001` | Benchmark code under `[suites.perf].run` uses `typing.Any` or returns raw `dict` from benchmark/result functions. | Enforced by ci-lint (static precheck, `ci_lint.rules.py_benchmark`) |
| `PY-002` | Record-shaped tuple/dict annotations in Python modules (also natively enforced by `forge-ci/pyrighter` via `reportDictRecord` and `reportTupleRecord`). | Enforced by ci-lint (`ci-lint py lint`, `ci_lint.typed_records`) |
| `PY-003` | Capture-then-wait subprocess pipes (`capture_output=True`, `stdout=PIPE`, `check_output`, `getoutput`). | Enforced by ci-lint (`ci-lint py lint`, `ci_lint.subprocess_capture`) |
| `PY-004` | Ruff `C901` complexity ratchet (`ci_lint.rules.complexity`) and `subprocess.run(...)` missing `timeout=` (`ci_lint.rules.py_safety`, shadow `needs_review`). | Enforced by ci-lint (static precheck & `ci-lint complexity` / `ci-lint py lint`) |
| `PY-005` | `re.match`/`re.search` slicing `text[i:]` inside a loop (`O(N^2)`). | Enforced by ci-lint (static precheck merge-base ratchet & `ci-lint py lint`, `ci_lint.rules.py_safety`) |
| `PY-006` | `basedpyright` invocation on a lint/workflow surface omits `--threads` (`needs_review` during rollout), or `basedpyright`/`pyrighter` explicitly pins `--threads 1` (`violation`). Bare `pyrighter` (`>= 0.2.0`) passes because parallel `--threads` (capped at 8) is the default. Same-line `# ci-lint: allow PY-006 <reason>` excuses one site. | Enforced by ci-lint (static precheck, `ci_lint.rules.py_threads.check_py_006`) |
