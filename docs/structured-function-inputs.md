# Designing functions that can grow

[GEN-045](policy-general.md#structured-function-inputs-gen-045) applies when designing an API and when adding an input to an existing one. Ask: **if we add a timeout or another option tomorrow, which callers and forwarding functions must change?**

## Choose the boundary

- Keep a few stable operands positional. `blend(left, right, amount)` is clear. Do not invent a wrapper just to reduce a count.
- Start with a named input struct when the option set is open-ended. Do this **before the first caller** even if there are only two fields. Other signals are adjacent arguments of the same type, several flags, optional values and a group passed through multiple layers.
- Group by purpose. An artifact's destination and integrity requirements travel together. A client, callback or cancellation handle can have a different lifetime and stay separate. Avoid a single context object full of unrelated state.
- Give required fields a constructor or a checked creation path. Use named fields or a builder for optional settings, with defaults that preserve the old behavior. Validate combinations at the boundary. Moving ten positional parameters into a ten-argument constructor does not help.
- Consider a separate output struct when the caller needs several related facts. Return a single value directly when that is all the caller needs. Keep errors in the language's usual error channel. Do not smuggle results back through mutable options.

## Example: retrying a download

Instead of forwarding `filename`, `dest_dir`, `expected_size` and `expected_sha256` through every attempt, the caller describes the artifact once. The selected URL can change on each attempt; the artifact cannot.

```rust
struct StreamDownload<'a> {
    filename: &'a str,
    dest_dir: &'a Path,
    expected_size: Option<u64>,
    expected_sha256: Option<&'a str>,
}

// Before: fetch(client, url, name, dir, None, Some(digest)).await?
let download = StreamDownload {
    filename: name,
    dest_dir: dir,
    expected_size: None,
    expected_sha256: Some(digest),
};
let path = fetch(client, url, &download).await?;

// If callers also need transfer metadata, return one named result instead.
struct DownloadResult {
    path: PathBuf,
    bytes: u64,
    source: DownloadSource,
}
```

Adding a field still requires updating Rust struct literals. Centralize construction or use a builder where callers need stable defaults. The forwarding signatures and unchanged retry logic need not change.

## Examples in other languages

- **C++:** FastLED's [`SynthParams`](https://github.com/FastLED/FastLED/blob/a7928128ff/src/fl/audio/synth.h#L68-L82) groups four waveform settings. The oscillator accepts `create(engine, params)` and `setParams(params)`. The same settings can evolve without adding parameters to both functions. Pass a large input by `const&` for synchronous use; own any state retained asynchronously.
- **Python:** use a typed, frozen dataclass for a record, not a dictionary of options or a positional tuple of results (PY-002). Prefer keyword construction. `ci_lint.rules.function_inputs.Parameters` is a result record: the parsed fields and the offset where the signature ends.

## Reviewing a finding

Run `ci-lint complexity --repo .` or add `--json` and select findings with `rule == "GEN-045"`. Six inputs is a prompt, not a quota. Receivers and variadic catch-alls do not count; named keyword-only parameters do. A callback, trait method, FFI entry point or generated interface may require the existing signature. Keep that boundary intact and adapt to a named input internally if useful.

Precheck uses files changed since the PR or merge-group base (locally, the merge base with `origin/HEAD`), plus untracked files not ignored by Git. If the base is missing, precheck suggests the full command rather than treating old signatures as new. The standalone command scans the whole tree.

The scanner reads repository sources without compiling them. It uses the Python AST and recognizes common Rust signatures and C/C++ definitions. It skips vendored and build directories, and does not expand macros or resolve types. Complex declarators can be missed. It cannot judge whether two fields belong together. Reviewers should examine a real call site, not simply ask for a smaller argument count.

For existing public APIs, preserve compatibility with a forwarding overload or adapter where necessary. Test old calls, omitted options, explicit overrides and invalid combinations. Keep a behavior-preserving migration separate from a functional change where practical.
