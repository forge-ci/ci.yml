"""Cache family resolution: `[cache.family.<id>].via` -> the real GitHub
Actions cache-key prefix/shape it produces (round-4A brief, deliverable 1;
amended same round to add `setup-uv`).

Every `setup-soldr:*`/`setup-uv` prefix here is cited against a line in
that action's own source, read read-only via `gh api
repos/<owner>/<repo>/contents/<path>` (setup-soldr and setup-uv are both
READ-ONLY for this worker -- see the worker contract's "Repositories"
section), verified 2026-09-28/2026-09-29 on each's default branch. A
`via = "ci-lint"` family is this package's own convention, not an external
action's, so it needs no such citation -- see `resolve_prefix` below.

Re-verify this table (and bump the fixtures under
ci_lint/tests/fixtures/runtime/cache/) whenever one of these actions bumps
a cache schema version (the "-vN-" segment in a prefix).
"""

from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class FamilyShape:
    via: str
    prefix: str
    source: str
    note: str = ""
    # Older, still-live key generations the same `via` produces when a repo
    # pins an older major of the action (zackees/ci.yml#87). Classification
    # (`resolve_prefixes`) accepts them; key BUILDING (`resolve_prefix`)
    # always uses the current `prefix`.
    legacy_prefixes: tuple[str, ...] = ()


EXTERNAL_FAMILY_SHAPES: tuple[FamilyShape, ...] = (
    FamilyShape(
        via="setup-soldr:build-cache",
        prefix="setup-soldr-buildcache-v3-",
        legacy_prefixes=("setup-soldr-buildcache-v2-",),
        source="setup-soldr src/lib/resolve-setup.ts:969 -- "
        "buildCachePrefix = `setup-soldr-buildcache-v3-${runnerOs}-${runnerArch}`",
        note="v3 is current in setup-soldr (fixes #541/#520); v2 is retained in legacy_prefixes "
        "so older pinned setup-soldr entries still classify cleanly instead of being deleted as "
        "CACHE-001.",
    ),
    FamilyShape(
        via="setup-soldr:cargo-registry",
        prefix="setup-soldr-cargoregistry-v1-",
        legacy_prefixes=("setup-soldr-cargoregistry-v2-",),
        source="setup-soldr src/lib/resolve-setup.ts:1201 -- cargoRegistryCachePrefix",
        note="v1 unless cargoRegistryArchiveFormat() resolves to 'soldr-v2' (then v2 instead); "
        "both generations classify cleanly.",
    ),
    FamilyShape(
        via="setup-soldr:cook",
        prefix="cook-base-v4-",
        legacy_prefixes=("cook-base-v3-", "cook-base-v2-"),
        source="setup-soldr src/lib/cook-cache.ts:266 -- COOK_BASE_KEY_PREFIX = \"cook-base-v4\"",
        note="v4 is current in setup-soldr (setup-soldr#625 bumped v2->v3->v4); v3 and v2 are "
        "retained in legacy_prefixes so live entries across pinned versions classify cleanly "
        "(fixes #520).",
    ),
    FamilyShape(
        via="setup-soldr:cook-delta",
        prefix="cook-delta-v3-",
        legacy_prefixes=("cook-delta-v2-",),
        source="setup-soldr src/lib/cook-cache.ts:267 -- COOK_DELTA_KEY_PREFIX = \"cook-delta-v3\"",
        note="retired fleet-wide (setup-soldr#533, issue #6 D14); declared here only so a "
        "[cache].retired entry naming it resolves to a real prefix for the live audit.",
    ),
    FamilyShape(
        via="setup-soldr:cross-targets",
        prefix="setup-soldr-prepare-v3-",
        source="setup-soldr src/lib/blessed-cross-prepare.ts:89",
    ),
    FamilyShape(
        via="setup-soldr:target-cache",
        # The prefix is a TEMPLATE: `setup-soldr-targetcache-${buildCacheMode}-v2-`
        # (resolve-setup.ts:965,974), where buildCacheMode is 'thin' / 'full' /
        # 'once'. Classification matches by `startswith`, so this stem covers
        # every mode and version rather than one spelling of each.
        prefix="setup-soldr-targetcache-",
        source="setup-soldr src/lib/resolve-setup.ts:965,974 -- "
        "targetCachePrefix = `setup-soldr-targetcache-${buildCacheMode}-v2-...`; :957 is the "
        "`-off-v1` variant, covered by the same stem.",
        note="WITHOUT this entry those entries can never be declared: every one is reported "
        "CACHE-001 'undeclared family' by the live audit, and the cache janitor treats an "
        "undeclared entry as deletable. Measured 2026-10-05: 11 live entries on "
        "zackees/mimalloc-pprof, 18 on FastLED/fbuild, plus some on zackees/reld -- together "
        "42% of mimalloc-pprof's cache.",
    ),
    FamilyShape(
        via="setup-soldr:ancestor-build",
        prefix="setup-soldr-ancestor-build-v1-",
        source="setup-soldr src/lib/ancestor-cache.ts:37-40 -- ancestorKeyPrefix(identity) "
        "returns `setup-soldr-ancestor-build-v1-${identity}-`",
        note="the ancestor build cache (zackees/ci.yml#335, setup-soldr#566). The prefix is followed by a "
        "16-64 hex identity, so the key does NOT end in a hash: cache.audit._shape collapses the "
        "per-save `-source-<sha>-run-<n>-attempt-<n>` tail (see cache_lineage.parse_ancestor_key) or "
        "every save of one lineage lands in its own group and CACHE-006 goes blind. BOTH halves are "
        "required -- this shape so classify() resolves the entry to a declared family, and _shape so "
        "same-lineage saves group once it has.",
    ),
    FamilyShape(
        via="setup-soldr:dylint",
        prefix="setup-soldr-dylint-v2-",
        source="setup-soldr src/lib/resolve-setup.ts:1185-1186 -- "
        "dylintCacheSchema = dylintModeEnabled ? \"v2\" : \"v1\"; dylintCacheKey",
        note="one cache entry covers the dylint tool/driver/foundation together (a single hash "
        "over all three -- resolve-setup.ts:~1155-1183); v1 when dylintModeEnabled is false.",
    ),
    FamilyShape(
        via="setup-soldr:dylint-output",
        prefix="setup-soldr-dylint-output-v2-",
        source="setup-soldr src/lib/resolve-setup.ts:1258 -- dylintOutputKeyPrefix = "
        "`setup-soldr-dylint-output-v2-${runnerOs}-${runnerArch}-${dylintOutputNonLockHash}`",
        note="RETIRED/LEGACY (#110, #599): superseded by the deps-only lint cache / node-local "
        "Dylint store and soldr verdict ledger; kept here so existing ci.toml declarations and "
        "[cache].retired entries still resolve cleanly. Pre-v0.9.82 "
        "`setup-soldr-dylint-output-v1-` entries are also dead -- list retired prefixes in "
        "[cache].retired so the janitor deletes them (CACHE-009).",
    ),
    FamilyShape(
        via="setup-soldr:verdict",
        prefix="soldr-verdict-v1-",
        legacy_prefixes=("soldr-verdict-manifest-v1-",),
        source="setup-soldr src/lib/verdict-cache.ts:28-29 -- VERDICT_PREFIX = \"soldr-verdict-v1-\", "
        "MANIFEST_PREFIX = \"soldr-verdict-manifest-v1-\"",
        note="soldr's verdict ledger remote tier (setup-soldr#593/#594, soldr#3894); content-addressed "
        "per-crate verdict records and per-run verdict manifests.",
    ),
    FamilyShape(
        via="setup-soldr:soldr-mini",
        prefix="soldr-mini-v2-",
        source="setup-soldr src/lib/soldr-mini-cache.ts:85 -- MINI_KEY_PREFIX = \"soldr-mini-v2\"",
    ),
    FamilyShape(
        via="setup-soldr:solo-toolchain",
        prefix="solo-toolchain-v3-",
        source="setup-soldr src/lib/solo-toolchain-cache.ts:276,280 -- "
        "SOLO_CACHE_SCHEMA_VERSION = 3; base = `solo-toolchain-v${SOLO_CACHE_SCHEMA_VERSION}-...`",
        note="retired in the template (issue #6 D14); declared here only so a [cache].retired "
        "entry naming it resolves to a real prefix for the live audit.",
    ),
    FamilyShape(
        via="setup-uv",
        prefix="setup-uv-2-",
        legacy_prefixes=("setup-uv-1-",),
        source="astral-sh/setup-uv src/cache/restore-cache.ts:12,105 -- "
        'const CACHE_VERSION = "2"; return `setup-uv-${CACHE_VERSION}-${getArch()}-${platform}-'
        "${osNameVersion}-${version}${pruned}${python}${cacheDependencyPathHash}${suffix}`;",
        note="the action's OWN built-in cache (astral-sh/setup-uv's `uv-` step, not a "
        "ci-lint/setup-soldr wrapper) -- amended into round-4A after the live template audit "
        "showed it saving today, undeclared. Key encodes, after the fixed prefix: CPU arch "
        "(getArch(), src/utils/platforms.ts:18-31, e.g. 'x86_64'/'aarch64') + Rust-style platform "
        "triple (getPlatform():34-47, e.g. 'unknown-linux-gnu'/'apple-darwin'/'pc-windows-msvc'; "
        "linux additionally resolves musl vs glibc) + OS name/version (getOSNameVersion():86-103, "
        "e.g. 'ubuntu-24.04'/'macos-15'/'windows-2025') + the resolved Python version + an "
        "optional '-pruned' (prune-cache input) + an optional '-py' (cache-python input) + a "
        "sha256 hash of every file matched by the 'cache-dependency-glob' input "
        "(restore-cache.ts:79-96 via hashFiles(), e.g. uv.lock's hash) + an optional user "
        "cache-suffix. Distinct per (arch, platform, OS version, python version), so its live "
        "cardinality can exceed a family declared 'per = \"os\"' (3 groups) -- template-python-"
        "rust-cmd showed 6+ distinct entries across its 6 declared platforms on 2026-09-29; noted "
        "as an open question for a future round rather than changed here (the amendment says "
        "'keep max/per'). setup-uv v6 (e.g. d0d8abe699bfb85fec6de9f7adb5ae17292296ff) still "
        "writes CACHE_VERSION = \"1\" keys (src/cache/restore-cache.ts:18,65 at that SHA: "
        "`setup-uv-1-${arch}-${platform}-${pythonVersion}${pruned}${hash}${suffix}`), so "
        "`setup-uv-1-` is accepted as a legacy generation of the same family (ci.yml#87).",
    ),
)

EXTERNAL_SHAPES_BY_VIA: dict[str, FamilyShape] = {s.via: s for s in EXTERNAL_FAMILY_SHAPES}

# `via = "ci-lint"`: a ci-lint-owned family. Its prefix is the family's OWN
# declared id (the `[cache.family.<id>]` table key), never a fixed string
# -- e.g. the canonical example's `uv` family -> `uv-v1-`. This is
# ci-lint's own convention (issue #6 §6: "ci-lint cache key <family> builds
# the rest ... from the components declared in ci.toml"), not a
# setup-soldr shape, so it has no source citation into that repository.
# The round-4A brief's family table writes this generically as
# "ci-lint:<family> -> <family>-v1-"; `via = "ci-lint"` (no colon) is the
# literal schema-3 value the canonical example already uses (docs/ci-toml.md
# documented it as such since round-1A) -- this module treats them as the
# same convention rather than introducing a second `via` spelling.
CI_LINT_VIA = "ci-lint"
CI_LINT_KEY_VERSION = "v1"

# PR delta keys are a distinct shape layered on top of any base family's
# own identity (issue #6 §6): `delta-v1-pr<N>-<family>-<platform>-
# b<first-8-hex-of-sha256(base key)>`. This is ci-lint's own convention,
# built by `ci_lint.cache.keys.build_delta_key`.
DELTA_KEY_VERSION = "v1"
DELTA_PREFIX = f"delta-{DELTA_KEY_VERSION}-pr"

# Every `via` value schema-3 accepts. `ci_lint.schema` cross-checks
# `[cache.family.<id>].via` against this at load time (CT-002 on anything
# else) -- round-4A brief, deliverable 1: "Add setup-soldr:soldr-mini and
# setup-soldr:dylint to the schema's allowed via values"; amended same
# round to add "setup-uv" (astral-sh/setup-uv's own built-in cache is a
# real, declarable family -- not a permanent CACHE-001 finding).
# C/C++ compiler object caches (zackees/ci.yml#393, docs/policy-cpp.md):
# `ccache`'s and `zccache`'s own cache directories (CCACHE_DIR /
# ZCCACHE_DIR), saved through the sanctioned actions/cache wrapper. Neither
# tool writes GitHub cache keys itself, so the key is ci-lint's own
# convention exactly like `via = "ci-lint"`: `<family>-v1-<components>`,
# built by `ci-lint cache key`. Writer rules are the same as every base
# layer (CACHE-008 rule 2: saved only on a `[cache].write-on` flow,
# restored on PRs; CACHE-027 for a family no writer ever saves).
TOOL_OWNED_VIA: frozenset[str] = frozenset({"ccache", "zccache"})

ALLOWED_VIA_VALUES: frozenset[str] = frozenset({CI_LINT_VIA, *TOOL_OWNED_VIA, *EXTERNAL_SHAPES_BY_VIA})


def is_ci_lint_keyed(via: str) -> bool:
    """True when ci-lint builds the family's whole key (`ci-lint` or a
    tool-owned object cache), so its declared `key` components apply."""

    return via == CI_LINT_VIA or via in TOOL_OWNED_VIA


def resolve_prefix(via: str, family_id: str) -> str | None:
    """The literal cache-key prefix `via` (a `[cache.family.<id>].via`
    value) produces. `None` for an unrecognized `via` -- `ci_lint.schema`
    should already have rejected it as CT-002; this function just must
    never fabricate a prefix for something it doesn't know."""

    if is_ci_lint_keyed(via):
        return f"{family_id}-{CI_LINT_KEY_VERSION}-"
    shape = EXTERNAL_SHAPES_BY_VIA.get(via)
    return shape.prefix if shape is not None else None


def resolve_prefixes(via: str, family_id: str) -> tuple[str, ...]:
    """Every live cache-key prefix `via` can produce: the current one
    first, then any `legacy_prefixes` an older pinned action major still
    writes (zackees/ci.yml#87: setup-uv v6's `setup-uv-1-`). Used to
    CLASSIFY live entries; empty for an unrecognized `via`."""

    current = resolve_prefix(via, family_id)
    if current is None:
        return ()
    shape = EXTERNAL_SHAPES_BY_VIA.get(via)
    return (current, *(shape.legacy_prefixes if shape is not None else ()))


def resolve_retired_prefix(retired_name: str) -> str:
    """`[cache].retired` entries are bare family/prefix names (e.g.
    `"solo-toolchain"`, `"cook-delta-v2"`), not `via` values -- a live
    cache key matches one when it starts with `"<name>-"`. Deliberately a
    generic prefix match rather than a `via` lookup, so a retired entry
    that predates this table, or that the fleet renamed, still matches
    something concrete; see `ci_lint.cache.audit`'s CACHE-009."""

    return retired_name if retired_name.endswith("-") else f"{retired_name}-"
