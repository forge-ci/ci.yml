"""GEN-043 (forge-ci/soldr#5404, PR forge-ci/soldr#5409): two-stage typed
workflow decision gates (docs/policy-general.md#typed-workflow-decision-gates-gen-043).

Complex stringly-typed boolean logic in GitHub Actions YAML `if:` and
`outputs:` expressions silently drops upstream job failures, drifts across
duplicate copies, and cannot be unit-tested. Workflows must split gating into
two stages:

- Stage 1 (Typed Decision Producer): a single pure, stdlib-only, unit-tested
  Python planner/gate step ingests raw GitHub context (`github.*`, `vars.*`,
  `inputs.*`, `event.json`, `toJSON(needs)`) once and emits flat outputs.
- Stage 2 (Thin YAML Consumers): downstream jobs read only pre-computed
  decisions (for example `needs.plan.outputs.run_lint == 'true'`).

Four static clauses are enforced with merge-base ratchet semantics
(`ci_lint.rules.new_since_base`):

- GEN-043a (`complex-gate`): job `if:` or `outputs:` expression exceeds the
  complexity budget (`> 3` ops among `&&`, `||`, `==`, `!=`, `!`, `<`, `>`,
  `<=`, `>=`; mixes `&&` and `||`; or grouping paren nesting depth `> 1`).
- GEN-043b (`raw-context-in-gate`): non-planner job `if:` mixes `needs.*`
  with raw GitHub context (`github.*`, `vars.*`, `inputs.*`, `secrets.*`), or
  references `>= 2` distinct raw contexts directly in a consumer gate.
- GEN-043c (`unguarded-always`): multi-`needs` (`>= 2`) non-terminal/non-gate
  job uses `always()` without explicitly checking `!cancelled()` and every
  non-config `needs.<job>.result`.
- GEN-043d (`duplicated-multi-op-gate`): multi-op (`>= 2` logical boolean ops
  `&&`/`||`) job `if:` expression duplicated verbatim across multiple jobs in
  the same workflow file.

A violation added since the git merge base is `violation`; one already present
at the merge base is `needs_review`. A same-line `# ci-lint: allow GEN-043
<reason>` on the job header, `if:`, or output key line excuses that site.
"""

from __future__ import annotations

import argparse
import json
import re
import tempfile
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path

from ci_lint.finding import Finding, Status
from ci_lint.rules.new_since_base import Base, Hit, mark_new
from ci_lint.workflow_scan import as_dict, jobs_of, load_workflows, steps_of
from ci_lint.yaml_io import LoadStatus, YamlValue, load_yaml_file

RULE = "GEN-043"
MAX_OPS = 3
MAX_PAREN_DEPTH = 1
MIN_DUP_BOOL_OPS = 2

_RAW_CONTEXT_ROOTS: frozenset[str] = frozenset({"github", "vars", "inputs", "secrets"})
_ALLOW_RE = re.compile(rf"ci-lint:\s*allow\s+{RULE}\s+(?P<reason>.*)")
_EXPR_BLOCK_RE = re.compile(r"\$\{\{(.*?)\}\}", re.DOTALL)
_TOKEN_RE = re.compile(
    r"'(?:''|[^'])*'"
    r"|(?P<and>&&)"
    r"|(?P<or>\|\|)"
    r"|(?P<cmp>==|!=|<=|>=|<|>)"
    r"|(?P<not>!)"
    r"|(?P<lparen>\()"
    r"|(?P<rparen>\))"
    r"|(?P<ident>[A-Za-z_][A-Za-z0-9_*-]*(?:\.[A-Za-z0-9_*-]+)*)"
)
_POOL_SELECT_ACTION = "forge-ci/ci.yml/actions/pool-select"
_CI_LINT_GATE_RE = re.compile(r"\bci[-_]lint\s+(?:plan|gate|cache\s+janitor)\b")

_PLANNER_EXACT: frozenset[str] = frozenset(
    {
        "plan",
        "planner",
        "route",
        "router",
        "prepare",
        "precheck",
        "gate",
        "ci-mode",
        "path-selection",
        "ci-pre",
        "ci-summary",
        "summary",
        "summarize",
        "full-coverage",
        "ci-ok",
        "cancel-superseded",
        "cache-janitor",
        "queue-cache-janitor",
        "cache-budget",
        "owner-attestation",
        "release-completeness",
    }
)
_PLANNER_SUFFIXES: tuple[str, ...] = ("-gate", "-plan", "-planner", "-route", "-router", "-summary", "-janitor")
_PLANNER_PREFIXES: tuple[str, ...] = ("plan-", "route-", "gate-")

_TERMINAL_EXACT: frozenset[str] = frozenset(
    {
        "gate",
        "ci-summary",
        "summary",
        "summarize",
        "full-coverage",
        "ci-ok",
        "cache-janitor",
        "queue-cache-janitor",
        "release-completeness",
    }
)
_TERMINAL_SUFFIXES: tuple[str, ...] = ("-gate", "-summary", "-janitor")

_CONFIG_EXACT: frozenset[str] = frozenset(
    {
        "route",
        "router",
        "plan",
        "planner",
        "prepare",
        "precheck",
        "ci-mode",
        "path-selection",
        "ci-pre",
        "gate",
    }
)
_CONFIG_SUFFIXES: tuple[str, ...] = ("-gate", "-plan", "-route")
_CONFIG_PREFIXES: tuple[str, ...] = ("plan-", "route-", "gate-")

_FIX_TWO_STAGE = (
    "move decision logic into a Stage-1 Python planner/gate job emitting flat outputs, "
    "and read a single pre-computed output here (or add a same-line `# ci-lint: allow GEN-043 <reason>`)"
)


@dataclass(frozen=True)
class ExprMetrics:
    """Static complexity and context summary for one GitHub Actions expression."""

    and_count: int
    or_count: int
    cmp_count: int
    not_count: int
    max_paren_depth: int
    has_always: bool
    has_not_cancelled: bool
    has_needs: bool
    raw_contexts: frozenset[str]
    checked_need_results: frozenset[str]
    normalized: str

    @property
    def bool_ops(self) -> int:
        return self.and_count + self.or_count

    @property
    def total_ops(self) -> int:
        return self.and_count + self.or_count + self.cmp_count + self.not_count

    @property
    def mixes_and_or(self) -> bool:
        return self.and_count > 0 and self.or_count > 0


@dataclass(frozen=True)
class _Token:
    kind: str
    value: str


@dataclass(frozen=True)
class _JobLoc:
    header_line: int | None
    header_raw: str
    if_line: int | None
    if_raw: str


@dataclass(frozen=True)
class _DupSite:
    job_id: str
    line: int | None
    expr: str


@dataclass(frozen=True)
class _IdentSummary:
    has_always: bool
    has_not_cancelled: bool
    has_needs: bool
    raw_contexts: frozenset[str]
    checked_need_results: frozenset[str]


def strip_gha_wrapper(expr: str) -> str:
    text = expr.strip()
    if text.startswith("${{") and text.endswith("}}"):
        return text[3:-2].strip()
    return text


def extract_expressions(value: str) -> list[str]:
    """Return every `${{ ... }}` body embedded in a YAML output string."""

    return [match.group(1).strip() for match in _EXPR_BLOCK_RE.finditer(value)]


def _tokenize(body: str) -> list[_Token]:
    tokens: list[_Token] = []
    for match in _TOKEN_RE.finditer(body):
        kind = match.lastgroup
        if kind is not None:
            tokens.append(_Token(kind, match.group(0)))
    return tokens


def _max_group_paren_depth(tokens: list[_Token]) -> int:
    stack: list[bool] = []
    depth = 0
    max_depth = 0
    prev_kind = ""
    for tok in tokens:
        if tok.kind == "lparen":
            is_group = prev_kind != "ident"
            stack.append(is_group)
            if is_group:
                depth += 1
                max_depth = max(max_depth, depth)
        elif tok.kind == "rparen" and stack:
            if stack.pop():
                depth -= 1
        prev_kind = tok.kind
    return max_depth


def _is_call(tokens: list[_Token], idx: int) -> bool:
    return idx + 1 < len(tokens) and tokens[idx + 1].kind == "lparen"


def _analyze_idents(tokens: list[_Token]) -> _IdentSummary:
    has_always = False
    has_not_cancelled = False
    has_needs = False
    raw_contexts: set[str] = set()
    checked_results: set[str] = set()

    for idx, tok in enumerate(tokens):
        if tok.kind != "ident":
            continue
        low = tok.value.lower()
        if _is_call(tokens, idx):
            if low == "always":
                has_always = True
            elif low == "cancelled" and idx > 0 and tokens[idx - 1].kind == "not":
                has_not_cancelled = True
            continue
        parts = tok.value.split(".")
        root = parts[0].lower()
        if root in _RAW_CONTEXT_ROOTS:
            raw_contexts.add(low)
        elif root == "needs":
            has_needs = True
            if len(parts) >= 3 and parts[2].lower() == "result":
                checked_results.add(parts[1])

    return _IdentSummary(
        has_always=has_always,
        has_not_cancelled=has_not_cancelled,
        has_needs=has_needs,
        raw_contexts=frozenset(raw_contexts),
        checked_need_results=frozenset(checked_results),
    )


def analyze_expression(raw: str) -> ExprMetrics:
    """Tokenize and measure one GitHub Actions expression (ignoring string literals)."""

    body = strip_gha_wrapper(raw)
    tokens = _tokenize(body)
    and_count = sum(1 for t in tokens if t.kind == "and")
    or_count = sum(1 for t in tokens if t.kind == "or")
    cmp_count = sum(1 for t in tokens if t.kind == "cmp")
    not_count = sum(1 for t in tokens if t.kind == "not")
    idents = _analyze_idents(tokens)
    return ExprMetrics(
        and_count=and_count,
        or_count=or_count,
        cmp_count=cmp_count,
        not_count=not_count,
        max_paren_depth=_max_group_paren_depth(tokens),
        has_always=idents.has_always,
        has_not_cancelled=idents.has_not_cancelled,
        has_needs=idents.has_needs,
        raw_contexts=idents.raw_contexts,
        checked_need_results=idents.checked_need_results,
        normalized=" ".join(body.split()),
    )


def _norm_id(job_id: str) -> str:
    return job_id.strip().lower().replace("_", "-")


def _job_uses_tojson_needs(job: dict[str, YamlValue]) -> bool:
    return "tojson(needs)" in json.dumps(job, sort_keys=True).lower()


def _job_runs_planner_tool(job: dict[str, YamlValue]) -> bool:
    for step in steps_of(job):
        uses = step.get("uses")
        if isinstance(uses, str) and uses.strip().partition("@")[0].lower() == _POOL_SELECT_ACTION:
            return True
        run = step.get("run")
        if isinstance(run, str) and _CI_LINT_GATE_RE.search(run):
            return True
    return False


def _is_planner_or_gate_job(job_id: str, job: dict[str, YamlValue]) -> bool:
    norm = _norm_id(job_id)
    if norm in _PLANNER_EXACT or norm.endswith(_PLANNER_SUFFIXES) or norm.startswith(_PLANNER_PREFIXES):
        return True
    return _job_uses_tojson_needs(job) or _job_runs_planner_tool(job)


def _is_terminal_or_gate_job(job_id: str, job: dict[str, YamlValue]) -> bool:
    norm = _norm_id(job_id)
    if norm in _TERMINAL_EXACT or norm.endswith(_TERMINAL_SUFFIXES):
        return True
    return _job_uses_tojson_needs(job) or _job_runs_planner_tool(job)


def _is_config_job_id(job_id: str) -> bool:
    norm = _norm_id(job_id)
    return norm in _CONFIG_EXACT or norm.endswith(_CONFIG_SUFFIXES) or norm.startswith(_CONFIG_PREFIXES)


def _needs_list(job: dict[str, YamlValue]) -> list[str]:
    needs = job.get("needs")
    if isinstance(needs, str):
        return [needs]
    if isinstance(needs, list):
        return [str(item) for item in needs if isinstance(item, str)]
    return []


def _allowed(raw: str) -> bool:
    return any(re.search(r"\w", m.group("reason")) for m in _ALLOW_RE.finditer(raw))


def _line_indent(line: str) -> int:
    return len(line) - len(line.lstrip())


def _find_job_header(lines: list[str], job_id: str) -> int | None:
    pattern = re.compile(rf"^(?P<q>['\"]?){re.escape(job_id)}(?P=q)\s*:")
    in_jobs = False
    job_indent: int | None = None
    for idx, raw in enumerate(lines):
        stripped = raw.lstrip()
        if not stripped or stripped.startswith("#"):
            continue
        indent = _line_indent(raw)
        if indent == 0:
            in_jobs = re.match(r"^jobs\s*:", stripped) is not None
            job_indent = None
            continue
        if not in_jobs:
            continue
        if job_indent is None:
            job_indent = indent
        if indent == job_indent and pattern.match(stripped):
            return idx
    return None


def _find_child_key(lines: list[str], parent_idx: int, key: str) -> int | None:
    parent_indent = _line_indent(lines[parent_idx])
    child_indent: int | None = None
    pattern = re.compile(rf"^(?P<q>['\"]?){re.escape(key)}(?P=q)\s*:")
    for idx in range(parent_idx + 1, len(lines)):
        raw = lines[idx]
        stripped = raw.lstrip()
        if not stripped or stripped.startswith("#"):
            continue
        indent = _line_indent(raw)
        if indent <= parent_indent:
            break
        if child_indent is None:
            child_indent = indent
        if indent == child_indent and pattern.match(stripped):
            return idx
    return None


def _job_loc(lines: list[str], job_id: str) -> _JobLoc:
    header_idx = _find_job_header(lines, job_id)
    if header_idx is None:
        return _JobLoc(None, "", None, "")
    if_idx = _find_child_key(lines, header_idx, "if")
    return _JobLoc(
        header_line=header_idx + 1,
        header_raw=lines[header_idx],
        if_line=if_idx + 1 if if_idx is not None else None,
        if_raw=lines[if_idx] if if_idx is not None else "",
    )


def _output_key_loc(lines: list[str], job_id: str, out_key: str) -> _JobLoc:
    header_idx = _find_job_header(lines, job_id)
    if header_idx is None:
        return _JobLoc(None, "", None, "")
    outputs_idx = _find_child_key(lines, header_idx, "outputs")
    key_idx = _find_child_key(lines, outputs_idx, out_key) if outputs_idx is not None else None
    return _JobLoc(
        header_line=header_idx + 1,
        header_raw=lines[header_idx],
        if_line=key_idx + 1 if key_idx is not None else None,
        if_raw=lines[key_idx] if key_idx is not None else "",
    )


def _complexity_reasons(metrics: ExprMetrics) -> list[str]:
    reasons: list[str] = []
    if metrics.total_ops > MAX_OPS:
        reasons.append(f"{metrics.total_ops} operators (max {MAX_OPS})")
    if metrics.mixes_and_or:
        reasons.append("mixes && and ||")
    if metrics.max_paren_depth > MAX_PAREN_DEPTH:
        reasons.append(f"paren nesting depth {metrics.max_paren_depth} (max {MAX_PAREN_DEPTH})")
    return reasons


def _check_clause_a_if(wf_path: str, job_id: str, loc: _JobLoc, metrics: ExprMetrics) -> list[Hit]:
    reasons = _complexity_reasons(metrics)
    if not reasons:
        return []
    msg = f"GEN-043a (complex-gate): job '{job_id}' `if:` exceeds complexity budget ({', '.join(reasons)})"
    return [
        Hit(
            kind=f"GEN-043a:{job_id}:if",
            finding=Finding(RULE, msg, _FIX_TWO_STAGE, path=wf_path, line=loc.if_line or loc.header_line),
        )
    ]


def _check_clause_a_outputs(wf_path: str, lines: list[str], job_id: str, job: dict[str, YamlValue]) -> list[Hit]:
    hits: list[Hit] = []
    for out_key, out_val in as_dict(job.get("outputs")).items():
        if not isinstance(out_val, str):
            continue
        oloc = _output_key_loc(lines, job_id, out_key)
        if _allowed(oloc.header_raw) or _allowed(oloc.if_raw):
            continue
        for expr in extract_expressions(out_val):
            reasons = _complexity_reasons(analyze_expression(expr))
            if not reasons:
                continue
            msg = (
                f"GEN-043a (complex-gate): job '{job_id}' `outputs.{out_key}` exceeds complexity budget "
                f"({', '.join(reasons)})"
            )
            hits.append(
                Hit(
                    kind=f"GEN-043a:{job_id}:outputs.{out_key}",
                    finding=Finding(RULE, msg, _FIX_TWO_STAGE, path=wf_path, line=oloc.if_line or oloc.header_line),
                )
            )
            break
    return hits


def _check_clause_b(
    wf_path: str, job_id: str, job: dict[str, YamlValue], loc: _JobLoc, metrics: ExprMetrics
) -> list[Hit]:
    if _is_planner_or_gate_job(job_id, job):
        return []
    raw_list = sorted(metrics.raw_contexts)
    if metrics.has_needs and raw_list:
        detail = f"mixes `needs.*` with raw context ({', '.join(raw_list)})"
    elif len(raw_list) >= 2:
        detail = f"references {len(raw_list)} raw contexts directly ({', '.join(raw_list)})"
    else:
        return []
    msg = f"GEN-043b (raw-context-in-gate): consumer job '{job_id}' `if:` {detail}"
    return [
        Hit(
            kind=f"GEN-043b:{job_id}",
            finding=Finding(RULE, msg, _FIX_TWO_STAGE, path=wf_path, line=loc.if_line or loc.header_line),
        )
    ]


def _check_clause_c(
    wf_path: str, job_id: str, job: dict[str, YamlValue], loc: _JobLoc, metrics: ExprMetrics
) -> list[Hit]:
    needs = _needs_list(job)
    if not metrics.has_always or len(needs) < 2 or _is_terminal_or_gate_job(job_id, job):
        return []
    missing: list[str] = []
    if not metrics.has_not_cancelled:
        missing.append("!cancelled()")
    for dep in needs:
        if not _is_config_job_id(dep) and dep not in metrics.checked_need_results:
            missing.append(f"needs.{dep}.result")
    if not missing:
        return []
    msg = (
        f"GEN-043c (unguarded-always): job '{job_id}' uses `always()` with {len(needs)} `needs:` "
        f"without checking {', '.join(missing)}"
    )
    fix = (
        "replace `always()` with a Stage-1 gate job that inspects `toJSON(needs)` and emits a single "
        "boolean output, or guard with `!cancelled()` and every non-config `needs.<job>.result` "
        f"(or add a same-line `# ci-lint: allow {RULE} <reason>`)"
    )
    return [
        Hit(
            kind=f"GEN-043c:{job_id}",
            finding=Finding(RULE, msg, fix, path=wf_path, line=loc.if_line or loc.header_line),
        )
    ]


def _check_clause_d(wf_path: str, dup_sites: list[_DupSite]) -> list[Hit]:
    grouped: dict[str, list[_DupSite]] = {}
    for site in dup_sites:
        grouped.setdefault(site.expr, []).append(site)
    hits: list[Hit] = []
    for expr, sites in sorted(grouped.items()):
        if len(sites) < 2:
            continue
        first = sites[0].job_id
        for dup in sites[1:]:
            msg = (
                f"GEN-043d (duplicated-multi-op-gate): job '{dup.job_id}' duplicates multi-op `if:` "
                f"from job '{first}' ({len(sites)} jobs in {wf_path})"
            )
            hits.append(
                Hit(
                    kind=f"GEN-043d:{expr}",
                    finding=Finding(RULE, msg, _FIX_TWO_STAGE, path=wf_path, line=dup.line),
                )
            )
    return hits


def _scan_workflow_doc(wf_path: str, doc: YamlValue, text: str) -> list[Hit]:
    lines = text.splitlines()
    hits: list[Hit] = []
    dup_candidates: list[_DupSite] = []

    for job_id, job in jobs_of(as_dict(doc)).items():
        hits.extend(_check_clause_a_outputs(wf_path, lines, job_id, job))
        cond = job.get("if")
        if not isinstance(cond, str):
            continue
        loc = _job_loc(lines, job_id)
        if _allowed(loc.header_raw) or _allowed(loc.if_raw):
            continue
        metrics = analyze_expression(cond)
        hits.extend(_check_clause_a_if(wf_path, job_id, loc, metrics))
        hits.extend(_check_clause_b(wf_path, job_id, job, loc, metrics))
        hits.extend(_check_clause_c(wf_path, job_id, job, loc, metrics))
        if metrics.bool_ops >= MIN_DUP_BOOL_OPS:
            dup_candidates.append(_DupSite(job_id, loc.if_line or loc.header_line, metrics.normalized))

    hits.extend(_check_clause_d(wf_path, dup_candidates))
    return hits


def _parse_yaml_text(text: str) -> YamlValue | None:
    try:
        import yaml  # type: ignore[import-untyped]
    except ImportError:
        with tempfile.TemporaryDirectory(prefix="ci-gen043-") as scratch:
            staged = Path(scratch) / "workflow.yml"
            staged.write_text(text, encoding="utf-8")
            loaded = load_yaml_file(staged)
            return loaded.document if loaded.status == LoadStatus.OK else None
    try:
        return yaml.safe_load(text)
    except Exception:  # noqa: BLE001 - unparseable base text returns None
        return None


def _kinds_in_text(rel: str, text: str) -> list[str]:
    doc = _parse_yaml_text(text)
    if doc is None:
        return []
    return [hit.kind for hit in _scan_workflow_doc(rel, doc, text)]


def check_gen_043(
    repo_root: Path,
    *,
    base: Base | None = None,
    env: Mapping[str, str] | None = None,
) -> list[Finding]:
    """GEN-043: enforce two-stage typed workflow decision gates with merge-base ratchet."""

    hits: list[Hit] = []
    for wf in load_workflows(repo_root):
        if wf.status != LoadStatus.OK or wf.document is None:
            continue
        try:
            text = (repo_root / wf.path).read_text(encoding="utf-8")
        except OSError:
            text = ""
        hits.extend(_scan_workflow_doc(wf.path, wf.document, text))
    return mark_new(repo_root, hits, _kinds_in_text, base, env)


# --- `ci-lint workflow-gates` -------------------------------------------------


def _cmd_workflow_gates(args: argparse.Namespace) -> int:
    findings = check_gen_043(Path(args.repo).resolve(), base=Base(args.base_ref, args.base_sha))
    for finding in findings:
        print(finding.render())
    new = sum(1 for f in findings if f.status == Status.VIOLATION)
    print(f"ci-lint workflow-gates: {new} violation(s), {len(findings) - new} needs_review")
    return 1 if new else 0


def register(sub: argparse._SubParsersAction) -> None:  # type: ignore[type-arg]
    parser = sub.add_parser("workflow-gates", help="GEN-043: two-stage typed workflow decision gates")
    parser.add_argument("--repo", default=".", help="repository root (default: .)")
    parser.add_argument("--base-ref", default=Base().ref, help="ref whose merge base counts as existing")
    parser.add_argument("--base-sha", default=None, help="explicit base commit, for a shallow checkout")
    parser.set_defaults(func=_cmd_workflow_gates)
