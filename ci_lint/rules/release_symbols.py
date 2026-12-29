"""REL-009 static checks on native release build and upload paths (#573)."""

from __future__ import annotations

import fnmatch
import json
import re
import shlex
import tomllib
from dataclasses import dataclass
from pathlib import Path

from ci_lint.finding import Finding
from ci_lint.rules.release_recompute import reachable_from_release, release_scope
from ci_lint.rules.test_invocations import logical_lines, split_commands_with_env
from ci_lint.toml_cursor import TomlValue
from ci_lint.workflow_replay_matrix import job_matrices
from ci_lint.workflow_scan import as_dict, get_on_section, jobs_of, load_workflows, steps_of
from ci_lint.yaml_io import LoadStatus, YamlValue

RULE = "REL-009"
POLICY = "https://github.com/forge-ci/ci.yml/blob/main/docs/policy-general.md#release-debug-symbol-sidecars"
_TRIPLE = re.compile(
    r"[\w.]+-(?:(?:unknown|pc|apple)-)?(?:linux-(?:gnu\w*|musl\w*|android)|windows-(?:msvc|gnu)|darwin)"
)
_BUILD = re.compile(r"\b(?:cargo(?:\s+\+\S+)?\s+(?:build|rustc|zigbuild)|soldr\s+(?:build|wheel)|maturin\s+build)\b")
_NATIVE_BUILD = re.compile(r"\b(?:cmake\s+--build|go\s+build|(?:clang|gcc|g\+\+|clang\+\+)\s)")
_NATIVE = re.compile(r"(?:\.exe|\.dll|\.so(?:\.\d+)*|\.dylib|\.pyd|\.msi|\.dmg|\.app)$", re.I)
_ARCHIVE = re.compile(r"\.(?:tar\.(?:zst|gz|xz)|tgz|zip|deb|rpm)$", re.I)
_SYMBOLS = re.compile(
    r"(?:[-_.](?:debug-)?symbols\.(?:tar\.(?:zst|gz|xz)|tgz|zip)|\.debug|\.pdb|\.dsym\.(?:zip|tar\.zst))$", re.I
)
_NON_RELEASE_ASSET = re.compile(
    r"(?:(?:^|[/_.-])(?:tests|docs|nextest)\.(?:tar\.|zip|tgz)"
    r"|(?:^|/)(?:logs|bundle-archive|(?:[\w-]+-)?debuginfo)(?:/|$))",
    re.I,
)
_EXPR = re.compile(r"\$\{\{\s*(.*?)\s*\}\}")
_SCRIPT = re.compile(r"(?<![\w/.-])((?:\./)?(?:ci|\.github/scripts)/[\w./-]+\.py)\b")
_MATRIX_GUARD = re.compile(
    r"""(?:matrix\.([\w-]+)\s*(==|!=)\s*'([^']*)'|(!?)\s*contains\(matrix\.([\w-]+),\s*'([^']*)'\))"""
)


@dataclass(frozen=True)
class Step:
    run: str
    args: tuple[str, ...]
    scripts: str
    uploads: tuple[str, ...]
    env: dict[str, YamlValue]


@dataclass(frozen=True)
class CargoProfiles:
    text: str
    document: dict[str, TomlValue]

    def setting(self, profile: str, key: str) -> TomlValue:
        tables = self.document.get("profile")
        seen: set[str] = set()
        while isinstance(tables, dict) and profile not in seen:
            seen.add(profile)
            table = tables.get(profile)
            if not isinstance(table, dict):
                break
            if key in table:
                return table[key]
            parent = table.get("inherits")
            if not isinstance(parent, str):
                break
            profile = parent
        return None

    def line(self, profile: str, key: str) -> int:
        section = re.search(rf"(?m)^[ \t]*\[profile\.{re.escape(profile)}\][^\n]*", self.text)
        if section is None:
            return 1
        body = self.text[section.end() :].split("\n[", 1)[0]
        setting = re.search(rf"(?m)^[ \t]*{re.escape(key)}\s*=", body)
        return self.text.count("\n", 0, section.end() + (setting.start() if setting else 0)) + 1


def _text(value: YamlValue) -> str:
    return value if isinstance(value, str) else ""


def _read(root: Path, path: str) -> str:
    candidate = (root / path).resolve()
    if not candidate.is_relative_to(root):
        return ""
    try:
        return candidate.read_text(encoding="utf-8")
    except (OSError, UnicodeError):
        return ""


def _expand(value: YamlValue, matrix: dict[str, YamlValue]) -> str:
    def replace(match: re.Match[str]) -> str:
        if match[1].startswith("matrix."):
            return _text(matrix.get(match[1][7:])) or match[0]
        return match[0]

    return _EXPR.sub(replace, _text(value))


def _reachable(condition: YamlValue, matrix: dict[str, YamlValue]) -> bool:
    if condition is False or not reachable_from_release(condition):
        return False
    value = _text(condition).removeprefix("${{").removesuffix("}}").strip()
    if value in {"false", "0"}:
        return False
    match = _MATRIX_GUARD.fullmatch(value)
    if match is None:
        return True
    key, op, expected, negate, contains_key, needle = match.groups()
    actual = matrix.get(key or contains_key)
    if not isinstance(actual, str):
        return True
    return ((needle in actual) != bool(negate)) if contains_key else ((actual == expected) == (op == "=="))


def _uploads(step: dict[str, YamlValue], args: tuple[str, ...], matrix: dict[str, YamlValue]) -> tuple[str, ...]:
    action = _text(step.get("uses")).lower().split("@", 1)[0]
    inputs = as_dict(step.get("with"))
    for prefix, key in (
        ("actions/upload-artifact", "path"),
        ("softprops/action-gh-release", "files"),
        ("ncipollo/release-action", "artifacts"),
        ("svenstaro/upload-release-action", "file"),
    ):
        if action == prefix:
            value = _expand(inputs.get(key), matrix)
            return tuple(
                path
                for field in value.splitlines()
                for item in field.split(",")
                if (path := item.strip()) and not path.startswith("!")
            )
    if args[:3] in {("gh", "release", "create"), ("gh", "release", "upload")}:
        return tuple(arg.split("#", 1)[0] for arg in args[3:] if not arg.startswith("-"))
    return ()


def _steps(root: Path, job: dict[str, YamlValue], matrix: dict[str, YamlValue]) -> list[Step]:
    result: list[Step] = []
    for step in steps_of(job):
        if not _reachable(step.get("if"), matrix):
            continue
        run = _expand(step.get("run"), matrix)
        env = {
            key: _expand(value, matrix) if isinstance(value, str) else value
            for key, value in as_dict(step.get("env")).items()
        }
        commands = [command for line in logical_lines(run) for command in split_commands_with_env(line)]
        if not commands:
            result.append(Step("", (), "", _uploads(step, (), matrix), env))
        for command in commands:
            args = tuple(command.tokens)
            text = shlex.join(args)
            scripts = "\n".join(_read(root, match[1]) for match in _SCRIPT.finditer(text))
            result.append(Step(text, args, scripts, _uploads(step, args, matrix), env | dict(command.env)))
    return result


def _symbol_path(path: str) -> bool:
    return bool(_SYMBOLS.search(path))


def _native_path(path: str, native_build: bool) -> bool:
    if _symbol_path(path) or not path or path.endswith(("-any.whl", ".crate")) or _NON_RELEASE_ASSET.search(path):
        return False
    return bool(
        _NATIVE.search(path)
        or (_ARCHIVE.search(path) and (native_build or _TRIPLE.search(path)))
        or re.search(r"/(?:release|bin)/[^/*]+$", path)
        or (native_build and path.endswith(("/*", "/**")))
        or (
            path.endswith(".whl")
            and not path.endswith("-any.whl")
            and (native_build or re.search(r"-(?:manylinux|musllinux|linux|win|macosx)", path))
        )
    )


def _target(matrix: dict[str, YamlValue], path: str, steps: list[Step], runner: str) -> str:
    for text in (
        path,
        *(_text(matrix.get(k)) for k in ("target", "triple")),
        *(step.run for step in steps if "--target " in step.run),
    ):
        match = _TRIPLE.search(text)
        if match:
            return match[0]
    return "" if "${{" in runner else runner


def _profile(step: Step) -> str | None:
    if not (_BUILD.search(step.run) or ("native_release_build.py" in step.run and '"--release"' in step.scripts)):
        return None
    match = re.search(r"--profile(?:=|\s+)([\w-]+)", step.run)
    if match:
        return match[1]
    return "release"


def _profile_value(value: YamlValue) -> str | bool | int | None:
    if isinstance(value, str):
        return {"true": True, "false": False, "0": 0, "1": 1, "2": 2}.get(value, value)
    return value if isinstance(value, (bool, int)) else None


def _finding(path: str, line: int, artifact: str, message: str, fix: str) -> Finding:
    return Finding(RULE, f"{artifact}: {message}", f"{fix} ({POLICY})", path, line, artifact=artifact)


def _cargo_findings(
    cargo: CargoProfiles, step: Step, profile: str, env: dict[str, YamlValue], target: str, artifact: str
) -> list[Finding]:
    prefix = f"CARGO_PROFILE_{profile.upper().replace('-', '_')}_"
    env = env | step.env

    def setting(key: str) -> TomlValue:
        override = env.get(prefix + key.upper().replace("-", "_"))
        return _profile_value(override) if override is not None else cargo.setting(profile, key)

    debug = setting("debug")
    strip = setting("strip")
    split = setting("split-debuginfo")
    os_name = _target_os(target)
    # Darwin's Cargo default is unpacked. Soldr's release driver explicitly
    # selects packed only in its Darwin target branch.
    if os_name == "macos" and re.search(
        r'(?m)^\s*if .*apple-darwin.*:\s*\n\s*env\["CARGO_PROFILE_RELEASE_SPLIT_DEBUGINFO"\] = "packed"',
        step.scripts,
    ):
        split = "packed"
    problems = {
        "debug": (
            debug not in (True, 1, 2, "line-tables-only", "limited", "full"),
            'set debug = "line-tables-only" or higher',
        ),
        "strip": (strip not in (None, False, "none"), 'set strip = "none" and strip after extraction'),
        "split-debuginfo": (_wrong_split(split, os_name), 'use "off" on Linux and "packed" on macOS'),
    }
    return [
        _finding(
            "Cargo.toml", cargo.line(profile, key), artifact, f"profile {profile!r} has {key} = {setting(key)!r}", fix
        )
        for key, (invalid, fix) in problems.items()
        if invalid
    ]


def _target_os(target: str) -> str:
    for name, hints in (("linux", ("linux", "ubuntu")), ("macos", ("darwin", "macos")), ("windows", ("windows",))):
        if any(hint in target.lower() for hint in hints):
            return name
    return ""


def _wrong_split(split: TomlValue, os_name: str) -> bool:
    if os_name == "macos":
        return split != "packed"
    if os_name == "windows":
        return False
    return split not in (None, "off")


def _split_step(step: Step, os_name: str) -> bool:
    if "--symbols-dir" in step.args and "stage_release_binaries.py" in step.run:
        return "--only-keep-debug" in step.scripts and ".dSYM" in step.scripts and ".pdb" in step.scripts
    if os_name == "linux":
        return "objcopy" in step.run and "--only-keep-debug" in step.args
    if os_name == "macos":
        return "dsymutil" in step.run or _copies_symbol(step, ".dSYM")
    if os_name == "windows":
        return _copies_symbol(step, ".pdb")
    return any(_split_step(step, platform) for platform in ("linux", "macos", "windows"))


def _copies_symbol(step: Step, suffix: str) -> bool:
    return (
        any(arg.lower() in {"cp", "copy", "copy-item", "install", "mv", "move-item"} for arg in step.args)
        and suffix.lower() in step.run.lower()
    )


def _same_asset(binary: str, symbols: str) -> bool:
    binary_name = Path(_NATIVE.sub("", _ARCHIVE.sub("", binary))).name
    symbol_name = Path(_SYMBOLS.sub("", symbols)).name
    target = _TRIPLE.search(binary)
    if target and target[0] not in symbol_name and "*" not in symbol_name:
        return False
    return (
        fnmatch.fnmatchcase(symbol_name, binary_name)
        or fnmatch.fnmatchcase(binary_name, symbol_name)
        or symbol_name.startswith(f"{binary_name}-v")
    )


def _packages_symbols(step: Step) -> bool:
    return (
        "package_release_archive.py" in step.run
        and "--label symbols" in step.run
        and "--label" in step.scripts
        and ".tar.zst" in step.scripts
    )


def _archive_step(step: Step) -> bool:
    return bool(
        step.args
        and (step.args[0] in {"tar", "zip", "7z", "Compress-Archive"} or "package_release_archive.py" in step.run)
    )


def _archive_outputs(steps: list[Step]) -> tuple[str, ...]:
    outputs: list[str] = []
    for step in steps:
        if _archive_step(step):
            output = next((arg for arg in step.args if _ARCHIVE.search(arg)), None)
            if output:
                outputs.append(output)
    return tuple(outputs)


def _uploaded_paths(uploads: tuple[str, ...], archives: tuple[str, ...]) -> tuple[str, ...]:
    paths: list[str] = []
    for pattern in uploads:
        expanded = [path for path in archives if fnmatch.fnmatchcase(path, pattern)] if "*" in pattern else []
        paths.extend(expanded or [pattern])
    return tuple(paths)


def _packaged_symbol_upload(binary: str, uploads: tuple[str, ...]) -> bool:
    # A broad glob can ship a sidecar only when a preceding package command
    # produced it. Match the output against the actual upload path.
    if "*" in binary:
        sidecar = binary.replace("*", "target-symbols")
    else:
        sidecar = _ARCHIVE.sub("-symbols.tar.zst", binary)
    return sidecar != binary and any(fnmatch.fnmatchcase(sidecar, path) for path in uploads)


def _inline_pdb(steps: list[Step]) -> bool:
    collected = any(
        _copies_symbol(step, ".pdb") or ("stage_release_binaries.py" in step.run and ".pdb" in step.scripts)
        for step in steps
    )
    recorded = any(
        "manifest" in step.run and ("debug_info" in step.scripts and ".pdb" in step.scripts or ".pdb" in step.run)
        for step in steps
    )
    return collected and recorded


def _symbol_findings(
    site: FindingSite, artifact: str, binary: str, target: str, steps: list[Step], upload_index: int
) -> list[Finding]:
    os_name = _target_os(target)
    upload = steps[upload_index]
    before_upload = steps[:upload_index]
    inline = bool(
        os_name == "windows" and "gnu" not in target and _ARCHIVE.search(binary) and _inline_pdb(before_upload)
    )
    archives = _archive_outputs(before_upload)
    assets = [
        path
        for step in steps
        for path in _uploaded_paths(step.uploads, archives)
        if _symbol_path(path) and _same_asset(binary, path)
    ]
    packages = [
        i
        for i, step in enumerate(before_upload)
        if _packages_symbols(step) and _packaged_symbol_upload(binary, upload.uploads)
    ]
    cutoff = min(packages, default=upload_index)
    cutoff = next((i for i, step in enumerate(steps[:cutoff]) if _archive_step(step)), cutoff)
    findings: list[Finding] = []
    if not (inline or assets or packages):
        findings.append(
            _finding(
                site.path,
                site.line,
                artifact,
                "release upload has no matching symbols asset",
                "upload a per-target *-symbols.tar.zst beside the binary",
            )
        )
    if not any(_split_step(step, os_name) for step in steps[:cutoff]):
        findings.append(
            _finding(
                site.path,
                site.line,
                artifact,
                "no post-link symbol extraction or collection before packaging",
                "extract or collect the target's debug symbols before packaging",
            )
        )
    return findings


@dataclass(frozen=True)
class FindingSite:
    path: str
    line: int


def _check_lane(
    root: Path,
    cargo: CargoProfiles | None,
    site: FindingSite,
    job: dict[str, YamlValue],
    env: dict[str, YamlValue],
    matrix: dict[str, YamlValue],
) -> list[Finding]:
    steps = _steps(root, job, matrix)
    builds = [(step, profile) for step in steps if (profile := _profile(step)) is not None]
    native_build = bool(builds) or any(_NATIVE_BUILD.search(step.run) for step in steps)
    runner = _expand(job.get("runs-on"), matrix)
    findings: list[Finding] = []
    for index, step in enumerate(steps):
        for binary in _uploaded_paths(step.uploads, _archive_outputs(steps[:index])):
            if not _native_path(binary, native_build):
                continue
            target = _target(matrix, binary, steps, runner)
            artifact = f"{binary}@{target}" if target else binary
            findings.extend(_symbol_findings(site, artifact, binary, target, steps, index))
            if cargo is not None:
                artifact_builds = [
                    (build, profile)
                    for build, profile in builds
                    if ("wheel" in build.run or "maturin" in build.run) == binary.endswith(".whl")
                ]
                for build, profile in artifact_builds or builds or [(step, "release")]:
                    findings.extend(_cargo_findings(cargo, build, profile, env, target, artifact))
    return findings


def _matrices(job: dict[str, YamlValue]) -> list[dict[str, YamlValue]]:
    try:
        return [as_dict(json.loads(row)) for row in job_matrices(job)]
    except ValueError:
        # Check shared steps even when lane values come from another job.
        return [{}]


def _dispatch(workflow_path: str, doc: dict[str, YamlValue]) -> bool:
    if "workflow_dispatch" not in get_on_section(doc):
        return False
    if re.search(r"\b(?:release|publish)\b", f"{Path(workflow_path).stem} {_text(doc.get('name'))}", re.I):
        return True
    return any(
        re.search(r"\bgh\s+release\s+(?:create|upload)\b", _text(step.get("run")))
        or _text(step.get("uses")).lower().startswith(("softprops/action-gh-release@", "ncipollo/release-action@"))
        for job in jobs_of(doc).values()
        for step in steps_of(job)
    )


def _job_line(source: str, job_id: str) -> int:
    match = re.search(rf"""(?m)^  ['"]?{re.escape(job_id)}['"]?:[ \t]*(?:#.*)?$""", source)
    return source.count("\n", 0, match.start()) + 1 if match else 1


def _check_workflow(root: Path, cargo: CargoProfiles | None, path: str, doc: dict[str, YamlValue]) -> list[Finding]:
    source = _read(root, path)
    findings: list[Finding] = []
    for job_id, job in jobs_of(doc).items():
        if not _reachable(job.get("if"), {}):
            continue
        site = FindingSite(path, _job_line(source, job_id))
        env = as_dict(doc.get("env")) | as_dict(job.get("env"))
        for matrix in _matrices(job):
            findings.extend(_check_lane(root, cargo, site, job, env, matrix))
    return findings


def check_rel_009(repo_root: Path) -> list[Finding]:
    root = repo_root.resolve()
    manifest = _read(root, "Cargo.toml")
    try:
        cargo = CargoProfiles(manifest, tomllib.loads(manifest)) if manifest else None
    except tomllib.TOMLDecodeError:
        cargo = None
    workflows = [workflow for workflow in load_workflows(root) if workflow.status == LoadStatus.OK]
    findings = [
        finding
        for workflow in release_scope(workflows, include_dispatch=_dispatch)
        for finding in _check_workflow(root, cargo, workflow.path, as_dict(workflow.document))
    ]
    return list(dict.fromkeys(findings))
