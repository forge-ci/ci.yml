"""GEN-044 unit tests: decentralized agent instructions & OKF knowledge bundle."""

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from ci_lint.cli import main as cli_main
from ci_lint.finding import Status
from ci_lint.proc import run_captured
from ci_lint.rules.agent_docs import (
    ROOT_MAX_BYTES,
    ROOT_MAX_LINES,
    SUBTREE_MAX_BYTES,
    check_gen_044,
    fix_knowledge_index,
)
from ci_lint.rules.new_since_base import Base


def _git(cwd: Path, *args: str) -> str:
    res = run_captured(["git", *args], cwd=cwd, timeout=30)
    if not res.ok:
        raise AssertionError(f"git {' '.join(args)} failed: {res.stderr}")
    return res.stdout.strip()


def _init_repo(root: Path) -> None:
    _git(root, "init", "-b", "main")
    _git(root, "config", "user.name", "Test")
    _git(root, "config", "user.email", "test@example.com")


def _commit_all(root: Path, message: str) -> str:
    _git(root, "add", "-A")
    _git(root, "commit", "-m", message)
    return _git(root, "rev-parse", "HEAD")


class TestGen044(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix="test-gen044-")
        self.root = Path(self._tmp.name)
        _init_repo(self.root)

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def _write(self, rel: str, content: str) -> Path:
        path = self.root / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content, encoding="utf-8")
        return path

    def test_clean_obs_rust_style_repo_passes(self) -> None:
        self._write(
            "AGENTS.md",
            "# Repo\n\nSee [knowledge index](docs/knowledge/index.md) and [guide](docs/guide.md).\n",
        )
        self._write("CLAUDE.md", "@AGENTS.md\n")
        self._write("docs/guide.md", "# Guide\n")
        self._write(
            "docs/knowledge/index.md",
            "---\n"
            "type: index\n"
            "description: Durable project traps.\n"
            "---\n\n"
            "<!-- concepts: generated, `ci-lint agent-docs --fix` writes this list -->\n"
            "- [Lock order](lock-order.md) — Acquire outer lock before inner lock.\n"
            "<!-- /concepts -->\n",
        )
        self._write(
            "docs/knowledge/lock-order.md",
            "---\n"
            "type: concept\n"
            "title: Lock order\n"
            "description: Acquire outer lock before inner lock.\n"
            "---\n\n"
            "Details.\n",
        )
        base_sha = _commit_all(self.root, "init")
        findings = check_gen_044(self.root, base=Base(sha=base_sha))
        self.assertEqual([], findings)

    def test_clause_a_root_budget_and_growth_ratchet(self) -> None:
        self._write("AGENTS.md", "# Small\n")
        base_sha = _commit_all(self.root, "small")

        # Newly exceeding byte ceiling -> VIOLATION
        big_v1 = "# Big\n" + ("x" * (ROOT_MAX_BYTES + 200)) + "\n"
        self._write("AGENTS.md", big_v1)
        findings_new = check_gen_044(self.root, base=Base(sha=base_sha))
        self.assertEqual(1, len(findings_new))
        self.assertEqual(Status.VIOLATION, findings_new[0].status)
        self.assertIn("GEN-044a", findings_new[0].message)

        # Commit oversized baseline; unchanged -> NEEDS_REVIEW
        oversized_base = _commit_all(self.root, "oversized")
        findings_same = check_gen_044(self.root, base=Base(sha=oversized_base))
        self.assertEqual(1, len(findings_same))
        self.assertEqual(Status.NEEDS_REVIEW, findings_same[0].status)

        # Shrinking (still oversized) -> NEEDS_REVIEW (encourages incremental burn-down)
        self._write("AGENTS.md", "# Big\n" + ("x" * (ROOT_MAX_BYTES + 100)) + "\n")
        findings_shrunk = check_gen_044(self.root, base=Base(sha=oversized_base))
        self.assertEqual(1, len(findings_shrunk))
        self.assertEqual(Status.NEEDS_REVIEW, findings_shrunk[0].status)

        # Growing an already-oversized file -> VIOLATION
        self._write("AGENTS.md", big_v1 + "more bloat\n")
        findings_grew = check_gen_044(self.root, base=Base(sha=oversized_base))
        self.assertEqual(1, len(findings_grew))
        self.assertEqual(Status.VIOLATION, findings_grew[0].status)
        self.assertIn("grew from", findings_grew[0].message)

    def test_clause_a_line_ceiling_and_header_waiver(self) -> None:
        self._write("AGENTS.md", "# Small\n")
        base_sha = _commit_all(self.root, "init")

        self._write("AGENTS.md", "\n".join(f"line {i}" for i in range(ROOT_MAX_LINES + 5)) + "\n")
        findings = check_gen_044(self.root, base=Base(sha=base_sha))
        self.assertEqual(1, len(findings))
        self.assertEqual(Status.VIOLATION, findings[0].status)

        self._write(
            "AGENTS.md",
            "<!-- ci-lint: allow GEN-044 active migration tracked in #5412 -->\n"
            + "\n".join(f"line {i}" for i in range(ROOT_MAX_LINES + 5))
            + "\n",
        )
        self.assertEqual([], check_gen_044(self.root, base=Base(sha=base_sha)))

    def test_clause_b_single_source_modes(self) -> None:
        self._write("AGENTS.md", "# Root\n")
        base_sha = _commit_all(self.root, "init")

        # Short pointer file -> OK
        self._write("CLAUDE.md", "Read [AGENTS.md](AGENTS.md) first.\n")
        self.assertEqual([], check_gen_044(self.root, base=Base(sha=base_sha)))

        # Symlink -> OK
        (self.root / "CLAUDE.md").unlink()
        (self.root / "CLAUDE.md").symlink_to("AGENTS.md")
        self.assertEqual([], check_gen_044(self.root, base=Base(sha=base_sha)))

        # Divergent full CLAUDE.md -> VIOLATION
        (self.root / "CLAUDE.md").unlink()
        self._write(
            "CLAUDE.md",
            "\n".join(f"- rule {i}" for i in range(15)) + "\n",
        )
        findings = check_gen_044(self.root, base=Base(sha=base_sha))
        self.assertEqual(1, len(findings))
        self.assertEqual(Status.VIOLATION, findings[0].status)
        self.assertIn("GEN-044b", findings[0].message)

    def test_clause_c_broken_links_local_paths_and_fences(self) -> None:
        self._write("AGENTS.md", "# Root\n")
        self._write("docs/real.md", "# Real\n")
        base_sha = _commit_all(self.root, "init")

        self._write(
            "AGENTS.md",
            "# Root\n\n"
            "- [ok](docs/real.md#section)\n"
            "- [web](https://example.com/x)\n"
            "- [anchor](#top)\n"
            "- `[ignored](docs/missing-inline.md)`\n"
            "```md\n"
            "[ignored](docs/missing-fence.md)\n"
            "```\n"
            "- [missing](docs/nope.md)\n"
            "- [win](C:/Users/alice/repo/AGENTS.md)\n"
            "- [waived](docs/waived.md) <!-- ci-lint: allow GEN-044 generated later -->\n",
        )
        findings = check_gen_044(self.root, base=Base(sha=base_sha))
        self.assertEqual(2, len(findings))
        self.assertTrue(all(f.status == Status.VIOLATION for f in findings))
        joined = "\n".join(f.message for f in findings)
        self.assertIn("docs/nope.md", joined)
        self.assertIn("C:/Users/alice/repo/AGENTS.md", joined)

    def test_clause_d_okf_frontmatter_comment_cut_and_fix(self) -> None:
        self._write("AGENTS.md", "# Root\n\nSee [kb](docs/knowledge/index.md).\n")
        base_sha = _commit_all(self.root, "init")

        self._write(
            "docs/knowledge/index.md",
            "---\n"
            "type: index\n"
            "description: Index of traps.\n"
            "---\n\n"
            "<!-- concepts: generated, `./lint --fix` writes this list -->\n"
            "- [Stale](stale.md) — Old\n"
            "<!-- /concepts -->\n",
        )
        self._write(
            "docs/knowledge/zeta.md",
            "---\ntype: concept\ntitle: Zeta trap\ndescription: Unquoted #123 breaks YAML.\n---\n\nBody.\n",
        )
        findings = check_gen_044(self.root, base=Base(sha=base_sha))
        messages = [f.message for f in findings]
        self.assertTrue(any("unquoted ` #`" in m for m in messages))
        self.assertTrue(any("out of sync" in m for m in messages))

        # Quote description, then run --fix to regenerate index.md preserving custom start marker
        self._write(
            "docs/knowledge/zeta.md",
            '---\ntype: concept\ntitle: Zeta trap\ndescription: "Quoted #123 works in YAML."\n---\n\nBody.\n',
        )
        self.assertTrue(fix_knowledge_index(self.root))
        index_text = (self.root / "docs/knowledge/index.md").read_text(encoding="utf-8")
        self.assertIn("<!-- concepts: generated, `./lint --fix` writes this list -->", index_text)
        self.assertIn("- [Zeta trap](zeta.md) — Quoted #123 works in YAML.", index_text)
        self.assertEqual([], check_gen_044(self.root, base=Base(sha=base_sha)))

    def test_clause_d_unlinked_knowledge_bundle_flagged(self) -> None:
        self._write("AGENTS.md", "# Root\n")
        base_sha = _commit_all(self.root, "init")
        self._write(
            "docs/knowledge/index.md",
            "---\n"
            "type: index\n"
            "description: Traps.\n"
            "---\n\n"
            "<!-- concepts: generated, `ci-lint agent-docs --fix` writes this list -->\n"
            "<!-- /concepts -->\n",
        )
        findings = check_gen_044(self.root, base=Base(sha=base_sha))
        self.assertTrue(any("does not link to `docs/knowledge/index.md`" in f.message for f in findings))

    def test_clause_e_subtree_budget_and_cli(self) -> None:
        self._write("AGENTS.md", "# Root\n")
        base_sha = _commit_all(self.root, "init")

        self._write("crates/foo/AGENTS.md", "# Foo\n" + ("y" * (SUBTREE_MAX_BYTES + 100)) + "\n")
        findings = check_gen_044(self.root, base=Base(sha=base_sha))
        self.assertEqual(1, len(findings))
        self.assertEqual(Status.VIOLATION, findings[0].status)
        self.assertIn("GEN-044e", findings[0].message)

        rc = cli_main(["agent-docs", "--repo", str(self.root), "--base-sha", base_sha])
        self.assertEqual(1, rc)


if __name__ == "__main__":
    unittest.main()
