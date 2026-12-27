"""GEN-045 is design feedback, not a new reason to reject a build."""

from __future__ import annotations

import io
import json
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path

from ci_lint.cli import main
from ci_lint.finding import Status
from ci_lint.rules.complexity import check_complexity


class StructuredInputsTest(unittest.TestCase):
    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)

    def test_six_inputs_across_languages(self) -> None:
        (self.root / "fetch.rs").write_text("""
impl Fetch {
    async fn download<'a, T: Into<Vec<u8>>>(&mut self, path: &'a str, url: T,
        size: Option<u64>, hash: String, cb: fn(u8, u8) -> bool, retry: bool,) {}
}
""")
        (self.root / "led.cpp.hpp").write_text("""
void Strip::draw(Point<int, int> p, int width, int height,
                 void (*cb)(int, int), int red, int green = mix(1, 2)) const FL_NO_EXCEPT {}
""")
        (self.root / "client.py").write_text("""
class Client:
    async def send(self, url, path, /, size, *, retries, digest, progress=None): pass
""")
        findings = [f for f in check_complexity(self.root).findings if f.rule == "GEN-045"]
        self.assertEqual([("client.py", 3), ("fetch.rs", 3), ("led.cpp.hpp", 2)], [(f.path, f.line) for f in findings])
        for f in findings:
            self.assertEqual(Status.NEEDS_REVIEW, f.status)
            self.assertIn("6 inputs", f.message)
            self.assertIn("input struct", f.fix)

    def test_no_calls_receivers_literals_or_nested_commas(self) -> None:
        (self.root / "lib.rs").write_text("""
// fn ignored(a:A,b:B,c:C,d:D,e:E,f:F) {}
fn short(&self, f: fn(u8,u8), b:B, c:C, d:D, e: Vec<(T,T)>) {}
const DOC: &str = r#"fn fake(a,b,c,d,e,f) {}"#;
""")
        (self.root / "api.h").write_text("""
#define DRAW(a,b,c,d,e,f) {}
void draw(int a, int b, int c, int d, int e, int f);
void draw(int a, int b, int c, int d, Pair<int, int> p = {1,2}) {
    render(a,b,c,d,e,f);
    if (render(a,b,c,d,e,f)) {}
    const char *doc = "void fake(a,b,c,d,e,f) {}";
}
""")
        (self.root / "lib.py").write_text("class C:\n    def f(self, a, b, c, d, e, *args, **kwargs): pass\n")
        (self.root / "broken.py").write_text("def incomplete(")
        self.assertFalse([f for f in check_complexity(self.root).findings if f.rule == "GEN-045"])

    def test_constructors_operators_and_callable_bounds(self) -> None:
        (self.root / "api.cpp").write_text("""
Widget(int x) : storage(x, 2, 3, 4, 5, 6) {}
Widget(int a,int b,int c,int d,int e,int f) : storage(a) {}
void shift(int a,int b,int c,int d,int e,int f = 1 << 4) {}
void digits(int a,int b,int c,int d,int e = 1'000,int f = 2'000) {}
void compare(int a,int b,int c,int d,int e,bool f = 2 < 4) {}
""")
        (self.root / "api.rs").write_text("fn process<F: Fn(u8) -> u8>(a:u8,b:u8,c:u8,d:u8,e:u8,cb:F) {}")
        names = [f.message.split()[0] for f in check_complexity(self.root).findings if f.rule == "GEN-045"]
        self.assertEqual(names, ["Widget", "shift", "digits", "compare", "process"])

    def test_only_bound_python_receivers_are_exempt(self) -> None:
        (self.root / "members.py").write_text("""
def register(cls, a, b, c, d, e): pass
class C:
    @staticmethod
    def standalone(self, a, b, c, d, e): pass
    @classmethod
    def build(cls, a, b, c, d, e): pass
    def method(this, a, b, c, d, e): pass
""")
        names = [f.message.split()[0] for f in check_complexity(self.root).findings if f.rule == "GEN-045"]
        self.assertEqual(names, ["register", "standalone"])

    def test_precheck_scope_excludes_untouched_files(self) -> None:
        from ci_lint.proc import run_captured
        from ci_lint.rules.new_since_base import Base

        def git(*args: str) -> None:
            result = run_captured(["git", *args], cwd=self.root, timeout=15)
            self.assertTrue(result.ok, result.stderr)

        git("init", "-b", "main")
        code = "void draw(int a,int b,int c,int d,int e,int f) {}\n"
        (self.root / "existing.cpp").write_text(code)
        git("add", ".")
        git("-c", "user.name=Test", "-c", "user.email=test@example.com", "commit", "-m", "base")
        (self.root / "new.cpp").write_text(code)
        (self.root / "staged.cpp").write_text(code)
        git("add", "staged.cpp")
        from ci_lint.repo_files import list_repo_files
        from ci_lint.rules.complexity import ComplexityScope

        files = tuple(list_repo_files(self.root))
        report = check_complexity(self.root, scope=ComplexityScope(files=files, input_base=Base(ref="main")))
        self.assertEqual([f.path for f in report.findings], ["new.cpp", "staged.cpp"])
        self.assertEqual(len(check_complexity(self.root).findings), 3)
        missing = check_complexity(self.root, scope=ComplexityScope(files=files, input_base=Base(sha="0" * 40)))
        self.assertEqual(len(missing.findings), 1)
        self.assertEqual(missing.findings[0].status, Status.NEEDS_REVIEW)
        self.assertIn("ci-lint complexity", missing.findings[0].fix)

    def test_grouped_options_and_vendor_code_are_quiet(self) -> None:
        (self.root / "synth.h").write_text("void setParams(const SynthParams& params) {}")
        (self.root / "fetch.rs").write_text("fn fetch(client: Client, url: &str, request: &Download) {}")
        vendor = self.root / "third_party"
        vendor.mkdir()
        (vendor / "lib.c").write_text("void old(int a,int b,int c,int d,int e,int f) {}")
        self.assertFalse(check_complexity(self.root).findings)

    def test_advice_in_json_does_not_fail_complexity(self) -> None:
        (self.root / "draw.cpp").write_text("void draw(int a,int b,int c,int d,int e,int f) {}\n")
        output = io.StringIO()
        with redirect_stdout(output), redirect_stderr(io.StringIO()):
            self.assertEqual(0, main(["complexity", "--repo", str(self.root), "--json"]))
        (finding,) = json.loads(output.getvalue())["findings"]
        self.assertEqual("GEN-045", finding["rule"])
        self.assertEqual("needs_review", finding["status"])
        self.assertIn("draw", finding["message"])
