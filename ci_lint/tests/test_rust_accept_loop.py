"""RUST-046: an accept() error must not end an accept loop."""

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from ci_lint.finding import Status
from ci_lint.rules.rust_accept_loop import check_rust_046, scan_source


def _fn(body: str) -> str:
    return "async fn serve(listener: Listener) -> io::Result<()> {\n" + body + "\n    Ok(())\n}\n"


class ErrorEndsTheLoopTest(unittest.TestCase):
    def assert_hit(self, body: str) -> None:
        self.assertEqual(len(scan_source(_fn(body))), 1, body)

    def test_question_mark_in_loop(self) -> None:
        self.assert_hit("loop { let stream = listener.accept().await?; spawn(stream); }")

    def test_question_mark_through_an_adapter_in_while(self) -> None:
        self.assert_hit("while running() { let (s, _) = listener.accept().map_err(wrap)?; spawn(s); }")

    def test_select_arm_binding(self) -> None:
        self.assert_hit(
            "loop { tokio::select! {\n"
            " accepted = self.listener.accept(), if tasks.len() < max => { let (s, _) = accepted?; }\n"
            " _ = stop.wait() => return Ok(()),\n } }"
        )

    def test_let_binding_then_question_mark(self) -> None:
        self.assert_hit("loop { let accepted = listener.accept().await; let stream = accepted?; }")

    def test_match_arm_that_breaks(self) -> None:
        self.assert_hit(
            "loop { match listener.accept() {\n Ok((s, _)) => spawn(s),\n"
            " Err(e) if e.kind() == WouldBlock => sleep(),\n Err(_) => break,\n } }"
        )

    def test_for_over_incoming(self) -> None:
        self.assert_hit("for stream in listener.incoming() { match stream { Ok(s) => spawn(s), Err(_) => break, } }")

    def test_let_else_that_breaks(self) -> None:
        self.assert_hit("loop { let Ok(stream) = listener.accept() else { break }; spawn(stream); }")


class NotAHitTest(unittest.TestCase):
    def assert_clean(self, body: str) -> None:
        self.assertEqual(scan_source(_fn(body)), [], body)

    def test_retried_error(self) -> None:
        self.assert_clean(
            "loop { match listener.accept() { Ok(s) => spawn(s), Err(e) => { back_off(e); continue; } } }"
        )

    def test_conditional_give_up(self) -> None:
        self.assert_clean(
            "loop { match listener.accept() { Ok(s) => spawn(s),\n"
            " Err(e) => { if failures.retry(&e) { continue; } return Err(e); } } }"
        )

    def test_helper_returning_one_connection(self) -> None:
        self.assert_clean(
            "loop { let (s, peer) = self.inner.accept().await?; if bad(peer) { continue; } return Ok(s); }"
        )
        self.assert_clean("let w = loop { match listener.accept() { Ok(w) => break w, Err(e) => return Err(e), } };")

    def test_no_loop(self) -> None:
        self.assert_clean("let (stream, _) = self.inner.accept().await?;")

    def test_question_mark_inside_async_block_or_closure(self) -> None:
        self.assert_clean("loop { tasks.spawn(async move { let s = listener.accept().await?; Ok(s) }); }")
        self.assert_clean("loop { run(|| -> io::Result<()> { listener.accept()?; Ok(()) }); }")

    def test_bounded_for_loop(self) -> None:
        self.assert_clean("for _ in 0..count { let s = listener.accept()?; handle(s); }")

    def test_accept_with_arguments_is_not_a_listener(self) -> None:
        self.assert_clean("loop { let s = acceptor.accept(socket)?; }")

    def test_comments_strings_and_test_code(self) -> None:
        self.assert_clean('loop { // listener.accept()?\n log("listener.accept()?"); }')
        source = "#[cfg(test)]\nmod tests {\n fn f() { loop { listener.accept()?; } }\n}\n"
        self.assertEqual(scan_source(source), [])

    def test_allow_comment_needs_a_reason(self) -> None:
        self.assert_clean("loop { listener.accept()?; // ci-lint: allow RUST-046 one-shot fixture\n }")
        self.assertEqual(len(scan_source(_fn("loop { listener.accept()?; // ci-lint: allow RUST-046\n }"))), 1)


class CheckTest(unittest.TestCase):
    def test_reports_production_files_as_needs_review(self) -> None:
        source = _fn("loop { listener.accept()?; }")
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            for rel in ("src/server.rs", "src/server_tests.rs", "tests/server.rs"):
                (root / rel).parent.mkdir(exist_ok=True)
                (root / rel).write_text(source, encoding="utf-8")
            findings = check_rust_046(root)
        self.assertEqual([(f.path, f.line, f.status) for f in findings], [("src/server.rs", 2, Status.NEEDS_REVIEW)])


if __name__ == "__main__":
    unittest.main()
