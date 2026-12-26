"""Source-level checks for PY-006 and PY-007."""

import unittest

from ci_lint.python_launch import scan_source


class PythonLaunchTests(unittest.TestCase):
    def check(self, path: str, source: str, rule: str, *lines: int) -> None:
        found = scan_source(path, source)
        self.assertEqual([v.rule for v in found], [rule] * len(lines), found)
        self.assertEqual([v.line for v in found], list(lines))
        for v in found:
            self.assertIn("sys.path" if rule == "PY-006" else "uv run", v.reason)

    def test_mutations(self) -> None:
        for statement in (
            "s.path = []",
            "s.path: list[str] = []",
            "s.path += extra",
            "s.path.insert(0, root)",
            "p.append(root)",
            "p.extend(extra)",
            "p[0] = root",
            "p[:] = extra",
            "del p[1:]",
            "q.remove(root)",
            "q.pop()",
            "q *= 2",
            "q.clear()",
            "q[0:1] += extra",
        ):
            with self.subTest(statement):
                self.check(
                    "tests/test_app.py",
                    "import sys as s\nfrom sys import path as p\nq = p\n" + statement + " # ci-lint: allow PY-006 test",
                    "PY-006",
                    4,
                )

    def test_nested_aliases(self) -> None:
        self.check(
            "app.py",
            """import sys
module = sys
paths: list[str] = module.path
def run():
    paths.append('x')
    module.path[0] = 'x'
""",
            "PY-006",
            5,
            6,
        )

    def test_shadowing_and_reads(self) -> None:
        self.check(
            "app.py",
            """import sys
from sys import path
def unrelated(path, sys):
    path.insert(0, root)
    sys.path.remove(root)
def local():
    path = []
    path.append(root)
print(path[0], sys.path[:], root in sys.path)
sys.path.copy().append(root)
other.path.append(root)
path = path[:]
path.pop()
sys.path.reverse()
""",
            "PY-006",
            14,
        )

    def test_python_launches(self) -> None:
        self.check(
            "ci/build.py",
            """import subprocess as sp
from subprocess import check_call as launch
from sys import executable as exe
sp.run(["python3.12", "-u", "ci/build.py"])
launch((exe, str(ROOT / "a.py")))
run_captured(argv=[sys.executable, f"{root}/test.py"])
sp.Popen(args=['/usr/bin/python3', 'a b.py'])
sp.call('"python" "a b.py"', shell=True)
""",
            "PY-007",
            4,
            5,
            6,
            7,
            8,
        )

    def test_non_launches(self) -> None:
        self.check(
            "test.py",
            '''"""python ci/test.py"""
print("python x.py")
pool.run(["python", "x.py"])
subprocess.run(["uv", "run", "--no-project", "--offline", sys.executable, "x.py"])
subprocess.run(["python", "-c", "print(1)", "a.py"])
run_captured(["python3", "-m", "tool", "a.py"])
run_captured([sys.executable, "--version"])
run_captured([unknown, "x.py"])
''',
            "PY-007",
        )

    def test_shell(self) -> None:
        self.check(
            "ci/run.sh",
            """#!/bin/sh
echo 'python foo.py'
# python test.py
python -V
python3 - <<'PYCODE'
python fake.py
PYCODE
uv run --no-project --offline python3 foo.py
cd src && "python3.11" "a b.py"
FOO=x exec python -B ./ci/run.py
python -c "print('python x.py')" x.py
""",
            "PY-007",
            9,
            10,
        )

    def test_workflow(self) -> None:
        self.check(
            ".github/workflows/test.yml",
            """steps:
  - name: python example.py
    run: 'python ci/test.py'
  - run: |
      echo "python a.py"
      python3 ci/build.py
    env:
      TEXT: python ci/test.py
  - run: uv run python x.py
""",
            "PY-007",
            3,
            6,
        )

    def test_shebangs(self) -> None:
        for line in ("#!/usr/bin/env python3", "#!/usr/bin/python3.11", "#!/usr/bin/env -S python -u"):
            self.check("bin/test", line + "\nprint(1)", "PY-007", 1)
        self.check("tool.py", "#!/usr/bin/env -S uv run --offline --script\nprint(1)", "PY-007")

    def test_comprehension_scope(self) -> None:
        self.check(
            "test.py",
            """from sys import path
[path.append(x) for path in lists]
path.append(y)
""",
            "PY-006",
            3,
        )

    def test_wrapped_extensionless_python(self) -> None:
        self.check("bin/tool", "#!/usr/bin/env -S uv run --script\nimport sys\nsys.path.pop()", "PY-006", 3)

    def test_bound_commands(self) -> None:
        self.check(
            "test.py",
            """from ci_lint.proc import run_captured as execute
cmd = [sys.executable, "ci/test.py"]
execute(cmd)
cmd = ["uv", "run", "python", "ci/test.py"]
execute(cmd)
""",
            "PY-007",
            3,
        )

    def test_external_or_embedded(self) -> None:
        self.check(
            "run.sh",
            """python /usr/share/tool/example.py
python -m tool example.py
python -c 'print(1)' example.py
python --version
python <<-EOF
python example.py
EOF
""",
            "PY-007",
        )

    def test_quoted_interpreter(self) -> None:
        self.check(
            "check.py",
            """import sys, subprocess
subprocess.run(f'"{sys.executable}" "ci/test suite.py"', shell=True)
""",
            "PY-007",
            2,
        )
        self.check("action.yml", """run: '"python3" "ci/test suite.py"'""", "PY-007", 1)

    def test_folded_run_lines(self) -> None:
        self.check(
            "ci.yml",
            """steps:
  - run: >-
      python3
      ci/build.py
  - run: >-
      uv run
      python3 ci/build.py
  - run: |
      python3
      ci/build.py
  - run: python ci/test.py
""",
            "PY-007",
            3,
            11,
        )

    def test_script_extensions(self) -> None:
        for script in ("ci/app.pyw", "ci/build.PY"):
            with self.subTest(script):
                self.check("check.sh", f"python3 {script}", "PY-007", 1)

    def test_folded_command_after_separator(self) -> None:
        self.check("ci.yml", "run: >-\n  echo ready &&\n  python3\n  ci/build.py\n", "PY-007", 3)
