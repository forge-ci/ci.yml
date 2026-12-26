"""PY-005 boundary and command regression tests."""

import io
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from textwrap import dedent
from unittest.mock import patch

from ci_lint import py_lint
from ci_lint.cli import main


class WorkflowDecode(unittest.TestCase):
    def findings(self, source: str) -> list[py_lint.PyFinding]:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "test_ci.py").write_text(dedent(source))
            return py_lint.scan(root, ("PY-005",), ["test_ci.py"])

    def test_raw_access(self):
        for source in (
            "import yaml as y\nblob = y.load(text, Loader=y.SafeLoader)\nassert blob['jobs'][name]['steps'][0]['with']",
            "from yaml import safe_load as read\nx = read(text)\nreturn_value = x.get('jobs')",
            "def parse_workflow(path): return yaml.safe_load(path.read_text())",
            "def test_gate():\n    x = load_workflow(path)\n    assert x.get('env').get('CI')",
            "def parse_step(raw): return raw.get('with', {}).get('version')",
            "def check(job): return job['needs']",
            "def check(step): return step.get('env', {}).get('REQUIRE_LIVE')",
            "def parse_step(raw): return Step(checks_python=raw.get('if','')==Gate.CHECK_PYTHON.value, require_live=env.get('REQUIRE_LIVE',''))",
            "def load_step(raw): return Step(cast(Mapping, raw))",
            "def parse_workflow(raw): return Wrapper(data=dict(raw))",
            "def check(step): return parse_env(step.raw)",
            "class Step:\n    @property\n    def env(self): return self.raw['env']",
        ):
            with self.subTest(source=source):
                self.assertTrue(self.findings(source))

    def test_raw_storage_and_aliases(self):
        for source in (
            "def check(obj): return obj['jobs'][key].get('steps')",
            "def check(step): return step.env.get('REQUIRE_LIVE')",
            "def parse_step(data): return Step(raw=data)",
            "from yaml import load as read\nread_again = read\nx = read_again(s)\nassert x['jobs']",
            "def load(path): return yaml.safe_load(Path('.github/workflows/ci.yml').read_text())",
            "def check(step):\n    alias = step\n    return alias['if']",
            "def check(step):\n    actual = decode_env(step.raw)\n    assert actual.require_live",
            "def load_workflow(path):\n    x = yaml.safe_load(path)\n    self.cached = x",
            "def parse_job(raw):\n    cache.append(raw)",
            "@dataclass(frozen=True)\nclass Step:\n    raw: Mapping[str, YamlValue]",
            "class WorkflowStep:\n    @cached_property\n    def condition(self): return parse_condition(self.data)",
            "def parse_workflow(raw): return Frozen(raw=cast(Workflow,raw))",
            "def parse_step(raw): return Step(env=raw.get('env',{}))",
        ):
            with self.subTest(source=source):
                self.assertTrue(self.findings(source))

    def test_decoder_fixture_and_typed_index(self):
        self.assertFalse(
            self.findings("""
            def test_bad_workflow():
                raw = yaml.safe_load("jobs: []")
                with pytest.raises(DecodeError, match="jobs"):
                    decode_workflow(raw)
            def check(workflow: Workflow):
                return workflow.jobs.get("steps")
            def check_job(job: Job):
                return job.needs[dependency].condition
            def append_step_summary(env: Mapping[str,str]):
                return env.get("GITHUB_STEP_SUMMARY")
        """)
        )

    def test_frozen_is_insufficient(self):
        prefix = "@dataclass(frozen=True)\nclass Step:\n    condition: str\n"
        for expression in ("raw", "cast(str, raw['if'])", "raw.get('if') == Gate.LIVE.value", "raw['if']"):
            with self.subTest(expression=expression):
                self.assertTrue(self.findings(prefix + f"def parse_step(raw): return Step({expression})"))

    def test_nested_decoder_is_checked_independently(self):
        source = """
            @dataclass(frozen=True)
            class StepEnvironment:
                require_live: str
            @dataclass(frozen=True)
            class Step:
                environment: StepEnvironment
            def parse_environment(raw):
                return StepEnvironment(require_string(raw["REQUIRE_LIVE"]))
            def parse_step(raw):
                return Step(environment=parse_environment(raw["env"]))
        """
        self.assertFalse(self.findings(source))
        bad = self.findings(source.replace("require_string", ""))
        self.assertEqual([finding.line for finding in bad], [9])

    def test_eager(self):
        self.assertFalse(
            self.findings("""
            @dataclass(frozen=True)
            class Step:
                environment: StepEnvironment
                condition: Condition
            def decode_step(text):
                raw = yaml.safe_load(text)
                env = require_mapping(raw['env'])
                condition = raw.get('if')
                if not isinstance(condition, str):
                    raise ValueError("if")
                return Step(environment=StepEnvironment(require_string(env['REQUIRE_LIVE'])),
                            condition=Expression(condition))
            def check(step: Step):
                return step.environment.require_live and step.condition == Gate.LIVE
            def test_invalid():
                with pytest.raises(ValueError):
                    decode_step("env: []")
        """)
        )

    def test_other_maps(self):
        self.assertFalse(
            self.findings("""
            def lookup(index, key, env, counts):
                return index[key].get(key), env.get("PATH"), counts.get("jobs")
            def check(workflow: Workflow):
                return workflow.jobs[name].steps[0].environment
            settings = yaml.safe_load("color: red")
            assert settings["color"]
        """)
        )

    def test_cli(self):
        with (
            tempfile.TemporaryDirectory() as directory,
            patch.object(py_lint, "tracked_python", return_value=["test_ci.py"]),
            patch.object(py_lint, "launcher_paths", return_value=[]),
        ):
            root = Path(directory)
            path = root / "test_ci.py"
            path.write_text("def test_ci(step):\n    assert step['with']\n")
            baseline = root / "baseline.json"
            baseline.write_text('{"rules":{"PY-005":{"test_ci.py":1}}}')
            args = ["py", "lint", "--root", directory, "--baseline", str(baseline)]
            for extra in ([], ["--rules", "PY-005"], ["--write-baseline"], ["--exclude", "*.py"]):
                with redirect_stdout(io.StringIO()) as out:
                    self.assertEqual(main(args + extra), 1)
                self.assertIn("[PY-005] test_ci.py:2", out.getvalue())
                self.assertIn("frozen", out.getvalue())
            path.write_text("def check(step): return step.condition\n")
            with redirect_stdout(io.StringIO()):
                self.assertEqual(main(args + ["--write-baseline"]), 0)
                self.assertEqual(main(args), 0)
            self.assertNotIn("PY-005", baseline.read_text())

    def test_api_and_typed_results_are_not_wire_data(self):
        self.assertFalse(
            self.findings("""
            import yaml
            @dataclass(frozen=True)
            class Workflow:
                jobs: Mapping[str, Job]
            def parse_run_jobs(payload):
                for job in payload.get("jobs", []):
                    for step in job.get("steps", []):
                        assert step.get("conclusion") == "success"
            def failed_step(job: dict):
                return job.get("steps", [])[0]["name"]
            def parse_job_result(raw):
                return raw == "success"
            def test_workflow():
                workflow = models.load_workflow(".github/workflows/x.yml")
                job = workflow.jobs["build"]
                assert job.condition == "success()" and job.uses == "tool"
                assert job.input_value("ref") == "main"
                return tuple(Record(path, models.load_workflow(path)) for path in paths)
            def test_other_yaml():
                config = yaml.safe_load(text)
                assert config["groups"] and key in config["jobs"]
        """)
        )

    def test_validated_fields_and_dispatch(self):
        self.assertFalse(
            self.findings("""
            import yaml as loader
            @dataclass(frozen=True)
            class Step:
                condition: str
                has_env: bool
                inputs: Inputs | None
            def text(value: object) -> str:
                if not isinstance(value, str):
                    raise ValueError()
                return value
            def decode_step(source):
                raw = loader.safe_load(source)
                condition = text(raw["if"])
                if condition == "" or len(condition) > 100:
                    raise ValueError()
                uses = text(raw.get("uses"))
                return Step(condition, "env" in raw,
                            decode_inputs(raw["with"]) if uses == "action" else None)
        """)
        )

    def test_policy_after_validation(self):
        prefix = """
            @dataclass(frozen=True)
            class Step:
                enabled: bool
            def parse_step(raw):
                condition = require_string(raw["if"])
                return Step(EXPR)
        """
        for expr in ('condition == "live"', 'require_string(raw["if"]) == "live"', 'raw["if"] in allowed'):
            with self.subTest(expr=expr):
                self.assertTrue(self.findings(prefix.replace("EXPR", expr)))

    def test_aliases_and_delayed_decoding(self):
        for source in (
            "import yaml as y\nmodule = y\nload = module.full_load\nx = load(s)\nassert x['jobs']",
            "from yaml import safe_load as read\nraw = read(s)\nw = raw\nassert w['jobs'][name]['if']",
            "def check(step): return parse_condition(step.condition)",
            "class Job:\n    @property\n    def inputs(self): return parse_inputs(self.with_)",
            "@dataclass(frozen=True)\nclass Step:\n    env: dict[str,str]",
            "@dataclass(frozen=True)\nclass Job:\n    @classmethod\n    def parse(cls, raw): return cls(raw)",
        ):
            with self.subTest(source=source):
                self.assertTrue(self.findings(source))

    def test_mixed_yaml_sources(self):
        findings = self.findings("""
            def inspect_files():
                doc = yaml.safe_load(first)
                jobs = doc.get("jobs", {})
                doc = yaml.safe_load(second)
                steps = (doc.get("runs") or {}).get("steps")
        """)
        self.assertEqual([finding.line for finding in findings], [4])

    def test_job_items_value_requires_validation(self):
        source = """
            @dataclass(frozen=True)
            class Job:
                condition: str
            def read(text):
                for name, job in yaml.safe_load(text)["jobs"].items():
                    return Job(job.get("if"))
        """
        self.assertEqual([finding.line for finding in self.findings(source)], [7])
        self.assertFalse(self.findings(source.replace('job.get("if")', 'require_string(job.get("if"))')))

    def test_unrelated_job_data(self):
        self.assertTrue(self.findings("class BuildJob:\n    steps: list[Step]\n    data: dict[str, str]"))
        for source in (
            "class BackgroundJob:\n    data: dict[str, str]",
            'def completed(payload): return payload["jobs"][0]["steps"][0]["completed_at"]',
        ):
            with self.subTest(source):
                self.assertFalse(self.findings(source))
