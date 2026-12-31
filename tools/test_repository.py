"""Bad input must fail for the intended reason. No device or network is needed."""
import csv
import json
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch

import mutations
import repository as repo
import verify


class Rejections(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        self.source = self.root / "probe.rs"

    def rejects(self, args, marker, stdin="", cwd=None, env=None):
        result = subprocess.run(args, input=stdin, cwd=cwd or self.root, env=env,
                                stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
        self.assertNotEqual(result.returncode, 0, result.stdout)
        self.assertIn(marker, result.stdout)

    def test_format(self):
        self.source.write_text("fn main( ){ }\n")
        self.rejects(["rustfmt", "--edition", "2024", "--check", self.source], "Diff in")

    def test_lint(self):
        self.source.write_text("fn main() { let _ = 1 + 0; }")
        self.rejects(["clippy-driver", "-D", "warnings", self.source], "identity_op")

    def test_compile(self):
        self.source.write_text('fn main() { let _: u32 = "wrong"; }')
        for flags in ([], ["--target", "aarch64-unknown-linux-musl"]):
            self.rejects(["rustc", *flags, "--emit=metadata", self.source], "E0308")

    def test_trace(self):
        self.source.write_text("fn main() { let unused = 0; }")
        self.rejects(["rustc", "--target", "aarch64-unknown-linux-musl", "-Dwarnings",
                      "--emit=metadata", self.source], "unused variable")

    def test_shell(self):
        for shell in ("sh", "bash"):
            self.rejects([shell, "-n"], "error", "bad )\n")

    def test_rust_failure(self):
        self.source.write_text('#[test] fn injected_failure() { panic!("probe"); }')
        subprocess.run(["rustc", "--test", self.source, "-o", self.root / "probe"], check=True)
        self.rejects([self.root / "probe"], "injected_failure ... FAILED")

    def test_event(self):
        self.rejects(["cargo", "run", "--frozen", "--quiet", "--bin", "cannotlah",
                      "--", "validate-events"], "invalid_event", "{}\n", cwd=Path.cwd())

    def test_fixture(self):
        for manifest in ("policies/examples/beryl-r1.sha256", "tests/fixtures/offline-audit/evaluation.sha256"):
            digest, name = Path(manifest).read_text().splitlines()[0].split()
            (self.root / "input").write_bytes(Path(name).read_bytes() + b"changed")
            (self.root / "manifest").write_text(f"{digest}  input\n")
            self.rejects(["shasum", "-a", "256", "-c", "manifest"], "FAILED")

    def test_survivor(self):
        for code, output in [(0, "test probe ... ok"), (101, "error: compilation failed"),
                             (101, "test wrong ... FAILED")]:
            with patch("mutations.subprocess.run", return_value=subprocess.CompletedProcess(
                    [], code, stdout=output)), self.assertRaises(RuntimeError):
                mutations.exercise(self.root, "src/events.rs", "probe", True)

    def test_cli_drift(self):
        rows = [dict(command="audit", test="audit", observation="denied")]
        for dispatch, tests in [('cmd == "unknown"', "#[test] fn audit()"),
                                ('cmd == "audit"', "#[test] fn other()")]:
            with self.assertRaises(ValueError):
                repo.check_cli(dispatch, tests, rows)

    def test_suppressions(self):
        for path, example in [
                ("file.rs", "#![allow(unused)]"), ("file.rs", "#[expect(dead_code)]"),
                ("file.rs", "#[cfg_attr(test,\n allow(unused))]"),
                ("file.rs", "#[ignore]"), ("Cargo.toml", 'warnings = "allow"'),
                ("file.sh", "#" + " shellcheck disable=SC2000"),
                ("Makefile", "clippy -- " + "-A" + " warnings")]:
            with self.subTest(path=path), self.assertRaises(ValueError):
                repo.check_exceptions(list(repo.suppressions(Path(path), example)), [])
        row = dict(file="x", line=1, directive="exception", reason="test")
        with self.assertRaises(ValueError):
            repo.check_exceptions([], [row])
        with self.assertRaises(ValueError):
            repo.check_exceptions([("x", 1, "exception")] * 2, [row])

    def test_documentation(self):
        path = Path("README.md")
        with self.assertRaises(ValueError):
            repo.check_docs({Path("benchmarks/m" + "8.md")}, {}, set())
        for bad in ["absent.md", "#no-such-heading", "../outside.md"]:
            with self.assertRaises(ValueError):
                repo.check_link(path, bad, {path})
        for bad in ["make absent", "make check absent", "bin/cannotlah missing",
                    "python3 missing.py", "cargo bogus", "MODE=x make absent"]:
            with self.assertRaises(ValueError):
                repo.check_command(path, bad, {"check"}, {"audit"}, set())

    def test_inventory(self):
        with Path("tools/rules.csv").open() as source:
            rows = list(csv.DictReader(source))
        tests = {row["negative_test"] for row in rows}
        rules = repo.make_rules(Path("Makefile").read_text())
        table = repo.inventory_text(rows)
        for name in ("check", "arm64", "gates", "mutations", "coverage", "test"):
            with self.subTest(name=name), self.assertRaises(ValueError):
                repo.check_inventory(rows, {**rules, name: ([], "")}, tests, verify.STEPS, table)
        for broken in [rows[:-1], rows + rows[:1], [dict(rows[0], gate="absent")] + rows[1:],
                       [dict(rows[0], negative_test="absent")] + rows[1:],
                       rows[:-1] + [dict(rows[-1], example="")]]:
            with self.assertRaises(ValueError):
                repo.check_inventory(broken, rules, tests, verify.STEPS, table)
        with self.assertRaises(ValueError):
            repo.check_inventory(rows, rules, tests, verify.STEPS + [["make", "new-gate"]], table)

    def test_backlog_gate(self):
        with Path("tools/rules.csv").open() as source:
            rows = list(csv.DictReader(source))
        tests = {row["negative_test"] for row in rows}
        rules = repo.make_rules(Path("Makefile").read_text())
        table = repo.inventory_text(rows)
        gates_deps, gates_recipe = rules["gates"]
        removed = gates_recipe.replace("\tpython3 -B -m unittest tests.test_backlog_rules\n", "")
        self.assertNotEqual(removed, gates_recipe)
        with self.assertRaisesRegex(ValueError, "Missing implementation of backlog-virtual"):
            repo.check_inventory(rows, {**rules, "gates": (gates_deps, removed)},
                                 tests, verify.STEPS, table)

    def test_targets(self):
        rules = repo.make_rules(Path("Makefile").read_text())
        tiers = json.loads(Path("tools/targets.json").read_text())
        for changed in [dict(rules, new_target=([], "")),
                        dict(rules, check=(["inventory"], "")), dict(rules, check=([], "ssh router")),
                        dict(rules, check=([], "python3 tools/router_ssh.py true")),
                        dict(rules, check=([], "./cannotlah-dev test device health"))]:
            with self.assertRaises(ValueError):
                repo.check_targets(changed, tiers)


if __name__ == "__main__":
    unittest.main()
