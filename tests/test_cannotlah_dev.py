"""Exercise the developer CLI without operating a router or starting a VM."""
import contextlib
import io
import json
from pathlib import Path
import re
import shlex
import subprocess
import tempfile
import unittest
from unittest.mock import patch

from tools import cannotlah_dev as dev


class DeveloperTests(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        store = patch.object(dev, "STORE", Path(folder.name))
        store.start()
        self.addCleanup(store.stop)

    def cli(self, args, expected=0):
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            code = dev.main(["test", *shlex.split(args), "--json"])
        self.assertEqual(code, expected, out.getvalue())
        return json.loads(out.getvalue())

    def test_graph_refresh(self):
        import subprocess
        from tools.code_graph import run
        root = dev.STORE / "sample"
        root.mkdir()
        subprocess.run(["git", "init", "-q"], cwd=root, check=True)
        (root / ".gitignore").write_text("target/\n")
        (root / "target").mkdir()
        (root / "target/ignored.rs").write_text("fn hidden() {}")
        (root / "link.rs").symlink_to("target/ignored.rs")
        (root / "main.rs").write_text("mod demo;\nfn main() { demo::lookup(); }\n")
        source = root / "demo.rs"
        source.write_text("fn lookup() {}\n")
        (root / "README.md").write_text("[Module](./demo.rs#items)")
        self.assertEqual(run(root, dev.STORE, "sync", None), {"files": 3, "updated": 3, "removed": 0})
        result = run(root, dev.STORE, "impact", "./demo.rs")
        self.assertEqual(result["updated"], 0)
        self.assertEqual([(m["kind"], m["line"]) for m in result["matches"]],
                         [("link", 1), ("module", 1), ("possible call", 2)])
        source.write_text("fn renamed() {}\n")
        result = run(root, dev.STORE, "refs", "lookup")
        self.assertEqual(result["updated"], 1)
        self.assertEqual([m["kind"] for m in result["matches"]], ["possible call"])
        source.rename(root / "moved.rs")
        result = run(root, dev.STORE, "find", "renamed")
        self.assertEqual(result["removed"], 1)
        self.assertEqual([m["path"] for m in result["matches"]], ["moved.rs"])
        (root / "moved.rs").unlink()
        self.assertFalse(run(root, dev.STORE, "find", "renamed")["matches"])
        self.assertFalse(run(root, dev.STORE, "find", "hidden")["matches"])
        (root / "schemas").mkdir()
        (root / "schemas/contracts.json").write_text("{")
        (root / "main.rs").write_text("fn broken() {}")
        with self.assertRaises(ValueError):
            run(root, dev.STORE, "sync", None)
        (root / "schemas/contracts.json").unlink()
        self.assertEqual(run(root, dev.STORE, "sync", None)["updated"], 1)

    def test_graph_contract(self):
        for path in ("src/events.rs", "docs/architecture.md"):
            with self.subTest(path=path):
                output = io.StringIO()
                with contextlib.redirect_stdout(output):
                    self.assertEqual(dev.main(["graph", "tests", path, "--json"]), 0)
                rows = json.loads(output.getvalue())["matches"]
                self.assertIn(("tests/cli.rs", "cli_contract", "event-v1"),
                              [(r["path"], r["name"], r["context"]) for r in rows])
                expected = {"event-v1", "event-v2", "event-v3"}
                if path == "docs/architecture.md":
                    expected.add("policy-v1")
                self.assertEqual({r["context"] for r in rows}, expected)

    def task(self, *args, expected=0):
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            code = dev.main(["task", *args, "--json"])
        self.assertEqual(code, expected, out.getvalue()[:300])
        return json.loads(out.getvalue())

    def test_task_review(self):
        from tools.task import review
        record = dict(id="example", goal="Check events", criteria=["Valid", "Invalid"],
                      base="base", runs={"suite/verify": "first"})
        path = dev.STORE / "feedback"
        packet, _ = review(record, "source", "base", "review", None)
        self.assertEqual(review(record, "source", "base", "check", None)[1], 1)
        notes = {"AC-1": "Valid events pass", "AC-2": "Invalid events fail"}
        feedback = dict(review_id=packet["review_id"], reviewer="test reviewer", decision="approve",
                        assessments=notes, diff_review="Inspected event validator and tests")
        for change in (dict(reviewer=" "), dict(diff_review=""), dict(decision="ok"),
                       dict(assessments={"AC-1": "Only one"}), dict(review_id="wrong")):
            path.write_text(json.dumps({**feedback, **change}))
            with self.assertRaises(ValueError):
                review(record, "source", "base", "check", path)
        for decision, code in (("approve", 0), ("request_changes", 1)):
            path.write_text(json.dumps(dict(feedback, decision=decision)))
            self.assertEqual(review(record, "source", "base", "check", path)[1], code)
            self.assertEqual(review(record, "source", "base", "check", None)[1], code)
        for change in (dict(criteria=["Other"]), dict(runs={"suite/verify": "later"}), dict(id="other")):
            with self.assertRaises(ValueError):
                review({**record, **change}, "source", "base", "check", path)
        with self.assertRaises(ValueError):
            review(record, "edited", "base", "check", path)

    def test_task_evidence(self):
        from tools import device
        from datetime import datetime, timezone

        def save(kind, name, number, **extra):
            report = dict(kind=kind, name=name, origin="worktree", passed=True,
                          commit="base", source_sha256="new", id=f"{number}-deadbeef",
                          started=datetime.now(timezone.utc).isoformat(), **extra)
            dev.save(report)
            return report

        def offline(root, kind, name, origin, quiet):
            return save(kind, name, len(dev.history()) + 1)

        with patch.object(dev, "git", return_value="base"), patch.object(dev, "fingerprint", return_value="new"), \
                patch.object(dev, "execute", side_effect=offline) as execute, \
                patch.object(device.trial, "ssh", side_effect=AssertionError("unexpected router access")):
            args = ["start", "--path", "src/events.rs", "--goal", "Test events", "--accept"]
            self.task(*args, " ", expected=2)
            task = self.task(*args, "Reject invalid input", "--feature", "validate-events",
                             "--device", "health", "--firmware")
            self.assertTrue(task["context"]["src/events.rs"]["tests"])
            key = task["id"]
            self.task("check", key, expected=1)
            self.task("verify", key)
            self.assertEqual([call.args[1:3] for call in execute.call_args_list],
                             [("feature", "validate-events"), ("suite", "verify"), ("suite", "firmware")])
            self.task("check", key, expected=1)
            self.task("review", key, "--device-run", "latest", expected=2)
            before = dict(routes="a", config="b", free_kib=device.MIN_FREE_KIB)
            health = device.validate(before, before, True, 1)
            report = save("device", "confined", 4, health=health)
            check = ["review", key, "--device-run", report["id"]]
            self.task(*check, expected=2)
            report["name"] = "health"
            report["health"]["checks"]["cleanup"] = False
            dev.save(report)
            self.task(*check, expected=2)
            report["health"]["checks"]["cleanup"] = True
            dev.save(report)
            packet = self.task(*check)
            self.task("check", key, expected=1)
            path = dev.STORE / "review.fixture"
            feedback = dict(review_id=packet["review_id"], reviewer="synthetic reviewer",
                            decision="approve", diff_review="Checked the changed lines",
                            assessments={"AC-1": "Checked rejection of invalid input"})
            path.write_text(json.dumps(feedback))
            self.task("check", key, "--review", str(path))
            self.task("check", key)
            with patch.object(dev, "fingerprint", return_value="edited"):
                self.task("check", key, expected=2)
            report["passed"] = False
            dev.save(report)
            self.task("check", key, expected=2)

    def test_local_targets_only(self):
        levels = json.loads((dev.ROOT / "tools/targets.json").read_text())
        for suite in self.cli("list")["suites"]:
            self.assertLessEqual(levels[dev.command("suite", suite)[1]], 1)
        for args in ("run --suite inventory", "run --feature unknown", "run --case 'a;echo'",
                     "run --case a --suite host", "evidence --run ../file", "history --run x"):
            self.assertIn("error", self.cli(args, 2))

    def test_features_have_exact_tests(self):
        files = {"cli": "tests/cli.rs", "cannotlah-ubus-broker": "targets/gl-mt3000/ubus-broker.rs",
                 "cannotlah-luci-restore": "targets/gl-mt3000/luci-restore.rs"}
        for name, (flags, test, _) in dev.features().items():
            self.assertIn("fn " + test.split("::")[-1] + "(", (dev.ROOT / files[flags[1]]).read_text())
            self.assertEqual(dev.command("feature", name)[-3:], [test, "--", "--exact"])

    def test_documented_commands(self):
        for path in ("DEVELOPMENT.md",):
            for args in re.findall(r"(?:^|`)[.]/cannotlah-dev (test [^`\n]+)", (dev.ROOT / path).read_text(), re.M):
                dev.parser().parse_args([arg for arg in shlex.split(args) if arg != "--json"])

    def test_ambiguous_focus(self):
        self.assertFalse(dev.analyze("test b ... ok", 0, "case", "a")["passed"])
        for kind in ("case", "feature"):
            self.assertFalse(dev.analyze("test a ... ok\ntest b ... ok", 0, kind, "a")["passed"])

    def test_missing_results(self):
        for kind, name in (("case", "missing"), ("feature", "dns"), ("suite", "host"),
                           ("suite", "firmware"), ("suite", "coverage"), ("suite", "verify")):
            self.assertFalse(dev.analyze("running 0 tests", 0, kind, name)["passed"])

    def test_failures_and_deltas(self):
        def report(output, code):
            return dict(kind="suite", name="host", **dev.analyze(output, code, "suite", "host"))
        old = report("test a ... FAILED\nFAIL: another", 1)
        new = report("test a ... ok\ntest b ... FAILED", 1)
        delta = dev.compare(old, new)
        self.assertEqual(old["failures"], ["a", "another"])
        self.assertEqual(delta["new_failures"], ["b"])
        self.assertEqual(delta["resolved"], ["a"])
        self.assertEqual(delta["changes"]["b"], [None, "FAILED"])
        with self.assertRaises(ValueError):
            dev.compare(old, dict(new, name="verify"))

    @patch.object(dev, "git", return_value="abcdef")
    @patch.object(dev, "fingerprint", return_value="source")
    @patch.object(dev.subprocess, "run")
    def test_saved_results(self, run, fingerprint, git):
        run.return_value = subprocess.CompletedProcess([], 0, stdout="test a ... ok")
        first = self.cli("run --case a")
        self.assertEqual(self.cli("evidence")["output"], "test a ... ok")
        self.assertEqual(self.cli("history")["runs"][0]["id"], first["id"])
        run.return_value.stdout = "running 0 tests"
        second = self.cli("run --case a", 1)
        self.assertIn("exact", self.cli("failures")["diagnosis"])
        self.cli("compare --baseline " + first["id"] + " --run " + second["id"], 1)
        self.assertEqual(run.call_count, 2)
        fingerprint.return_value = "changed"
        self.assertFalse(self.cli("evidence")["matches_worktree"])

    @patch.object(dev, "git", return_value="abcdef")
    @patch.object(dev, "fingerprint", side_effect=["one", "one", "one", "two"])
    @patch.object(dev.subprocess, "run")
    def test_firmware_summary_and_changed_source(self, run, fingerprint, git):
        inventory = dev.firmware_counts(dev.ROOT)
        def completed(*args, **kwargs):
            Path(kwargs["env"]["CANNOTLAH_FIRMWARE_RESULT"]).write_text(json.dumps(
                dict(functional=inventory["functional"], differences=inventory["functional"] - inventory["matched"],
                     dispatch_only=inventory["dispatch_only"])))
            return subprocess.CompletedProcess([], 0, stdout="Changed wording")
        run.side_effect = completed
        self.assertEqual(self.cli("run --suite firmware")["firmware"]["matched"], inventory["matched"])
        self.assertIn("Source changed", self.cli("run --suite firmware", 1)["diagnostics"][0])

    def test_invalid_comparison(self):
        path = dev.STORE / "counts"
        for content in ("{", "[]", '{"functional":true,"differences":0,"dispatch_only":0}',
                        '{"functional":1,"differences":2,"dispatch_only":0}'):
            path.write_text(content)
            self.assertIsNone(dev.comparison_result(path, dev.firmware_counts(dev.ROOT)))

    @patch.object(dev, "git", return_value="synthetic-revision")
    def test_device_readback(self, git):
        from tools import device
        before = dict(routes="a", config="a", free_kib=32768)
        for after, observed, elapsed in [(dict(before, config="b"), True, 2),
                                         (dict(before, routes="b"), True, 2),
                                         (dict(before, free_kib=2), True, 2),
                                         (before, False, 2), (before, True, device.DEADLINE + 1)]:
            with self.assertRaises(ValueError):
                device.validate(before, after, observed, elapsed)
        with patch.object(device, "observe", side_effect=[before, dict(before, config="changed")]):
            result = self.cli("device health", 1)
            self.assertEqual(result["outcomes"]["device"], "failed")
            self.assertFalse(result["passed"])
        with patch.object(device, "observe", return_value=before):
            result = self.cli("device health")
            self.assertEqual(result["outcomes"]["device"], "verified")
            self.assertEqual(result["outcomes"]["firmware"], "untested")

    def test_device_missing_observation(self):
        from tools import device
        with patch.object(device.trial, "ssh", return_value=subprocess.CompletedProcess([], 0, stdout=b"ok")):
            with self.assertRaises(ValueError):
                device.observe()

    def test_evidence_scopes(self):
        record = dict(kind="suite", name="verify", passed=True)
        dev.outcomes(record)
        self.assertEqual(record["outcomes"]["device"], "skipped")
        record.update(name="firmware", firmware=dict(matched=1, differences=2, dispatch_only=3))
        dev.outcomes(record)
        self.assertEqual(record["operations"], dict(verified=1, failed=2, untested=3))

    def test_host_evidence(self):
        from tools.verify import STEPS, PANEL
        path = dev.STORE / "host.json"
        record = dict(run_id="this", source_sha256="tree", passed=True, mode="verify",
                      panel_lines={name: dict(percent=50, covered=1, count=2) for name in PANEL},
                      cli_lines=dict(percent=90, covered=9, count=10),
                      steps=[dict(command=cmd, exit_code=0, cargo_tests=1) for cmd in STEPS])

        def read(**changes):
            path.write_text(json.dumps({**record, **changes}))
            return dev.host_result(path, "this", "tree", "verify")

        self.assertEqual(read()["cli_lines"]["covered"], 9)
        for bad in [dict(panel_lines={}), dict(run_id="old"), dict(source_sha256="other"), dict(passed=False),
                    dict(steps=[]), dict(steps=[dict(s, cargo_tests=0) for s in record["steps"]]),
                    dict(steps=record["steps"][::-1]),
                    dict(cli_lines=dict(count=10, covered=8, percent=90))]:
            self.assertIsNone(read(**bad))
        self.assertFalse(dev.analyze('{"count":10,"covered":9,"percent":90}', 0,
                                     "suite", "verify")["passed"])
