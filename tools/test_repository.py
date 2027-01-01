"""Bad input must fail for the intended reason. No device or network is needed."""
import csv
import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch

import mutations
import factory_upload_guard as upload_guard
import factory_upload_device as upload_device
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

    def test_factory_upload_bundle(self):
        import hashlib
        factory = self.root / "factory"
        sources = {
            "etc/nginx/conf.d/gl.conf": b"content_by_lua_file /usr/share/gl-ngx/oui-upload.lua;\n",
            "etc/nginx/gl-conf.d/log_feedback.conf": b"content_by_lua_file /usr/share/gl-ngx/oui-log-feedback.lua;\n",
            "usr/share/gl-ngx/oui-upload.lua": b"factory upload fixture\n",
            "usr/share/gl-ngx/oui-log-feedback.lua": b"factory feedback fixture\n",
        }
        for name, data in sources.items():
            path = factory / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(data)
        pins = {name: hashlib.sha256(data).hexdigest() for name, data in sources.items()}
        with patch.dict(upload_guard.PINNED, pins):
            bundle = self.root / "bundle"
            upload_guard.render(factory, bundle)
            self.assertIn(b"/usr/lib/lua/factory-upload.lua", (bundle / "etc/nginx/conf.d/gl.conf").read_bytes())
            self.assertIn(b"/usr/lib/lua/factory-logfeedback.lua", (bundle / "etc/nginx/gl-conf.d/log_feedback.conf").read_bytes())
            self.assertEqual((bundle / "usr/lib/lua/factory-upload-guard.lua").read_bytes(),
                             (upload_guard.TARGET / "factory-upload-guard.lua").read_bytes())
            with self.assertRaisesRegex(ValueError, "already exists"):
                upload_guard.render(factory, bundle)
            (factory / "usr/share/gl-ngx/oui-upload.lua").write_bytes(b"changed")
            with self.assertRaisesRegex(ValueError, "digest changed"):
                upload_guard.render(factory, self.root / "bad")
            (factory / "usr/share/gl-ngx/oui-upload.lua").write_bytes(sources["usr/share/gl-ngx/oui-upload.lua"])
            with self.assertRaisesRegex(ValueError, "missing or ambiguous"):
                upload_guard.replace_once(sources["etc/nginx/conf.d/gl.conf"] * 2,
                                          b"content_by_lua_file /usr/share/gl-ngx/oui-upload.lua;",
                                          b"guarded")

    def test_factory_upload_device_bundle(self):
        import io
        import tarfile
        bundle = self.root / "bundle"
        for name in upload_device.FILES:
            path = bundle / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(b"fixture")
        with tarfile.open(fileobj=io.BytesIO(upload_device.archive(bundle))) as archive:
            self.assertEqual(set(archive.getnames()), upload_device.FILES | {"manage.sh", "guard.init"})
        extra = bundle / "unexpected"
        extra.write_bytes(b"fixture")
        with self.assertRaisesRegex(upload_device.DeviceError, "extra"):
            upload_device.archive(bundle)
        extra.unlink()
        (bundle / "usr/lib/lua/factory-upload.lua").unlink()
        with self.assertRaisesRegex(upload_device.DeviceError, "missing"):
            upload_device.archive(bundle)
        (bundle / "usr/lib/lua/factory-upload.lua").symlink_to(bundle / "SHA256SUMS")
        with self.assertRaisesRegex(upload_device.DeviceError, "linked"):
            upload_device.archive(bundle)

    def test_factory_upload_repeat_install(self):
        with patch.object(upload_device, "ssh", return_value="present") as remote:
            with self.assertRaisesRegex(upload_device.DeviceError, "already has"):
                upload_device.install()
            self.assertEqual(remote.call_count, 1)

        attempt = "a" * 32
        commands = []

        def raced(command, data=None, timeout=30):
            commands.append(command)
            if command.startswith("if [ -e"):
                return "absent"
            if " install " in command:
                raise upload_device.DeviceError("existing installation appeared")
            if command.startswith("cat /usr/lib/cannotlah/factory-upload/attempt"):
                return "another-attempt"
            if command.startswith("cat /usr/lib/cannotlah/factory-upload/state"):
                return "committed"
            return ""

        with patch.object(upload_device, "ssh", side_effect=raced), \
             patch.object(upload_device.factory_upload_guard, "render"), \
             patch.object(upload_device, "archive", return_value=b"fixture"), \
             patch.object(upload_device.secrets, "token_hex", return_value=attempt):
            with self.assertRaises(upload_device.DeviceError):
                upload_device.install()
        self.assertFalse(any("rollback" in command for command in commands))

    def test_factory_upload_probe_missing_directory(self):
        root = self.root / "installed"
        root.mkdir()
        (root / "state").write_text("pending\n")
        (root / "guarded-gl.sha256").write_text("fixture\n")
        (root / "guarded-feedback.sha256").write_text("fixture\n")
        gl = self.root / "gl.conf"
        feedback = self.root / "log_feedback.conf"
        gl.touch()
        feedback.touch()
        parent = self.root / "log_feedback"
        probe = upload_device.PROBE
        for original, replacement in (
            (b"/usr/lib/cannotlah/factory-upload", str(root).encode()),
            (b"/etc/nginx/conf.d/gl.conf", str(gl).encode()),
            (b"/etc/nginx/gl-conf.d/log_feedback.conf", str(feedback).encode()),
            (b"/tmp/firmware.img", str(self.root / "firmware.img").encode()),
            (b"/tmp/upgrade_cellular/firmware.zip", str(self.root / "cellular.zip").encode()),
            (b"/tmp/log_feedback", str(parent).encode()),
        ):
            probe = probe.replace(original, replacement)
        bin_dir = self.root / "bin"
        bin_dir.mkdir()
        for name, body in (
            ("sha256sum", "#!/bin/sh\necho fixture  x\n"),
            ("curl", "#!/bin/sh\nprintf 401\n"),
            ("lua", "#!/bin/sh\nexit 0\n"),
            ("sleep", "#!/bin/sh\nexit 0\n"),
        ):
            path = bin_dir / name
            path.write_text(body)
            path.chmod(0o755)
        env = dict(os.environ, PATH=f"{bin_dir}:{os.environ['PATH']}")
        run = subprocess.run(["sh", "-s"], input=probe, env=env, capture_output=True)
        self.assertEqual(run.returncode, 0, run.stderr)
        self.assertIn(b"feedback_status=401", run.stdout)
        self.assertFalse(parent.exists())
        (parent / "img").mkdir(parents=True)
        sentinel = parent / "img/sentinel.png"
        sentinel.write_text("existing")
        rejected = subprocess.run(["sh", "-s"], input=probe, env=env, capture_output=True)
        self.assertNotEqual(rejected.returncode, 0)
        self.assertEqual(sentinel.read_text(), "existing")

    def test_factory_upload_rollback_fault(self):
        root = self.root / "installed"
        lua = self.root / "lua"
        bin_dir = self.root / "bin"
        for path in (root, lua, bin_dir):
            path.mkdir()
        route = self.root / "gl.conf"
        feedback = self.root / "log_feedback.conf"
        guard = self.root / "guard.init"
        ready = self.root / "ready"
        runtime_log = self.root / "runtime-log"
        runtime_lib = self.root / "runtime-lib"
        script = Path("targets/gl-mt3000/factory-upload-device.sh").read_text()
        for original, replacement in (
            ("root=/usr/lib/cannotlah/factory-upload", f"root={root}"),
            ("guard=/etc/init.d/cannotlah-factory-upload-recovery", f"guard={guard}"),
            ("route=/etc/nginx/conf.d/gl.conf", f"route={route}"),
            ("feedback=/etc/nginx/gl-conf.d/log_feedback.conf", f"feedback={feedback}"),
            ("lua=/usr/lib/lua", f"lua={lua}"),
            ("ready=/var/lock/cannotlah-factory-upload-ready", f"ready={ready}"),
            ("runtime_log=/var/log/nginx", f"runtime_log={runtime_log}"),
            ("runtime_lib=/var/lib/nginx", f"runtime_lib={runtime_lib}"),
        ):
            self.assertEqual(script.count(original), 1)
            script = script.replace(original, replacement)
        manager = self.root / "manage.sh"
        manager.write_text(script)
        guard.write_text("#!/bin/sh\nexit 0\n")
        guard.chmod(0o755)
        (root / "state").write_text("committed\n")
        (root / "original-gl.conf").write_text("factory gl\n")
        (root / "original-log_feedback.conf").write_text("factory feedback\n")
        route.write_text("guarded gl\n")
        feedback.write_text("guarded feedback\n")
        for name in upload_guard.WRAPPERS:
            (lua / name).write_text("guarded wrapper\n")
        (bin_dir / "pidof").write_text("#!/bin/sh\nexit 0\n")
        (bin_dir / "nginx").write_text(
            f"#!/bin/sh\nif [ \"$1\" = -t ]; then "
            f"test -d {runtime_log} && test -d {runtime_lib}; exit $?; fi\n"
            f"[ ! -e {self.root / 'reload-fail'} ]\n")
        for name in ("pidof", "nginx"):
            (bin_dir / name).chmod(0o755)
        env = dict(os.environ, PATH=f"{bin_dir}:{os.environ['PATH']}")
        (root / "attempt").write_text("a" * 32 + "\n")
        foreign = subprocess.run(["sh", manager, "rollback-owned", "b" * 32],
                                 env=env, capture_output=True)
        self.assertNotEqual(foreign.returncode, 0)
        self.assertEqual((root / "state").read_text(), "committed\n")
        self.assertEqual(route.read_text(), "guarded gl\n")
        (self.root / "reload-fail").touch()
        failed = subprocess.run(["sh", manager, "rollback"], env=env, capture_output=True)
        self.assertNotEqual(failed.returncode, 0)
        self.assertEqual((root / "state").read_text(), "committed\n")
        self.assertTrue(all((lua / name).exists() for name in upload_guard.WRAPPERS))
        (self.root / "reload-fail").unlink()
        passed = subprocess.run(["sh", manager, "rollback"], env=env, capture_output=True)
        self.assertEqual(passed.returncode, 0, passed.stderr)
        self.assertEqual((root / "state").read_text(), "restored\n")
        self.assertEqual(route.read_text(), "factory gl\n")
        self.assertEqual(feedback.read_text(), "factory feedback\n")
        self.assertTrue(all((lua / name).exists() for name in upload_guard.WRAPPERS))
        (root / "state").write_text("committed\n")
        route.write_text("guarded gl\n")
        feedback.write_text("guarded feedback\n")
        runtime_log.rmdir()
        runtime_lib.rmdir()
        (bin_dir / "pidof").write_text("#!/bin/sh\nexit 1\n")
        boot = subprocess.run(["sh", manager, "rollback"], env=env, capture_output=True)
        self.assertEqual(boot.returncode, 0, boot.stderr)
        self.assertTrue(runtime_log.is_dir() and runtime_lib.is_dir())
        self.assertEqual((root / "state").read_text(), "restored\n")
        self.assertTrue(all((lua / name).exists() for name in upload_guard.WRAPPERS))
        fallback = self.root / "boot-fallback"
        init = Path("targets/gl-mt3000/factory-upload-recovery.init").read_text()
        init = init.replace("root=/usr/lib/cannotlah/factory-upload", f"root={root}")
        init = init.replace("/etc/init.d/cannotlah-factory-upload-recovery start",
                            f"printf started > {fallback}")
        init_path = self.root / "recovery.init"
        init_path.write_text(init)
        (root / "state").write_text("pending\n")
        (root / "manage.sh").write_text("#!/bin/sh\nexit 1\n")
        boot_fallback = subprocess.run(["sh", "-c", f". {init_path}; boot"],
                                       env=env, capture_output=True)
        self.assertEqual(boot_fallback.returncode, 0, boot_fallback.stderr)
        self.assertEqual(fallback.read_text(), "started")
        (bin_dir / "pidof").write_text("#!/bin/sh\nexit 0\n")
        (bin_dir / "sleep").write_text("#!/bin/sh\nexit 0\n")
        (bin_dir / "sleep").chmod(0o755)
        once = self.root / "reload-once"
        once.touch()
        (bin_dir / "nginx").write_text(
            f"#!/bin/sh\nif [ \"$1\" = -t ]; then exit 0; fi\n"
            f"if [ -e {once} ]; then rm {once}; exit 1; fi\nexit 0\n")
        (root / "state").write_text("pending\n")
        route.write_text("guarded gl\n")
        feedback.write_text("guarded feedback\n")
        retried = subprocess.run(["sh", manager, "guard"], env=env, capture_output=True,
                                 timeout=10)
        self.assertEqual(retried.returncode, 0, retried.stderr)
        self.assertFalse(once.exists())
        self.assertEqual((root / "state").read_text(), "restored\n")
        self.assertFalse(ready.exists())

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
