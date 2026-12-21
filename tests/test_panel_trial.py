"""Exercise trial sequencing with an in-memory transport."""
import hashlib
import tarfile
import tempfile
import subprocess
from pathlib import Path
import unittest
from unittest.mock import patch

from tools import panel_trial as trial


class TrialTests(unittest.TestCase):
    def test_profiles(self):
        for kind, args in [("worker", ["root"]), ("live", ["1", "1"]),
                           ("live", ["0", "0", "1", "1"]), ("live", ["2"])]:
            with self.assertRaises(ValueError):
                trial.plan(kind, *args)

    @patch("pathlib.Path.stat")
    @patch("pathlib.Path.read_bytes", return_value=b"fixture")
    def test_archives(self, read, stat):
        stat.return_value.st_mode = 0o700
        for kind, args in [("path", []), ("path-live", []), ("live", ["1"]), ("worker", []),
                           ("worker", ["confined-bus"]), ("worker", ["confined"])]:
            def receive(script, stream, ports):
                self.assertEqual(ports, {"live": (18086, 18087), "path-live": (18086,)}.get(kind, ()))
                with tarfile.open(fileobj=stream) as archive:
                    files = {entry.name: archive.extractfile(entry).read() for entry in archive}
                manifest = files.pop("manifest").decode().splitlines()
                self.assertEqual(manifest, [f"{hashlib.sha256(data).hexdigest()}  {name}"
                                            for name, data in files.items()])
                self.assertIn("files='" + " ".join(sorted([*files, "manifest"])) + "'", script)
                self.assertIn(hashlib.sha256(("\n".join(manifest) + "\n").encode()).hexdigest(), script)
                self.assertEqual("bus-observer" in files, args == ["confined-bus"])
                self.assertEqual("broker" in files, kind not in ("path", "path-live"))
                self.assertEqual("worker-filter.so" in files, files["mode"] == b"confined\n")
                return 0
            trial.run(kind, *args, transport=receive)

    @patch("tools.panel_trial.package")
    def test_rollback(self, package):
        for code, recovery in [(0, 0), (97, 1), (255, 0)]:
            with self.assertRaises(RuntimeError):
                trial.run("worker", "confined-fail", transport=lambda *args: code if len(args) > 1 else recovery)
        for mode in trial.FAILURES:
            calls = []
            def remote(script, *args):
                calls.append(script)
                return 97 if args else 0
            trial.run("worker", mode, transport=remote)
            self.assertEqual(calls, [package.return_value, (trial.TARGET / "web-worker-recovered.sh").read_text()])

    def test_trial_installation(self):
        with tempfile.TemporaryDirectory() as directory:
            base = Path(directory)
            files, _ = trial.plan("worker", "confined")
            (base / "inventory.sh").write_bytes(trial.inventory(files))
            work = base / "work"
            (work / "lua/oui").mkdir(parents=True)
            manifest = []
            for name in trial.DESTINATIONS:
                (base / name).write_text(name)
                manifest.append(f"{hashlib.sha256(name.encode()).hexdigest()}  {name}\n")
            (base / "manifest").write_text("".join(manifest))

            def shell(command):
                return subprocess.run(["sh", "-ec", """
                    transfer_dir=$PWD
                    work=$PWD/work
                    if ! command -v sha256sum >/dev/null; then
                      sha256sum(){ shasum -a 256 "$@"; }
                    fi
                    . ./inventory.sh
                """ + command], cwd=base, capture_output=True).returncode

            self.assertEqual(shell("install_trial_file launcher"), 0)
            self.assertNotEqual(shell("install_trial_file launcher"), 0)
            self.assertNotEqual(shell("install_trial_file ../other"), 0)
            (base / "broker").write_text("bad")
            self.assertNotEqual(shell("install_trial_file broker"), 0)
            (work / "unrelated").touch()
            self.assertEqual(shell("remove_trial_files"), 0)
            self.assertEqual({p.name for p in work.rglob("*") if p.is_file()}, {"unrelated"})
            (base / "broker").write_text("broker")
            for name, dest in trial.DESTINATIONS.items():
                self.assertEqual(shell("install_trial_file " + name), 0, name)
                self.assertEqual((work / dest).read_text(), name)

    def test_transfer_contents(self):
        import io
        with tempfile.TemporaryDirectory() as directory:
            base = Path(directory)
            runner = base / "fixture.sh"
            runner.write_text('echo started\n')
            stream = io.BytesIO()
            script = trial.package(stream, {"runner.sh": runner, "launcher": runner}, {"hold": "0"})
            script = script.replace("/tmp/cannotlah-transfer.", "./cannotlah-transfer.")
            script = """if ! command -v sha256sum >/dev/null; then
              sha256sum(){ shasum -a 256 "$@"; }
            fi
            """ + script
            with tarfile.open(fileobj=stream) as archive:
                original = {f.name: archive.extractfile(f).read() for f in archive}
            for change in ("valid", "missing", "extra", "digest", "manifest"):
                files = original.copy()
                if change == "missing":
                    files.pop("launcher")
                elif change == "extra":
                    files[".unexpected"] = b"unrelated"
                elif change == "digest":
                    files["launcher"] = b"changed"
                elif change == "manifest":
                    files["manifest"] = b""
                data = io.BytesIO()
                with tarfile.open(fileobj=data, mode="w") as archive:
                    for name, content in files.items():
                        item = tarfile.TarInfo(name)
                        item.size = len(content)
                        archive.addfile(item, io.BytesIO(content))
                result = subprocess.run(["sh", "-c", script], cwd=base, capture_output=True,
                                        input=data.getvalue())
                self.assertEqual(result.returncode == 0, change == "valid", result.stderr)
                self.assertEqual(b"started" in result.stdout, change == "valid")
                if change == "extra":
                    self.assertEqual(len(list(base.glob("*/.unexpected"))), 1)
                self.assertFalse(list(base.glob("*/launcher")))


@patch.dict("os.environ", {"CANNOTLAH_ROUTER": "10.5.4.1", "CANNOTLAH_INTERFACE": "en5",
                           "CANNOTLAH_SSH_KEY": "/test/lab key", "CANNOTLAH_SSH_PORT": "2022"},
            clear=True)
class RouterTransport(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.config = Path(folder.name) / ".env"
        override = patch.object(trial.router_ssh, "ENV_FILE", self.config)
        override.start()
        self.addCleanup(override.stop)

    @patch.dict("os.environ", {"CANNOTLAH_INTERFACE": "en6"}, clear=True)
    @patch("subprocess.check_output", side_effect=["10.1.2.1", "10.1.2.3"])
    def test_local_config(self, network):
        self.config.write_text("CANNOTLAH_ROUTER=10.1.2.1\nCANNOTLAH_INTERFACE=en5\n"
                               "CANNOTLAH_SSH_KEY=~/.ssh/test key\nCANNOTLAH_SOURCE_IP=10.1.2.3\n")
        argv = trial.router_ssh.command_base(require_source=True)
        self.assertEqual(argv[-1], "root@10.1.2.1")
        self.assertEqual(argv[argv.index("-p") + 1], "22")
        self.assertIn(str(Path.home() / ".ssh/test key"), argv)
        self.assertIn("en6", network.call_args.args[0])

    @patch("subprocess.check_output", side_effect=["10.5.4.1\n", "10.5.4.7\n"])
    def test_configured_link(self, network):
        argv = trial.router_ssh.command_base((18086,))
        self.assertEqual(network.call_args_list[0].args[0], ["ipconfig", "getoption", "en5", "router"])
        self.assertEqual(argv[-1], "root@10.5.4.1")
        for flag, value in [("-p", "2022"), ("-i", "/test/lab key"), ("-b", "10.5.4.7"),
                            ("-L", "127.0.0.1:18086:127.0.0.1:18086")]:
            self.assertEqual(argv[argv.index(flag) + 1], value)
        for option in ("StrictHostKeyChecking=yes", "BatchMode=yes", "IdentitiesOnly=yes"):
            self.assertIn(option, argv)

    @patch("subprocess.check_output", return_value="10.5.4.2")
    def test_wrong_gateway(self, network):
        with self.assertRaisesRegex(ValueError, "Unexpected router"):
            trial.router_ssh.command_base()

    @patch("subprocess.check_output", side_effect=["10.5.4.1", "10.5.4.7"] * 2)
    def test_boot_source_pin(self, network):
        with self.assertRaisesRegex(ValueError, "SOURCE_IP"):
            trial.router_ssh.command_base(require_source=True)
        with patch.dict("os.environ", CANNOTLAH_SOURCE_IP="10.5.4.9"):
            with self.assertRaisesRegex(ValueError, "Unexpected source"):
                trial.router_ssh.command_base(require_source=True)

    @patch("subprocess.check_output")
    def test_invalid_settings(self, network):
        for name, value in [("ROUTER", "8.8.8.8"), ("INTERFACE", "-h"),
                            ("SSH_PORT", "65536"), ("SSH_KEY", "")]:
            with patch.dict("os.environ", {"CANNOTLAH_" + name: value}), self.assertRaises(ValueError):
                trial.router_ssh.command_base()
        network.assert_not_called()
