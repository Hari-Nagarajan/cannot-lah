"""Exercise trial sequencing with an in-memory transport."""
import hashlib
import json
import tarfile
import tempfile
import subprocess
from pathlib import Path
import unittest
from unittest.mock import patch

from tools import panel_trial as trial


class TrialTests(unittest.TestCase):
    def test_upload_preauth_cleanup(self):
        handler = (trial.TARGET / "upload-limited.lua").read_text()
        boot = (trial.TARGET / "nginx-boot.conf.in").read_text()
        remote = (trial.TARGET / "web-path-remote.sh").read_text()
        self.assertIn("location = /upload { content_by_lua_file __CANNOTLAH_RUNTIME__/lua/upload-limited.lua; }", boot)
        self.assertIn("location = /upload { content_by_lua_file %s/lua/upload-limited.lua; }", remote)
        self.assertNotIn("oui-upload.lua", boot + remote)
        self.assertIn("local fields = { 'sid', 'size', 'path', 'file' }", handler)
        self.assertIn("if field ~= fields[index] then return deny() end", handler)
        self.assertIn("if index ~= 5 or name ~= nil then return deny() end", handler)
        self.assertIn("if not stream or received ~= size then return deny() end", handler)
        self.assertLess(handler.index("if name == 'file' then\n      if not stream then"),
                        handler.index("stream:connect('unix:' .. socket_path)"))
        for operation in ("os.remove", "os.execute", "io.open", "ngx.req.get_body_file"):
            self.assertNotIn(operation, handler)

    def test_upload_literal_path(self):
        handler = (trial.TARGET / "upload-limited.lua").read_text()
        check = "if value:find('%c') or value ~= '/tmp/firmware.img' then return deny() end"
        self.assertIn(check, handler)
        self.assertNotIn("black_white_list", handler)
        self.assertNotIn("path:match", handler)
        self.assertNotIn("value:match('^'", handler)
        # The rejected forms correspond to the disclosure's NUL, prefix and
        # staging-directory cases; only the exact fixed destination is valid.
        paths = ("/tmp/firmware.img\x00wg_upload.conf",
                 "/tmp/firmwareXimg-probe\x00wg_upload.conf",
                 "/www/js/matemplateXcsv-probe\x00wg_upload.conf",
                 "/tmp/ovpn_upload/test.ovpn", "/tmp/wg_upload/test.conf")
        self.assertTrue(all(path != "/tmp/firmware.img" for path in paths))
        self.assertFalse(any(ord(char) < 32 or ord(char) == 127
                             for char in "/tmp/firmware.img"))

    def test_rpc_guard(self):
        guard = (trial.TARGET / "rpc-guard.lua").read_bytes()
        # Pin the exact policy exercised by tests/rpc_guard.lua.
        self.assertEqual(hashlib.sha256(guard).hexdigest(),
                         "8ff59bbc6f04d92eecb913950fc45fa55614390bd4092718794d23fcc4899697")
        for kind, args in [("worker", []), ("worker", ["confined"]), ("live", [])]:
            files, _ = trial.plan(kind, *args)
            self.assertEqual(trial.ROOT / files["rpc-guard.lua"], trial.TARGET / "rpc-guard.lua")
        script = (trial.TARGET / "web-path-remote.sh").read_text()
        start = script.index("  awk '", script.index("  check_trial_file rpc-guard.lua"))
        end = script.index("  install_trial_file oui-iwinfo.lua", start)
        entry = b"M.call = function(object, method, args)\n"
        with tempfile.TemporaryDirectory() as work:
            rpc = Path(work) / "lua/oui/rpc.lua"
            rpc.parent.mkdir(parents=True)
            for count in (0, 1, 2):
                rpc.write_bytes(entry * count + b"return lookup()\nend\n")
                result = subprocess.run(["sh", "-ec", script[start:end]],
                                        env={"transfer_dir": str(trial.TARGET), "work": work})
                self.assertEqual(result.returncode == 0, count == 1)
                if count == 1:
                    self.assertEqual(rpc.read_bytes(), entry + guard + b"return lookup()\nend\n")

    def test_shadow_isolation(self):
        # The VM owns the sandbox dictionary. A device must never enable it.
        for config in ("nginx-boot.conf.in", "web-path-remote.sh"):
            self.assertNotIn("panel_shadow", (trial.TARGET / config).read_text())
        for mode in ("worker", "live"):
            files, _ = trial.plan(mode, *(["confined"] if mode == "worker" else []))
            self.assertFalse(any("shadow" in name for name in files))
        self.assertFalse(any("shadow" in name for name in trial.FILES))
        self.assertIn("lua_shared_dict panel_shadow", (trial.ROOT / "tests/firmware/test-init").read_text())

    def test_board_login_status(self):
        script = (trial.TARGET / "web-path-remote.sh").read_text()
        start = script.index("  board_login_status(){")
        end = script.index('  if [ "${live_led:-0}" = 1 ]; then start_led', start)
        functions = script[start:end]
        with tempfile.TemporaryDirectory() as work:
            def invoke(command):
                return subprocess.check_output(["sh", "-ec", functions + command],
                                               env={"work": work}, text=True).strip()
            for board, hold, limit in [(0, 1, 300), (1, 0, 300), (1, 1, 1800)]:
                self.assertEqual(invoke(f"live_board={board} hold={hold} interactive_limit"), str(limit))
            log = Path(work) / "nginx.error"
            prefix = "[lua] oui-rpc.lua:42: rpc_method_login(): board_auth="
            log.write_text(prefix + "login_ok\n" + "other board_auth=menu_ok\n")
            self.assertEqual(invoke("board_login_status 1"), "board_auth challenge=none login=none menu=none")
            for stage, expected in [("challenge_ok", "ok login=none menu=none"),
                                    ("login_transport_error", "ok login=transport_error menu=none"),
                                    ("login_rejected", "ok login=rejected menu=none"),
                                    ("login_ok", "ok login=ok menu=none"),
                                    ("menu_error", "ok login=ok menu=error"),
                                    ("menu_ok", "ok login=ok menu=ok"),
                                    ("challenge_error", "error login=none menu=none")]:
                with log.open("a") as out:
                    out.write(prefix + stage + ", client: private-fake-value\n")
                self.assertEqual(invoke("board_login_status 1"), "board_auth challenge=" + expected)

    def test_live_board(self):
        for kind, args in [("worker", ["confined"]), ("worker", ["nobody"]), ("live", ["1"])]:
            files, options = trial.plan(kind, *args)
            self.assertNotIn("live_board", options)
            self.assertNotIn("board-read.lua", files)
        with self.assertRaises(ValueError):
            trial.plan("live-board", "1")
        for kind, args in [("worker", ["confined-board"]), ("live-board", [])]:
            files, options = trial.plan(kind, *args)
            self.assertEqual(options, dict(mode="confined", live_board="1", hold=str(int(kind == "live-board"))))
            self.assertIn("board-read.lua", files)
            self.assertEqual("board-check.html" in files, kind == "live-board")
            self.assertFalse(any("shadow" in name for name in files))

    def test_preflight_is_exclusive(self):
        _, options = trial.plan("live-board", "preflight")
        self.assertEqual(options, dict(mode="confined", hold="1", live_board="1", preflight="1"))
        for extra in ("category", "ovpn", "wg", "tailscale", "preflight"):
            with self.assertRaises(ValueError):
                trial.plan("live-board", "preflight", extra)
        with self.assertRaises(ValueError):
            trial.plan("worker", "confined-board", "preflight")
        page = (trial.TARGET / "board-check.html").read_text()
        cases, _ = json.JSONDecoder().raw_decode(page.split("const probes = ", 1)[1])
        factory = json.loads((trial.ROOT / "tests/firmware/operations.json").read_text())
        self.assertEqual(len(cases), 15)
        for name, payload in cases.items():
            self.assertEqual(payload, factory[name]["args"])
        self.assertIn("call(obj,'preflight_'+method,args)", page)

    def test_preflight_runner(self):
        script = (trial.TARGET / "web-path-runner.sh").read_text().split("sha256sum -c manifest >/dev/null",1)[1]
        script = script.split("export live_board",1)[0]
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            for key, val in dict(mode="confined", hold="1", live_board="1", preflight="1").items():
                (root / key).write_text(val)
            def check():
                return subprocess.run(["sh", "-eu", "-c", script + 'echo "$preflight $board_write"'],
                                      cwd=root, capture_output=True)
            self.assertEqual(check().stdout, b"1 0\n")
            for name, value in [("inactive_vpn","wg"),("category_trial","1")]:
                (root / name).write_text(value)
                self.assertNotEqual(check().returncode, 0)
                (root / name).unlink()
            (root / "preflight").unlink()
            self.assertEqual(check().stdout, b"0 1\n")

    def test_malware_selection(self):
        _, options = trial.plan("live-board", "malware")
        self.assertEqual(options, dict(mode="confined", hold="1", live_board="1", malware_trial="1"))
        for other in ("wg", "preflight", "category", "malware"):
            with self.assertRaises(ValueError):
                trial.plan("live-board", "malware", other)
        with self.assertRaises(ValueError):
            trial.plan("worker", "confined-board", "malware")
        program = (trial.TARGET / "web-path-runner.sh").read_text().split("sha256sum -c manifest >/dev/null",1)[1].split("export live_board",1)[0]
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            for k,v in options.items():
                (root/k).write_text(v)
            def run():
                return subprocess.run(["sh","-eu","-c",program+'echo "$malware_trial"'],cwd=root,capture_output=True)
            self.assertEqual(run().stdout,b"1\n")
            for key,val in [("category_trial","1"),("inactive_vpn","wg"),("preflight","1")]:
                (root/key).write_text(val)
                self.assertNotEqual(run().returncode,0)
                (root/key).unlink()

    def test_category_selection(self):
        _, options = trial.plan("live-board", "category")
        self.assertEqual(options, dict(mode="confined", hold="1", live_board="1", category_trial="1"))
        for args in (("category", "wg"), ("category", "category"), ("category\n",)):
            with self.assertRaises(ValueError):
                trial.plan("live-board", *args)
        with self.assertRaises(ValueError):
            trial.plan("worker", "confined-board", "category")

    def test_inactive_vpn_selection(self):
        for profile in ("ovpn", "wg", "tailscale"):
            _, options = trial.plan("live-board", profile)
            self.assertEqual(options, dict(mode="confined", hold="1", live_board="1", inactive_vpn=profile))
        for args in (("other",), ("wg", "ovpn"), ("wg\n",), ("../wg",)):
            with self.assertRaises(ValueError):
                trial.plan("live-board", *args)
        with self.assertRaises(ValueError):
            trial.plan("worker", "confined-board", "wg")

    def test_board_vpn_projection(self):
        collector = (trial.TARGET / "board-read.lua").read_text()
        details = collector.split("local function server_details", 1)[1].split("for _,vpn", 1)[0]
        self.assertIn("if s.private_key or s.public_key or s.obfuscation then return end", details)
        self.assertIn("config.private_key,config.public_key='',''", details)
        self.assertEqual([line.strip() for line in details.splitlines() if "io." in line],
                         ["local f=io.open('/rom/etc/openvpn/cert/dh1024.pem','r')"])
        self.assertIn("f:read(246)", details)
        self.assertIn("#public~=245", details)
        self.assertNotIn("foreach(client,'providers'", collector)
        for field in ("private_key", "public_key", "username", "password", "askpass", "token"):
            self.assertNotIn("=s." + field, collector)
            self.assertNotIn("= s." + field, collector)

    def test_board_busybox_details(self):
        collector = (trial.TARGET / "board-read.lua").read_text()
        detail = collector.split("local rom=", 1)[1].split("-- Report", 1)[0]
        self.assertEqual(detail, """busybox_info('/rom/usr/lib/opkg/status')
if rom and rom==busybox_info('/usr/lib/opkg/status') then
  info=rom:gsub('\\nAuto%-Installed: yes\\n','\\n')
end
put('plugins.get_package_info',{info=info})
""")
        self.assertNotIn("io.popen", collector)
        self.assertNotIn("os.execute", collector)

    def test_board_preference_cleanup(self):
        script = (trial.TARGET / "web-path-remote.sh").read_text()
        cleanup = script.split("  remove_trial_files\n", 1)[1].splitlines()[0]
        with tempfile.TemporaryDirectory() as work:
            delta = Path(work) / "uci-delta"
            delta.mkdir()
            for name in ("tor", "adguardhome", "tailscale", "repeater", "other"):
                (delta / name).write_text("partial")
            subprocess.run(["sh", "-ec", cleanup], env={"work": work}, check=True)
            self.assertEqual(list(delta.iterdir()), [delta / "other"])

    def test_interactive_controls(self):
        page = (trial.TARGET / "board-check.html").read_text()
        for token in ("document.cookie", "localStorage", "sessionStorage", "innerHTML",
                      "fetch(", "XMLHttpRequest", "<input", "location.", "eval("):
            self.assertNotIn(token, page)
        self.assertIn("{enable:false,type:1,time:'week'},'get_statistics_rule'", page)
        self.assertIn("button.onclick = async", page)
        self.assertIn("window.$request('call'", page)
        for kind, args in [("worker", []), ("worker", ["confined"]), ("live-led", [])]:
            self.assertNotIn("board-check.html", trial.plan(kind, *args)[0])

    def test_live_led(self):
        for kind, args in [("worker", ["confined"]), ("worker", ["nobody"]), ("live", ["1"])]:
            self.assertNotIn("live_led", trial.plan(kind, *args)[1])
        for kind, args in [("live-led", ["1"]), ("worker", ["confined-led", "1"])]:
            with self.assertRaises(ValueError):
                trial.plan(kind, *args)
        for kind, args in [("worker", ["confined-led"]), ("live-led", [])]:
            files, options = trial.plan(kind, *args)
            self.assertEqual(options, dict(mode="confined", live_led="1", hold=str(int(kind == "live-led"))))
            self.assertFalse(any("shadow" in name for name in files))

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
            self.assertNotEqual(shell("install_trial_file board-check.html"), 0)
            self.assertFalse((work / "board-check.html").exists())
            interactive, _ = trial.plan("live-board")
            self.assertEqual(set(files) - set(interactive), set())
            (base / "inventory.sh").write_bytes(trial.inventory(interactive))
            for name, dest in trial.DESTINATIONS.items():
                self.assertEqual(shell("install_trial_file " + name), 0, name)
                self.assertEqual((work / dest).read_text(), name)
            self.assertEqual(shell("remove_trial_files"), 0)
            self.assertEqual({p.name for p in work.rglob("*") if p.is_file()}, {"unrelated"})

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
