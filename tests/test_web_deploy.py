"""Exercise the deployment controller and its shell transitions without SSH."""
import io
import json
from pathlib import Path
import re
import subprocess
import tarfile
import tempfile
import unittest
from unittest.mock import Mock, patch

from tools import web_deploy as deploy


OLD = "11111111-1111-1111-1111-111111111111"
NEW = "22222222-2222-2222-2222-222222222222"
TX = "a" * 32
FACTORY = b"#!/bin/sh\nexit 0\n"


class Controller(unittest.TestCase):
    def test_transport_framing(self):
        # A local sh replaces SSH. Only a synthetic manager runs in this test.
        with tempfile.TemporaryDirectory() as tmp:
            manager = Path(tmp) / "manager"
            manager.write_text('printf "%s\\n" "$1"; cat\n')
            with patch.object(deploy, "MANAGER", manager), patch.object(
                    deploy.router_ssh, "command_base",
                    return_value=["ssh", "-b", "source", "root@gateway"]):
                router = deploy.Router()
                router.base = ["sh", "-c"]
                self.assertEqual(router.run("install", data=b"abc\0def"), b"install\nabc\0def")

    def test_payload(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            data = b"\x7fELF" + bytes(14) + b"\xb7\0synthetic"
            (root / "boot-verify").write_bytes(data)
            sources = {"boot-verify": "boot-verify"}
            path = deploy.bundle.build(root, root / "test.tar", sources)
            with patch.object(deploy.bundle, "FILES", sources), patch.object(deploy.bundle, "OUTPUT", path), \
                    patch.object(deploy.stage, "FACTORY_INIT_SHA256", deploy.stage.sha(FACTORY)):
                with self.assertRaises(deploy.DeploymentError):
                    deploy.payload(b"changed", TX)
                package = deploy.payload(FACTORY, TX)
                path.write_bytes(b"corrupted")
                with self.assertRaises(tarfile.TarError):
                    deploy.payload(FACTORY, TX)
            with tarfile.open(fileobj=io.BytesIO(package)) as tar:
                prefix = "usr/lib/cannotlah/"
                self.assertTrue(all(m.name == prefix.rstrip("/") or m.name.startswith(prefix) for m in tar))
                self.assertEqual(tar.extractfile(prefix + "transaction").read(), TX.encode())
                for line in tar.extractfile(prefix + "checksums").read().decode().splitlines():
                    pin, name = line.split()
                    self.assertEqual(deploy.stage.sha(tar.extractfile(prefix + name).read()), pin)

    def exercise(self, fault=None):
        router = Mock()
        calls = []
        def run(action, *args, **kwargs):
            calls.append(action)
            if action == fault:
                raise deploy.DeploymentError(action)
            return {"preflight": OLD.encode(), "factory": FACTORY, "install": b"armed",
                    "probe": NEW.encode(), "commit": b"committed", "status": b"committed",
                    "rollback": b"restored"}.get(action, b"")
        router.run.side_effect = run
        if fault == "login":
            router.admin.side_effect = [None, deploy.DeploymentError("login")]
        with patch.object(deploy, "payload", return_value=b"package"), patch.object(deploy.time, "sleep"), \
                patch("builtins.print"):
            if fault:
                with self.assertRaises(deploy.DeploymentError):
                    deploy.deploy(router, b"")
            else:
                deploy.deploy(router, b"")
        return calls

    def test_authenticated_commit(self):
        self.assertEqual(self.exercise(), ["preflight", "factory", "install", "reboot",
                                           "probe", "commit", "status"])

    def test_failed_readback_rolls_back(self):
        for fault in ("install", "login", "commit", "status"):
            with self.subTest(fault=fault):
                self.assertEqual(self.exercise(fault)[-1], "rollback")
        self.assertEqual(self.exercise("preflight"), ["preflight"])

    def test_reject_unverified_boot(self):
        for result in (OLD.encode(), b"invalid", deploy.DeploymentError("no SSH")):
            router = Mock()
            router.run.side_effect = [result]
            with patch.object(deploy.time, "monotonic", side_effect=[0, 1, 151]), \
                    patch.object(deploy.time, "sleep"), self.assertRaises(deploy.DeploymentError):
                deploy.await_boot(router, TX, OLD)

    def test_deployment_targets(self):
        tiers = json.loads(Path("tools/targets.json").read_text())
        for target in ("deploy", "rollback", "uninstall"):
            self.assertEqual(tiers[target], 4)
        self.assertEqual(tiers["deploy-status"], 2)
        from tools.repository import check_targets
        with self.assertRaisesRegex(ValueError, "Device command"):
            check_targets({"test": ([], "python3 -B -m tools.web_deploy deploy")}, {"test": 0})


class DeviceTransitions(unittest.TestCase):
    """Run the actual shell dispatcher against a synthetic filesystem and services."""

    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.fs = Path(temp.name)
        self.root = self.fs / "usr/lib/cannotlah"
        self.init = self.fs / "etc/init.d/nginx"
        self.guard = self.fs / "etc/init.d/cannotlah-guard"
        self.link = self.fs / "etc/rc.d/S79cannotlah-guard"
        self.ready = self.fs / "var/lock/cannotlah-deploy-ready"
        self.boot = self.fs / "proc/sys/kernel/random/boot_id"
        self.firmware = self.fs / "etc/glversion"
        self.luci = self.fs / "etc/init.d/uhttpd"
        self.luci_link = self.fs / "etc/rc.d/S50uhttpd"
        self.luci_running = self.fs / "running"
        self.root.parent.mkdir(parents=True)
        self.ready.parent.mkdir(parents=True)
        self.write(self.ready.with_name("cannotlah-deploy-deadline"), "241")
        self.link.parent.mkdir(parents=True)
        self.write(self.init, FACTORY)
        self.write(self.boot, OLD)
        self.write(self.firmware, "4.9.0-op24")
        self.write(self.fs / "etc/openwrt_version", "r28959-29397011cc")
        self.write(self.fs / "proc/gl-hw-info/model", "mt3000")
        self.write(self.fs / "tmp/sysinfo/board_name", "glinet,mt3000-snand")
        self.write(self.fs / "proc/uptime", "1.00 0.00")
        self.write(self.luci, f'''#!/bin/sh
case "$1" in
enabled) test -L {self.luci_link} ;;
disable) rm {self.luci_link} ;;
enable) ln -s ../init.d/uhttpd {self.luci_link} ;;
start) touch {self.luci_running} ;;
stop) rm {self.luci_running} ;;
esac
''')
        self.luci_link.symlink_to("../init.d/uhttpd")
        self.luci_running.touch()
        for path in ("config/network", "config/dhcp", "config/oui-httpd", "nginx/nginx.conf"):
            self.write(self.fs / "etc" / path, "synthetic")
        for pid in ("101", "102"):
            proc = self.fs / "proc" / pid
            self.write(proc / "cmdline", "nginx: worker process")
            self.write(proc / "status", "Uid: 60001 60001\nCapEff: 0000000000000000\nNoNewPrivs: 1\nSeccomp: 2\n")
            self.write(proc / "cgroup", "0::/cannotlah-webpath.abcdef")
        self.script = deploy.MANAGER.read_text()
        self.script = self.script.replace(deploy.stage.FACTORY_INIT_SHA256, deploy.stage.sha(FACTORY))
        self.script = re.sub('f87e3c58b[0-9a-f]{55}', deploy.stage.sha(self.luci.read_bytes()), self.script)
        self.script = self.script.replace('/usr/sbin/nginx -t', 'true -t')
        self.script = self.script.replace('/sbin/reboot', 'false')
        self.script = self.script.replace('0:0 ]', f'{self.uid()} ]')
        self.script = re.sub(r'(?<![\w$])/(etc|usr|var|tmp|proc|overlay)(?=/| )',
                             lambda m: str(self.fs) + m[0], self.script)
        self.script = self.script.replace(' + 240', ' + 0')
        self.script = self.script.replace('print $1 ":" $3', 'print substr($1,1,10) ":" $3')
        self.script = '''
id() { echo 0; }
flock() { :; }
sync() { :; }
timeout() { shift; "$@"; }
sleep() { :; }
free() { echo "Mem: 0 0 0 0 0 99999"; }
df() { printf 'header\\nvolume 0 0 99999\\n'; }
ip() { echo "dev br-lan src gateway"; }
nslookup() { echo "Address: gateway"; }
curl() { echo 200; }
pidof() { echo 101 102; }
netstat() { if [ -e "$SIM/running" ]; then printf 'a:8080 x\\na:8443 x\\n'; fi; }
ubus() { echo "$*"; }
jq() {
    input=$(cat)
    case "$input" in *uhttpd*) [ -e "$SIM/running" ] ;; *) return 0 ;; esac
}
''' + self.script
        self.package = self.archive()

    def uid(self):
        directory = self.fs.stat()
        return f"{directory.st_uid}:{directory.st_gid}"

    @staticmethod
    def write(path, data):
        path.parent.mkdir(exist_ok=True, parents=True)
        path.write_bytes(data if isinstance(data, bytes) else data.encode())
        path.chmod(0o755)

    def archive(self):
        out = io.BytesIO()
        guard = f'''#!/bin/sh
case "$1" in
enable) ln -s ../init.d/cannotlah-guard {self.link} ;;
start) echo "{TX}:$(cat {self.boot})" > {self.ready} ;;
disable) rm {self.link} ;;
esac
'''
        with tarfile.open(fileobj=out, mode="w") as tar:
            for name, data in {"owner": "unused", "factory-nginx.init": FACTORY,
                               "candidate": "#!/bin/sh\nexit 0\n# candidate",
                               "guard.init": guard, "transaction": TX, "manifest-pin": "fake",
                               "rollback-nginx.sh": FACTORY,
                               "checksums": (deploy.stage.sha(FACTORY) + "  factory-nginx.init\n"
                                             + deploy.stage.sha(FACTORY) + "  rollback-nginx.sh\n"),
                               "web-boot-v1/boot-prepare": FACTORY, "web-boot-v1/boot-verify": FACTORY}.items():
                deploy.stage.add_file(tar, "usr/lib/cannotlah/" + name,
                                      data if isinstance(data, bytes) else data.encode(), 0o755)
        return out.getvalue()

    def call(self, action, *args, success=True):
        result = subprocess.run(["sh", "-c", 'SIM="$1"; shift\n' + self.script,
                                 "test", str(self.fs), action, "gateway", "host", *args],
                                input=self.package if action == "install" else b"",
                                capture_output=True, timeout=10)
        self.assertEqual(result.returncode == 0, success, (action, result.stdout, result.stderr))
        return result.stdout.strip()

    def install(self):
        self.assertEqual(self.call("install", TX, OLD, deploy.stage.sha(self.package)), b"armed")
        self.assertFalse(self.luci_running.exists())

    def reboot(self):
        self.boot.write_text(NEW)
        self.ready.write_text(TX + ":" + NEW)

    def test_shell_commit_rollback_uninstall(self):
        self.install()
        self.call("commit", TX, OLD, success=False)
        self.reboot()
        self.call("commit", TX, NEW)
        self.call("guard")
        self.assertEqual(self.call("status"), b"committed")
        self.call("rollback")
        self.assertEqual(self.init.read_bytes(), FACTORY)
        self.assertTrue(self.luci_running.exists())
        self.assertEqual(self.call("uninstall"), b"absent")
        self.assertFalse(self.root.exists())
        self.assertFalse(self.guard.exists())
        self.assertFalse(self.link.is_symlink())

    def test_guard_restores_on_timeout(self):
        self.luci_link.unlink()
        self.luci_running.unlink()
        self.install()
        self.reboot()
        self.call("guard")
        self.assertEqual(self.call("status"), b"restored")
        self.assertFalse(self.luci_running.exists())
        self.assertEqual(self.init.read_bytes(), FACTORY)

    def test_reject_changed_worker_and_unowned_init(self):
        self.install()
        self.reboot()
        (self.fs / "proc/102/status").write_text("Seccomp: 0")
        self.call("commit", TX, NEW, success=False)
        self.call("rollback", "foreign", success=False)
        self.init.write_text("unrelated")
        self.call("uninstall", success=False)
        self.assertEqual(self.init.read_text(), "unrelated")

    def test_expired_confirmation_and_changed_config(self):
        self.install()
        self.reboot()
        self.ready.with_name("cannotlah-deploy-deadline").write_text("1")
        self.call("commit", TX, NEW, success=False)
        self.ready.with_name("cannotlah-deploy-deadline").write_text("100")
        (self.fs / "etc/config/network").write_text("unexpected change")
        self.call("commit", TX, NEW, success=False)
        self.call("guard")
        self.assertEqual(self.init.read_bytes(), FACTORY)
        self.assertTrue(self.luci_link.is_symlink())
        self.assertTrue(self.luci_running.exists())

    def test_reject_replaced_package_file(self):
        self.install()
        script = self.root / "rollback-nginx.sh"
        script.unlink()
        script.mkdir()
        foreign = script / "foreign"
        foreign.write_text("keep")
        self.call("uninstall", success=False)
        self.assertEqual(foreign.read_text(), "keep")
        self.assertTrue(self.guard.exists())
        foreign.unlink()
        script.rmdir()
        script.symlink_to(self.init)
        self.call("uninstall", success=False)
        self.assertTrue(script.is_symlink())
        script.unlink()
        script.write_text("changed")
        self.call("uninstall", success=False)
        self.assertEqual(script.read_text(), "changed")

    def test_state_transition_never_follows_temporary_symlink(self):
        self.install()
        foreign = self.fs / "foreign"
        foreign.write_text("preserve")
        link = self.root / "state.new"
        link.symlink_to(foreign)
        self.call("uninstall", success=False)
        self.assertTrue(link.is_symlink())
        self.assertEqual(foreign.read_text(), "preserve")
        self.assertEqual(self.call("status"), b"restored")

    def test_uninstall_preserves_unknown_files(self):
        self.install()
        extra = self.root / "unrelated"
        extra.write_text("keep")
        self.call("uninstall", success=False)
        self.assertEqual(extra.read_text(), "keep")
        self.assertEqual(self.init.read_bytes(), FACTORY)

    def test_bad_identity_and_archive(self):
        self.firmware.write_text("other")
        self.call("preflight", success=False)
        self.firmware.write_text("4.9.0-op24")
        self.call("install", TX, OLD, "0" * 64, success=False)
        self.assertFalse(self.root.exists())
        self.assertEqual(self.init.read_bytes(), FACTORY)
