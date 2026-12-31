"""Manage the persistent GL-MT3000 panel. Only explicit device targets call main."""
import argparse
import getpass
import os
from pathlib import Path
import re
import secrets
import shlex
import subprocess
import sys
import tarfile
import tempfile
import time

from . import router_ssh, web_boot_bundle as bundle, web_boot_stage as stage

TARGET = stage.ROOT / "targets/gl-mt3000"
MANAGER = TARGET / "web-deploy.sh"
SMOKE = stage.ROOT / "target/release/cannotlah-web-auth-smoke"
BOOT_ID = re.compile(r"[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}")
ACTIONS = ("deploy", "status", "rollback", "uninstall")


class DeploymentError(Exception):
    pass


def payload(factory, transaction):
    """Only include the pinned factory script and freshly verified build products."""
    if stage.sha(factory) != stage.FACTORY_INIT_SHA256:
        raise DeploymentError("Factory nginx init does not match this firmware")
    with tempfile.TemporaryDirectory() as tmp:
        original = Path(tmp) / "factory"
        original.write_bytes(factory)
        folder = Path(tmp) / "stage"
        receipt = stage.stage(bundle.OUTPUT, stage.sha(bundle.OUTPUT.read_bytes()), original, folder,
                              factory_sha=stage.FACTORY_INIT_SHA256)
        # The prerequisite archive contains only usr/lib/cannotlah. The candidate
        # remains outside /etc until the router has armed independent recovery.
        archive = folder / "prerequisites.tar"
        files = {
            "candidate": (folder / "nginx.init").read_bytes(),
            "manage.sh": MANAGER.read_bytes(),
            "guard.init": (TARGET / "web-deploy.init").read_bytes(),
            "transaction": transaction.encode(),
            "manifest-pin": receipt["manifest_sha256"].encode(),
        }
        with tarfile.open(archive, "a") as tar:
            for name, data in files.items():
                stage.add_file(tar, "usr/lib/cannotlah/" + name, data, 0o600)
            pins = "".join(f"{stage.sha(data)}  {name}\n" for name, data in files.items())
            pins += f"{receipt['verifier_sha256']}  web-boot-v1/boot-verify\n"
            pins += f"{stage.sha(stage.ROLLBACK_SCRIPT.read_bytes())}  rollback-nginx.sh\n"
            stage.add_file(tar, "usr/lib/cannotlah/checksums", pins.encode(), 0o600)
        return archive.read_bytes()


class Router:
    def __init__(self):
        self.base = router_ssh.command_base(require_source=True)
        self.address = self.base[-1].split("@")[1]
        self.source = self.base[self.base.index("-b") + 1]

    def run(self, action, *args, data=b"", timeout=25):
        # Keep the SSH command short. dd reads exactly the script prefix even
        # on a fragmented pipe. The verified manager consumes the remaining tar.
        script = MANAGER.read_bytes().rstrip(b"\n")
        argv = shlex.join(["cannotlah", action, self.address, self.source, *args])
        command = (f'set -eu; manager=$(dd bs=1 count={len(script)} 2>/dev/null); '
                   f'[ "$(printf %s "$manager" | sha256sum | cut -d" " -f1)" = {stage.sha(script)} ]; '
                   f'exec /bin/sh -c "$manager" {argv}')
        result = subprocess.run(self.base + [command], input=script + data, capture_output=True,
                                timeout=timeout)
        if result.returncode:
            raise DeploymentError(f"Router rejected {action} or SSH failed ({result.returncode})")
        return result.stdout

    def admin(self, password, confined):
        if confined:
            mode, marker = "--operational-log-readonly", b"operational_logread.unapproved_line_count=denied"
        else:
            mode, marker = "--session-lifecycle-factory", b"session_lifecycle=read_touch_logout_invalidated"
        env = dict(os.environ, CANNOTLAH_ROUTER=self.address, NO_PROXY="*", no_proxy="*")
        result = subprocess.run([str(SMOKE), mode], input=password, env=env,
                                capture_output=True, timeout=25)
        if result.returncode or marker not in result.stdout.splitlines():
            raise DeploymentError("Authenticated panel check failed")


def boot_id(raw):
    value = raw.decode().strip()
    if not BOOT_ID.fullmatch(value):
        raise DeploymentError("Invalid boot identity")
    return value


def expect(result, marker):
    if result.splitlines()[-1:] != [marker.encode()]:
        raise DeploymentError(f"Missing router confirmation: {marker}")


def await_boot(router, transaction, original):
    deadline = time.monotonic() + 150
    while time.monotonic() < deadline:
        time.sleep(3)
        try:
            current = boot_id(router.run("probe", transaction, timeout=12))
        except (DeploymentError, subprocess.TimeoutExpired):
            continue
        if current != original:
            return current
    raise DeploymentError("No healthy confined panel on a new boot")


def deploy(router, password):
    original = boot_id(router.run("preflight"))
    factory = router.run("factory")
    transaction = secrets.token_hex(16)
    package = payload(factory, transaction)
    router.admin(password, False)
    print("Installing the panel and arming automatic recovery…", flush=True)
    try:
        expect(router.run("install", transaction, original, stage.sha(package),
                          data=package, timeout=90), "armed")
        print("Rebooting once. Keep this Mac connected until verification completes.", flush=True)
        try:
            router.run("reboot", transaction, original, timeout=10)
        except (DeploymentError, subprocess.TimeoutExpired):
            # A reboot can close SSH before it sends an exit status.
            pass
        current = await_boot(router, transaction, original)
        router.admin(password, True)
        expect(router.run("commit", transaction, current), "committed")
        expect(router.run("status", transaction), "committed")
    except (Exception, KeyboardInterrupt):
        try:
            expect(router.run("rollback", transaction, timeout=60), "restored")
            print("Factory services restored. Run make uninstall to remove the package.", file=sys.stderr)
        except (DeploymentError, OSError, subprocess.TimeoutExpired):
            print("Rollback unconfirmed. Check make deploy-status and use make rollback. "
                  "An armed, uncommitted install times out on the router.", file=sys.stderr)
        raise
    print("Committed. Verified the confined panel after reboot.")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=ACTIONS)
    action = parser.parse_args().action
    router = Router()
    if action == "deploy":
        if not sys.stdin.isatty():
            raise DeploymentError("Run make deploy from an interactive terminal")
        password = getpass.getpass("Router administrator password: ").encode()
        if not 0 < len(password) <= 128:
            raise DeploymentError("Invalid password length")
        deploy(router, password)
    else:
        output = router.run(action, timeout=60)
        state = output.splitlines()[-1:] or [b""]
        if action == "status":
            if state[0] not in (b"absent", b"pending", b"committed", b"restored", b"restoring"):
                raise DeploymentError("Unrecognized deployment status")
        else:
            expect(output, "restored" if action == "rollback" else "absent")
        print(state[0].decode())


if __name__ == "__main__":
    try:
        main()
    except (DeploymentError, OSError, ValueError, subprocess.SubprocessError, tarfile.TarError) as error:
        sys.exit(str(error))
