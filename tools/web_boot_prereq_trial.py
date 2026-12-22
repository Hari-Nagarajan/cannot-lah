"""Read-only preflight and explicitly invoked bounded prerequisite rehearsal.

No nginx init switch is present here. Device mutation requires the separate
authorization and recovery review in DEVELOPMENT.md.
"""

import argparse
import hashlib
import io
import json
import os
from pathlib import Path
import re
import shlex
import stat
import subprocess
import sys
import tarfile
import time

if __package__:
    from . import recovery, router_ssh
else:
    import recovery, router_ssh


ROOT = Path(__file__).resolve().parent.parent
STAGE = ROOT / "target/web-boot-stage"
FACTORY_INIT = "4b002d05d2f2c31e56ae29057e7b7d96a916398399c179c906ae9aecbfdc2340"
FILES = {
    "prerequisites.tar": "prerequisites_sha256",
    "nginx.init": "switch_init_sha256",
    "install-prerequisites.sh": "installer_sha256",
    "remove-prerequisites.sh": "remover_sha256",
    "watchdog.sh": "watchdog_sha256",
    "trial-remote.sh": "trial_sha256",
}
SCRIPT_SOURCES = {
    "install-prerequisites.sh": "web-boot-prerequisites.sh",
    "remove-prerequisites.sh": "web-boot-prerequisites-remove.sh",
    "watchdog.sh": "web-boot-prerequisites-watchdog.sh",
    "trial-remote.sh": "web-boot-prerequisites-trial-remote.sh",
}
TRANSFER = ("prerequisites.tar", "install-prerequisites.sh", "watchdog.sh", "trial-remote.sh")
WORK = re.compile(r"/tmp/cannotlah-web-boot\.[A-Za-z0-9]{6}\Z")
DIGEST = re.compile(r"[0-9a-f]{64}\Z")
WATCH_QUERY = '{"name":"cannotlah-web-boot-prereq-watch"}'
HEALTH = r'''set -eu
printf 'board='; cat /tmp/sysinfo/board_name
printf 'firmware='; cat /etc/glversion
printf 'init='; sha256sum /etc/init.d/nginx | awk '{print $1}'
printf 'nginx='; ubus -S call service list '{"name":"nginx"}' | jq -r '.nginx.instances.instance1 | .running == true and .command == ["/usr/sbin/nginx","-c","/etc/nginx/nginx.conf","-g","daemon off;"]'
printf 'http='; curl -sS --max-time 3 -o /dev/null -w '%{http_code}\n' http://127.0.0.1/
printf 'https='; curl -ksS --max-time 3 -o /dev/null -w '%{http_code}\n' https://127.0.0.1/
printf 'dns='; if nslookup GL-MT3000.lan 127.0.0.1 | grep -Eq '^Address:[[:space:]]+192\.168\.8\.1$'; then echo ok; else echo failed; fi
printf 'route='; ip route get __SOURCE__ | head -1
printf 'luci='; if netstat -ltn | grep -Eq ':(8080|8443)[[:space:]]'; then echo open; else echo closed; fi
printf 'luci_http='; curl -sS --max-time 3 -o /dev/null -w '%{http_code}\n' http://127.0.0.1/cgi-bin/luci
printf 'luci_https='; curl -ksS --max-time 3 -o /dev/null -w '%{http_code}\n' https://127.0.0.1/cgi-bin/luci
printf 'luci_packages='; opkg list-installed | awk '$1 ~ /^luci(-|$)/ {n++} END {print n+0}'
printf 'luci_cgi='; if [ -e /www/cgi-bin/luci ] || [ -L /www/cgi-bin/luci ]; then echo present; else echo absent; fi
printf 'luci_boot='; if [ -e /etc/rc.d/S50uhttpd ]; then echo present; else echo absent; fi
printf 'uhttpd='; ubus -S call service list '{"name":"uhttpd"}' | jq -c .
printf 'watchdog='; ubus -S call service list '{"name":"cannotlah-web-boot-prereq-watch"}' | jq -c .
printf 'package='; if [ -e /usr/lib/cannotlah ] || [ -L /usr/lib/cannotlah ]; then echo present; else echo absent; fi
for name in /etc/config/network /etc/config/dhcp /etc/config/oui-httpd /etc/nginx/nginx.conf; do
    printf 'hash_%s=' "${name##*/}"; sha256sum "$name" | awk '{print $1}'
done
printf 'overlay_free_kib='; df -k /overlay | awk 'NR==2 {print $4}'
printf 'mem_available_kib='; free -k | awk '/^Mem:/ {print $7}'
'''


class TrialError(Exception):
    pass


def sha(data):
    return hashlib.sha256(data).hexdigest()


def checked_stage(stage, receipt_pin):
    if not DIGEST.fullmatch(receipt_pin):
        raise TrialError("invalid independent receipt pin")
    receipt_path = stage / "receipt.json"
    if receipt_path.is_symlink() or not receipt_path.is_file():
        raise TrialError("missing or linked receipt")
    raw = receipt_path.read_bytes()
    if sha(raw) != receipt_pin:
        raise TrialError("stage receipt pin mismatch")
    receipt = json.loads(raw)
    if receipt.get("model") != "GL-MT3000" or receipt.get("scope") != "offline staging only; not installed or device-verified":
        raise TrialError("unexpected stage scope")
    if receipt.get("factory_init_sha256") != FACTORY_INIT or receipt.get("switch_path") != "/etc/init.d/nginx":
        raise TrialError("unexpected factory or switch target")
    for name, key in FILES.items():
        path = stage / name
        if path.is_symlink() or not path.is_file() or not DIGEST.fullmatch(receipt.get(key, "")):
            raise TrialError(f"unsafe staged file: {name}")
        if sha(path.read_bytes()) != receipt[key]:
            raise TrialError(f"staged file changed: {name}")
    for staged, source in SCRIPT_SOURCES.items():
        if (stage / staged).read_bytes() != (ROOT / "targets/gl-mt3000" / source).read_bytes():
            raise TrialError(f"staged device script is stale: {staged}")
    if receipt.get("file_count") != 34 or not DIGEST.fullmatch(receipt.get("manifest_sha256", "")):
        raise TrialError("unexpected prerequisite manifest")
    with tarfile.open(stage / "prerequisites.tar") as archive:
        members = archive.getmembers()
        if len(members) != 36 or any(member.name == "etc/init.d/nginx" for member in members):
            raise TrialError("archive contains an unexpected boot switch")
        if any(not (member.isfile() or member.isdir()) for member in members):
            raise TrialError("archive contains an unexpected entry type")
        manifest = archive.extractfile("usr/lib/cannotlah/web-boot-v1/manifest.json").read()
        if sha(manifest) != receipt["manifest_sha256"]:
            raise TrialError("archive manifest pin mismatch")
    return receipt


def command_base():
    try:
        return router_ssh.command_base(require_source=True)
    except ValueError as error:
        raise TrialError(str(error)) from error


def remote(base, command, input_bytes=None, timeout=20, check=True):
    result = subprocess.run(base + [command], input=input_bytes, capture_output=True, timeout=timeout)
    if check and result.returncode:
        raise TrialError(f"SSH command failed ({result.returncode}): {result.stdout.decode(errors='replace')[-800:]}")
    return result


def snapshot(base):
    source = base[base.index("-b") + 1]
    router = base[-1].split("@")[1]
    output = remote(base, HEALTH.replace("__SOURCE__", source)).stdout.decode()
    lines = [line.split("=", 1) for line in output.splitlines()]
    if any(len(line) != 2 for line in lines) or len({line[0] for line in lines}) != len(lines):
        raise TrialError("malformed device health result")
    state = dict(lines)
    required = {"board", "firmware", "init", "nginx", "http", "https", "dns", "route", "luci",
                "luci_http", "luci_https", "luci_packages", "luci_cgi", "luci_boot", "uhttpd",
                "watchdog", "package", "hash_network", "hash_dhcp", "hash_oui-httpd",
                "hash_nginx.conf", "overlay_free_kib", "mem_available_kib"}
    if set(state) != required:
        raise TrialError("incomplete device health result")
    if (state["board"] != "glinet,mt3000-snand" or state["firmware"] != "4.9.0-op24"
            or state["init"] != FACTORY_INIT or state["nginx"] != "true"
            or state["http"] != "200" or state["https"] != "200" or state["dns"] != "ok"
            or f"dev br-lan src {router} " not in state["route"] + " "
            or state["luci"] != "closed" or state["luci_http"] != "403"
            or state["luci_https"] != "403" or int(state["luci_packages"]) < 1
            or state["luci_cgi"] != "present" or state["luci_boot"] != "absent"
            or state["uhttpd"] != "{}" or state["watchdog"] != "{}"
            or state["package"] != "absent"):
        raise TrialError("factory service health gate failed")
    if int(state["overlay_free_kib"]) < 60000 or int(state["mem_available_kib"]) < 65536:
        raise TrialError("device resource budget unavailable")
    return state


def transfer_bytes(stage):
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w") as archive:
        for name in TRANSFER:
            data = (stage / name).read_bytes()
            member = tarfile.TarInfo(name)
            member.size = len(data)
            member.mode = 0o600
            member.uid = member.gid = 0
            archive.addfile(member, io.BytesIO(data))
    return buffer.getvalue()


def check_restored(before, after):
    for key in ("route", "luci_packages", "hash_network", "hash_dhcp", "hash_oui-httpd", "hash_nginx.conf"):
        if before[key] != after[key]:
            raise TrialError(f"device state changed: {key}")
    if int(after["overlay_free_kib"]) < int(before["overlay_free_kib"]) - 4096:
        raise TrialError("overlay free space was not restored")


def authenticated_admin(password_file):
    if password_file.is_symlink() or not password_file.is_file():
        raise TrialError("test password file is missing or linked")
    if stat.S_IMODE(password_file.stat().st_mode) != 0o600:
        raise TrialError("test password file must have mode 0600")
    password = password_file.read_bytes().rstrip(b"\r\n")
    if not 0 < len(password) <= 128:
        raise TrialError("invalid test password file length")
    binary = ROOT / "target/debug/cannotlah-web-auth-smoke"
    if binary.is_symlink() or not binary.is_file():
        raise TrialError("build the host web auth smoke binary first")
    for mode, marker in (("--session-lifecycle-factory", b"session_lifecycle=read_touch_logout_invalidated"),
                         ("--operational-home-readonly", b"operational_wifi_channel_counts="),
                         ("--factory-luci-status", b"factory_luci_status=2")):
        result = subprocess.run([str(binary), mode], input=password, capture_output=True, timeout=45)
        if result.returncode or marker not in result.stdout:
            raise TrialError(f"authenticated admin check failed: {mode}")


def run_trial(base, stage, receipt, mode, before, password_file):
    if password_file is None:
        raise TrialError("authenticated admin readback is required for a device trial")
    start = time.monotonic()
    work = remote(base, "mktemp -d /tmp/cannotlah-web-boot.XXXXXX").stdout.decode().strip()
    if not WORK.fullmatch(work):
        raise TrialError("unexpected private staging path")
    quoted = shlex.quote(work)
    try:
        remote(base, f"tar -xf - -C {quoted}", transfer_bytes(stage), timeout=45)
    except (TrialError, subprocess.TimeoutExpired):
        # The watchdog has not been armed. Remove only this new temporary
        # directory's known transfer files, and report any incomplete cleanup.
        names = " ".join(f"{quoted}/{name}" for name in TRANSFER)
        remote(base, f"rm -f {names} && rmdir {quoted}")
        raise
    pins = [receipt[key] for key in ("prerequisites_sha256", "manifest_sha256", "installer_sha256", "watchdog_sha256")]
    arguments = " ".join(shlex.quote(value) for value in (work, *pins, mode))
    trial = f"printf '%s  %s\\n' {shlex.quote(receipt['trial_sha256'])} {quoted}/trial-remote.sh | sha256sum -c - >/dev/null && /bin/sh {quoted}/trial-remote.sh {arguments}"
    failure = None
    try:
        result = remote(base, trial, timeout=110, check=False)
        if b"prerequisite_trial_install=verified" not in result.stdout:
            failure = "installer verification marker missing"
        elif mode in ("normal", "prepare") and result.returncode:
            detail = result.stderr.decode(errors="replace").strip()[-600:]
            failure = f"{mode} driver failed ({result.returncode}): {detail}"
        elif mode in ("prepare", "prepare-crash") and b"prerequisite_trial_runtime=prepared ssh_port=matched nginx_config=valid" not in result.stdout:
            failure = "runtime preparation verification marker missing"
        elif mode in ("crash", "prepare-crash") and (result.returncode == 0 or
                                  b"prerequisite_trial_driver_forced_crash=yes" not in result.stdout):
            failure = "forced crash was not observed"
    except subprocess.TimeoutExpired:
        failure = "trial SSH command timed out"
    deadline = time.monotonic() + 75
    while time.monotonic() < deadline:
        done = remote(base, f"if [ -f {quoted}/done ]; then cat {quoted}/done; else echo pending; fi").stdout.decode().strip()
        if done != "pending":
            break
        time.sleep(2)
    if done != "prerequisites=removed factory_nginx=running":
        raise TrialError(f"watchdog cleanup unconfirmed in {work}: {done}")
    watchdog = remote(base, f"ubus -S call service list {shlex.quote(WATCH_QUERY)} | jq -c .").stdout.decode().strip()
    if watchdog != "{}":
        remote(base, f"ubus -S call service delete {shlex.quote(WATCH_QUERY)} >/dev/null")
    after = snapshot(base)
    check_restored(before, after)
    authenticated_admin(password_file)
    names = " ".join(f"{quoted}/{name}" for name in (*TRANSFER, "armed", "ready", "done", "cleanup-now"))
    remote(base, f"rm -f {names} && rmdir {quoted}")
    elapsed_ms = int((time.monotonic() - start) * 1000)
    if elapsed_ms > 120000:
        raise TrialError(f"trial exceeded 120-second deadline after restoration: {elapsed_ms} ms")
    if failure:
        raise TrialError(f"{failure}; watchdog restored factory state and removed {work}")
    return {"result": "restored", "mode": mode, "elapsed_ms": elapsed_ms,
            "work_removed": True, "factory_nginx": True, "dns": True, "routing": True,
            "admin": True, "config_hashes": True, "watchdog_removed": True}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--receipt-sha256", required=True)
    parser.add_argument("--stage", type=Path, default=STAGE)
    parser.add_argument("--password-file", type=Path)
    parser.add_argument("--trial", choices=("normal", "crash", "prepare", "prepare-crash"))
    parser.add_argument("--record", type=Path)
    args = parser.parse_args()
    receipt = checked_stage(args.stage, args.receipt_sha256)
    base = command_base()
    before = snapshot(base)
    if args.trial is not None and args.password_file is None:
        raise TrialError("bounded trial requires a private test password file for admin readback")
    if args.password_file is not None:
        authenticated_admin(args.password_file)
        after_admin = snapshot(base)
        check_restored(before, after_admin)
        before = after_admin
    if args.trial is None:
        print(json.dumps({"result": "preflight", "receipt_sha256": args.receipt_sha256,
                          "factory_nginx": True, "luci_closed": True,
                          "authenticated_admin": args.password_file is not None,
                          "overlay_free_kib": int(before["overlay_free_kib"]),
                          "mem_available_kib": int(before["mem_available_kib"])}))
    else:
        record_path = args.record or ROOT / f"target/web-boot-prereq-{args.trial}-health.json"
        if record_path.exists() or record_path.is_symlink():
            raise TrialError("health record path already exists")
        outcome = run_trial(base, args.stage, receipt, args.trial, before, args.password_file)
        record = {"result": "restored", "deadline_ms": 120000,
                  "elapsed_ms": outcome["elapsed_ms"], "mode": args.trial,
                  "receipt_sha256": args.receipt_sha256,
                  "checks": {name: True for name in
                             ("identity", "admin", "dns", "routing", "config", "readback",
                              "resources", "cleanup", "original_state")}}
        recovery.validate(record)
        fd = os.open(record_path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
        with os.fdopen(fd, "w") as stream:
            json.dump(record, stream, sort_keys=True, indent=2)
            stream.write("\n")
        print(json.dumps({**outcome, "health_record": str(record_path)}))


if __name__ == "__main__":
    try:
        main()
    except (TrialError, subprocess.CalledProcessError, subprocess.TimeoutExpired) as error:
        print(f"web boot prerequisite trial: {error}", file=sys.stderr)
        sys.exit(1)
