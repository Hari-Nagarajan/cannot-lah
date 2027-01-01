"""Install the pinned factory upload guard on the verified lab router."""
import argparse
import io
from pathlib import Path
import secrets
import shlex
import subprocess
import tarfile
import tempfile

try:
    from . import factory_upload_guard, router_ssh
except ImportError:  # Direct execution of tools/test_repository.py.
    import factory_upload_guard
    import router_ssh

ROOT = Path(__file__).resolve().parents[1]
TARGET = ROOT / "targets/gl-mt3000"
REMOTE = "/usr/lib/cannotlah/factory-upload/manage.sh"
FILES = {"SHA256SUMS", "etc/nginx/conf.d/gl.conf",
         "etc/nginx/gl-conf.d/log_feedback.conf",
         *(f"usr/lib/lua/{name}" for name in factory_upload_guard.WRAPPERS)}


class DeviceError(Exception):
    pass


def ssh(command, data=None, timeout=30):
    result = subprocess.run(router_ssh.command_base(require_source=True) + [command],
                            input=data, capture_output=True, timeout=timeout)
    if result.returncode:
        detail = result.stdout.decode(errors="replace")[-300:].strip()
        raise DeviceError(f"router command failed ({result.returncode}): {detail}")
    return result.stdout.decode().strip()


def archive(bundle):
    paths = {path.relative_to(bundle).as_posix(): path for path in bundle.rglob("*")
             if path.is_file() or path.is_symlink()}
    if set(paths) != FILES or any(path.is_symlink() for path in paths.values()):
        raise DeviceError("staged bundle contains missing, extra or linked files")
    files = {name: path.read_bytes() for name, path in paths.items()}
    files["manage.sh"] = (TARGET / "factory-upload-device.sh").read_bytes()
    files["guard.init"] = (TARGET / "factory-upload-recovery.init").read_bytes()
    out = io.BytesIO()
    with tarfile.open(fileobj=out, mode="w") as tar:
        for name, data in sorted(files.items()):
            info = tarfile.TarInfo(name)
            info.size = len(data)
            info.mode = 0o600
            tar.addfile(info, io.BytesIO(data))
    return out.getvalue()


PROBE = b"""set -eu
root=/usr/lib/cannotlah/factory-upload
test "$(cat "$root/state")" = pending
echo state=pending
test "$(sha256sum /etc/nginx/conf.d/gl.conf | cut -d' ' -f1)" = "$(cat "$root/guarded-gl.sha256")"
test "$(sha256sum /etc/nginx/gl-conf.d/log_feedback.conf | cut -d' ' -f1)" = "$(cat "$root/guarded-feedback.sha256")"
test ! -e /tmp/firmware.img
test ! -e /tmp/upgrade_cellular/firmware.zip
test ! -e /tmp/log_feedback/img/cannotlah-device-probe.png
test -z "$(find /tmp/log_feedback/img -type f -print | head -n 1)"
ready=0
while test "$ready" -lt 10; do
    current=$(curl --noproxy '*' -sS -o /dev/null -w '%{http_code}' -F path=/tmp/firmware.img -F size=1 http://127.0.0.1/upload)
    echo "upload_route_status=$current"
    test "$current" = 401 && break
    ready=$((ready + 1))
    sleep 1
done
test "$current" = 401
cleanup() { rm -f /tmp/firmware.img /tmp/log_feedback/img/cannotlah-device-probe.png; }
trap cleanup EXIT
printf 'cannotlah-device-probe\\n' > /tmp/firmware.img
fixed=$(curl --noproxy '*' -sS -o /dev/null -w '%{http_code}' -F path=/tmp/firmware.img -F size=1 http://127.0.0.1/upload)
echo "upload_status=$fixed"
test "$fixed" = 401
test "$(cat /tmp/firmware.img)" = cannotlah-device-probe
printf 'cannotlah-device-probe\\n' > /tmp/log_feedback/img/cannotlah-device-probe.png
feedback=$(curl --noproxy '*' -sS -o /dev/null -w '%{http_code}' -F path=/tmp/log_feedback/img/cannotlah-device-probe.png -F size=1 http://127.0.0.1/logfeedback)
echo "feedback_status=$feedback"
test "$feedback" = 401
test "$(cat /tmp/log_feedback/img/cannotlah-device-probe.png)" = cannotlah-device-probe
lua -e "package.path='/usr/lib/lua/?.lua;'..package.path; local g=require('factory-upload-guard'); assert(not g.allowed_path('/tmp/wg_upload/../foreign.conf',false)); assert(not g.allowed_path('/tmp/firmware.img'..string.char(0)..'wg_upload.conf',false))"
echo 'upload=401 preserved feedback=401 preserved traversal=rejected nul=rejected'
"""


def install():
    with tempfile.TemporaryDirectory(prefix="cannotlah-factory-upload.") as directory:
        bundle = Path(directory) / "bundle"
        factory_upload_guard.render(ROOT / "target/firmware-explore/mnt/rootfs", bundle)
        stage = f"/tmp/cannotlah-factory-upload.{secrets.token_hex(8)}"
        quoted = shlex.quote(stage)
        ssh(f"mkdir -m 700 {quoted} && tar -xf - -C {quoted}", archive(bundle))
        try:
            print(ssh(f"/bin/sh {quoted}/manage.sh install {quoted}", timeout=45), flush=True)
            print(ssh("/bin/sh -s", PROBE, timeout=30), flush=True)
            print(ssh(f"/bin/sh {REMOTE} commit"), flush=True)
            if ssh(f"/bin/sh {REMOTE} status") != "committed":
                raise DeviceError("commit state was not confirmed")
        except (DeviceError, OSError, subprocess.TimeoutExpired):
            try:
                print(ssh(f"/bin/sh {REMOTE} rollback", timeout=45), flush=True)
            except (DeviceError, OSError, subprocess.TimeoutExpired):
                print("Rollback unconfirmed; the router's pending guard expires after 240 seconds.", flush=True)
            raise
        finally:
            try:
                ssh(f"rm -rf {quoted}")
            except (DeviceError, OSError, subprocess.TimeoutExpired):
                print("Temporary staging cleanup remains to be checked.", flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=("install", "status", "rollback"))
    action = parser.parse_args().action
    if action == "install":
        install()
    elif action == "status":
        print(ssh(f"/bin/sh {REMOTE} status"))
    else:
        print(ssh(f"/bin/sh {REMOTE} {action}"))


if __name__ == "__main__":
    try:
        main()
    except (DeviceError, ValueError, OSError, subprocess.TimeoutExpired) as error:
        raise SystemExit(str(error))
