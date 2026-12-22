"""Build and check an offline GL-MT3000 web containment staging bundle.

This does not install a service or authorize device operation.
"""

import hashlib
import io
import json
from pathlib import Path
import sys
import tarfile
import tempfile


ROOT = Path(__file__).resolve().parent.parent
OUTPUT = ROOT / "target" / "web-boot-bundle.tar"
FILES = {
    "launcher": "target/cgi-launch",
    "boot-verify": "target/aarch64-unknown-linux-musl/release/cannotlah-web-boot-verify",
    "boot-prepare": "target/aarch64-unknown-linux-musl/release/cannotlah-web-boot-prepare",
    "boot-runner": "target/aarch64-unknown-linux-musl/release/cannotlah-web-boot-runner",
    "boot-supervisor": "target/aarch64-unknown-linux-musl/release/cannotlah-web-boot-supervisor",
    "broker": "target/aarch64-unknown-linux-musl/release/cannotlah-ubus-broker",
    "worker-filter.so": "target/libcannotlah_worker_filter.so",
    "fcgi-gate": "target/aarch64-unknown-linux-musl/release/cannotlah-fcgi-gate",
    "firmware-stage": "target/aarch64-unknown-linux-musl/release/cannotlah-firmware-stage",
    "online-metadata": "target/aarch64-unknown-linux-musl/release/cannotlah-firmware-metadata-trial",
    "edgerouter-status": "target/aarch64-unknown-linux-musl/release/cannotlah-edgerouter-status-trial",
    "metadata-filter.so": "target/metadata-filter.so",
    "logread-filter.so": "target/libcannotlah_logread_filter.so",
    "ws-limited.lua": "targets/gl-mt3000/ws-limited.lua",
    "download-limited.lua": "targets/gl-mt3000/download-limited.lua",
    "upload-limited.lua": "targets/gl-mt3000/upload-limited.lua",
    "firmware-check.sh": "targets/gl-mt3000/firmware-verify-remote.sh",
    "luci-override.lua": "targets/gl-mt3000/luci-override.lua",
    "local-access-override.lua": "targets/gl-mt3000/local-access-override.lua",
    "system-override.lua": "targets/gl-mt3000/system-override.lua",
    "logread-override.lua": "targets/gl-mt3000/logread-override.lua",
    "nginx-listen.conf": "targets/gl-mt3000/nginx-listen.conf",
    "worker-init.lua.in": "targets/gl-mt3000/worker-init.lua.in",
    "nginx-boot.conf.in": "targets/gl-mt3000/nginx-boot.conf.in",
    "ui-override.lua": "targets/gl-mt3000/ui-override.lua",
    "dns-override.lua": "targets/gl-mt3000/dns-override.lua",
    "edgerouter-override.lua": "targets/gl-mt3000/edgerouter-override.lua",
    "upgrade-base.lua": "targets/gl-mt3000/upgrade-base.lua",
    "upgrade-online.lua": "targets/gl-mt3000/upgrade-online.lua",
    "oui-utils.lua.in": "targets/gl-mt3000/oui-utils.lua.in",
    "oui-iwinfo.lua": "targets/gl-mt3000/oui-iwinfo.lua",
}


def sha(data):
    return hashlib.sha256(data).hexdigest()


def mode(name):
    return 0o644 if name.endswith((".so", ".lua", ".conf", ".lua.in", ".conf.in")) else 0o700


def check_elf(name, data):
    if name.endswith((".lua", ".sh", ".conf", ".lua.in", ".conf.in")):
        return
    if len(data) < 20 or data[:4] != b"\x7fELF" or data[18:20] != b"\xb7\0":
        raise ValueError(f"{name}: expected AArch64 ELF")


def read_source(root, name, source):
    path = root / source
    if path.is_symlink() or not path.is_file():
        raise ValueError(f"{name}: missing or symlink source")
    data = path.read_bytes()
    if not data:
        raise ValueError(f"{name}: empty source")
    check_elf(name, data)
    return data


def payloads(root, sources=FILES):
    result = {}
    for name, source in sorted(sources.items()):
        result[name] = read_source(root, name, source)
    return result


def make_manifest(data):
    return {
        "format": 1,
        "model": "GL-MT3000",
        "scope": "offline staging only; no boot or device verification",
        "files": {name: {"sha256": sha(blob), "size": len(blob), "mode": mode(name)}
                  for name, blob in sorted(data.items())},
    }


def add(archive, name, data, file_mode):
    info = tarfile.TarInfo(name)
    info.size = len(data)
    info.mode = file_mode
    info.uid = info.gid = 0
    info.uname = info.gname = "root"
    info.mtime = 0
    archive.addfile(info, io.BytesIO(data))


def build(root=ROOT, output=OUTPUT, sources=FILES):
    data = payloads(root, sources)
    manifest = json.dumps(make_manifest(data), sort_keys=True, separators=(",", ":")).encode() + b"\n"
    output.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.NamedTemporaryFile(dir=output.parent, prefix=".web-boot-", delete=False) as temp:
        temp_path = Path(temp.name)
    try:
        with tarfile.open(temp_path, "w") as archive:
            for name, blob in sorted(data.items()):
                add(archive, name, blob, mode(name))
            add(archive, "manifest.json", manifest, 0o644)
        verify(temp_path, expected=set(sources))
        temp_path.replace(output)
    finally:
        temp_path.unlink(missing_ok=True)
    return output


def verify_bytes(blob, expected=None):
    if not blob or len(blob) > 64 * 1024 * 1024:
        raise ValueError("bundle empty or too large")
    with tarfile.open(fileobj=io.BytesIO(blob), mode="r:") as archive:
        entries = archive.getmembers()
        names = [entry.name for entry in entries]
        if len(names) != len(set(names)) or any("/" in name or name.startswith(".") for name in names):
            raise ValueError("duplicate or unsafe archive entry")
        if set(names) != set(FILES if expected is None else expected) | {"manifest.json"}:
            raise ValueError("missing or extra archive entry")
        if any(not entry.isfile() or entry.uid != 0 or entry.gid != 0 or entry.mtime != 0
               for entry in entries):
            raise ValueError("unsafe archive metadata")
        raw = archive.extractfile("manifest.json").read()
        manifest = json.loads(raw)
        if manifest.get("format") != 1 or manifest.get("model") != "GL-MT3000":
            raise ValueError("unexpected bundle target")
        data = {}
        for entry in entries:
            if entry.name == "manifest.json":
                if entry.mode != 0o644:
                    raise ValueError("manifest mode")
                continue
            blob = archive.extractfile(entry).read()
            check_elf(entry.name, blob)
            data[entry.name] = blob
            if entry.mode != mode(entry.name):
                raise ValueError(f"{entry.name}: mode")
        if manifest != make_manifest(data):
            raise ValueError("bundle manifest mismatch")
    return manifest


def verify(path=OUTPUT, expected=None):
    if path.is_symlink() or not path.is_file():
        raise ValueError("bundle missing or symlink")
    return verify_bytes(path.read_bytes(), expected)


if __name__ == "__main__":
    try:
        if sys.argv[1:] == ["build"]:
            print(build())
        elif sys.argv[1:] == ["verify"]:
            print(sha(OUTPUT.read_bytes()), verify()["scope"])
        else:
            raise ValueError("usage: web_boot_bundle.py build|verify")
    except (ValueError, OSError, tarfile.TarError) as error:
        sys.exit(str(error))
