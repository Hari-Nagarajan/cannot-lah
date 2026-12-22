"""Produce a reviewable GL-MT3000 rootfs payload without touching a router.

The caller supplies an independently reviewed SHA-256 of the offline bundle
and the exact factory nginx init file. This tool does not authorize installation.
"""

import argparse
import hashlib
import io
import json
from pathlib import Path
import shutil
import stat
import tarfile

if __package__:
    from . import web_boot_bundle
else:
    import web_boot_bundle


ROOT = Path(__file__).resolve().parent.parent
INIT_TEMPLATE = ROOT / "targets/gl-mt3000/nginx-procd.init.in"
ROLLBACK_SCRIPT = ROOT / "targets/gl-mt3000/web-boot-rollback.sh"
INSTALL_SCRIPT = ROOT / "targets/gl-mt3000/web-boot-prerequisites.sh"
REMOVE_SCRIPT = ROOT / "targets/gl-mt3000/web-boot-prerequisites-remove.sh"
WATCHDOG_SCRIPT = ROOT / "targets/gl-mt3000/web-boot-prerequisites-watchdog.sh"
TRIAL_SCRIPT = ROOT / "targets/gl-mt3000/web-boot-prerequisites-trial-remote.sh"
FACTORY_INIT_SHA256 = "4b002d05d2f2c31e56ae29057e7b7d96a916398399c179c906ae9aecbfdc2340"
INSTALL = "usr/lib/cannotlah/web-boot-v1"
FACTORY = "usr/lib/cannotlah/factory-nginx.init"
INIT = "etc/init.d/nginx"
ROLLBACK = "usr/lib/cannotlah/rollback-nginx.sh"


def sha(data):
    return hashlib.sha256(data).hexdigest()


def require_digest(value):
    if len(value) != 64 or any(character not in "0123456789abcdef" for character in value):
        raise ValueError("expected a lowercase 64-character SHA-256 digest")


def pinned_file(path, expected, limit):
    require_digest(expected)
    metadata = path.lstat()
    if not stat.S_ISREG(metadata.st_mode) or metadata.st_size == 0 or metadata.st_size > limit:
        raise ValueError(f"unsafe pinned input: {path}")
    data = path.read_bytes()
    if len(data) != metadata.st_size or sha(data) != expected:
        raise ValueError(f"pinned input changed: {path}")
    return data


def render_init(manifest_sha, verifier_sha):
    for digest in (manifest_sha, verifier_sha):
        require_digest(digest)
    source = INIT_TEMPLATE.read_text()
    replacements = {
        "__CANNOTLAH_MANIFEST_SHA256__": manifest_sha,
        "__CANNOTLAH_VERIFIER_SHA256__": verifier_sha,
    }
    for marker, digest in replacements.items():
        if source.count(marker) != 1:
            raise ValueError(f"invalid init template marker: {marker}")
        source = source.replace(marker, digest)
    if "__CANNOTLAH_" in source:
        raise ValueError("unresolved init marker")
    return source.encode()


def add_file(archive, name, data, mode):
    info = tarfile.TarInfo(name)
    info.size = len(data)
    info.mode = mode
    info.uid = info.gid = info.mtime = 0
    info.uname = info.gname = "root"
    archive.addfile(info, io.BytesIO(data))


def add_directory(archive, name):
    info = tarfile.TarInfo(name + "/")
    info.type = tarfile.DIRTYPE
    info.mode = 0o755
    info.uid = info.gid = info.mtime = 0
    info.uname = info.gname = "root"
    archive.addfile(info)


def stage(bundle, bundle_sha, factory_init, output, factory_sha=FACTORY_INIT_SHA256):
    bundle = Path(bundle)
    factory_init = Path(factory_init)
    output = Path(output)
    bundle_bytes = pinned_file(bundle, bundle_sha, 64 * 1024 * 1024)
    factory_bytes = pinned_file(factory_init, factory_sha, 64 * 1024)
    manifest = web_boot_bundle.verify_bytes(bundle_bytes)
    with tarfile.open(fileobj=io.BytesIO(bundle_bytes), mode="r:") as archive:
        manifest_bytes = archive.extractfile("manifest.json").read()
        install_files = {name: (archive.extractfile(name).read(), details["mode"])
                         for name, details in manifest["files"].items()}
    manifest_sha = sha(manifest_bytes)
    verifier_sha = sha(install_files["boot-verify"][0])
    init_bytes = render_init(manifest_sha, verifier_sha)
    files = {
        FACTORY: (factory_bytes, 0o755),
        ROLLBACK: (ROLLBACK_SCRIPT.read_bytes(), 0o700),
        f"{INSTALL}/manifest.json": (manifest_bytes, 0o644),
    }
    files.update({f"{INSTALL}/{name}": item for name, item in install_files.items()})
    # Existing system directories are never archive entries: extracting their
    # metadata could change live router permissions before the init is switched.
    directories = {"usr/lib/cannotlah", INSTALL}
    output.mkdir(parents=True, exist_ok=False)
    try:
        payload = output / "prerequisites.tar"
        with tarfile.open(payload, "w") as archive:
            for name in sorted(directories):
                add_directory(archive, name)
            for name, (data, mode) in sorted(files.items()):
                add_file(archive, name, data, mode)
        # The boot switch is a separate artifact. Extracting prerequisites
        # alone cannot overwrite the running nginx init script.
        (output / "nginx.init").write_bytes(init_bytes)
        (output / "nginx.init").chmod(0o600)
        install_bytes = INSTALL_SCRIPT.read_bytes()
        (output / "install-prerequisites.sh").write_bytes(install_bytes)
        (output / "install-prerequisites.sh").chmod(0o700)
        remove_bytes = REMOVE_SCRIPT.read_bytes()
        (output / "remove-prerequisites.sh").write_bytes(remove_bytes)
        (output / "remove-prerequisites.sh").chmod(0o700)
        watchdog_bytes = WATCHDOG_SCRIPT.read_bytes()
        (output / "watchdog.sh").write_bytes(watchdog_bytes)
        (output / "watchdog.sh").chmod(0o700)
        trial_bytes = TRIAL_SCRIPT.read_bytes()
        (output / "trial-remote.sh").write_bytes(trial_bytes)
        (output / "trial-remote.sh").chmod(0o700)
        receipt = {
            "scope": "offline staging only; not installed or device-verified",
            "model": "GL-MT3000",
            "bundle_sha256": bundle_sha,
            "factory_init_sha256": factory_sha,
            "manifest_sha256": manifest_sha,
            "verifier_sha256": verifier_sha,
            "prerequisites_sha256": sha(payload.read_bytes()),
            "switch_init_sha256": sha(init_bytes),
            "installer_sha256": sha(install_bytes),
            "remover_sha256": sha(remove_bytes),
            "watchdog_sha256": sha(watchdog_bytes),
            "trial_sha256": sha(trial_bytes),
            "switch_path": f"/{INIT}",
            "file_count": len(files),
        }
        (output / "receipt.json").write_text(json.dumps(receipt, sort_keys=True, indent=2) + "\n")
        return receipt
    except Exception:
        shutil.rmtree(output)
        raise


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bundle", type=Path, required=True)
    parser.add_argument("--bundle-sha256", required=True)
    parser.add_argument("--factory-init", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    print(json.dumps(stage(args.bundle, args.bundle_sha256, args.factory_init, args.output), sort_keys=True))


if __name__ == "__main__":
    main()
