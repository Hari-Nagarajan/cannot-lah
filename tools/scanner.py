"""Run the checksum-pinned Gitleaks binary with the built-in rules, offline."""
import hashlib
import os
from pathlib import Path
import platform
import re
import subprocess
import sys
import tarfile
import tempfile

VERSION = "8.24.3"
PINS = {
    "darwin_arm64": "b90f13bb8c90ab72083d9b0c842e39dafb82c0e5c3f872f407366b7a58909013",
    "darwin_x64": "41c44ae8ad1d6eef57d4526ad0fd67d8129eee9a856f55c2b3b9395fd3d9ec0f",
    "linux_arm64": "5f2edbe1f49f7b920f9e06e90759947d3c5dfc16f752fb93aaafc17e9d14cf07",
    "linux_x64": "9991e0b2903da4c8f6122b5c3186448b927a5da4deef1fe45271c3793f4ee29c",
}
SYSTEM = platform.system().lower() + "_" + {"x86_64": "x64", "aarch64": "arm64"}.get(
    platform.machine(), platform.machine())
ARCHIVE = Path(os.environ.get("CANNOTLAH_SCANNER", ".tools/gitleaks.tar.gz")).resolve()
# RFC 6455 example nonce and the pinned digest of the factory Lua file.
PUBLIC = (b"dGhlIHNhbXBsZSBub25jZQ==", b"58a1c81330bbb382a0f90b2690f562e2cc006a4a8ddf8f549a0ea72e50868de5")


def verified(data):
    if hashlib.sha256(data).hexdigest() != PINS[SYSTEM]:
        raise ValueError("Gitleaks archive checksum mismatch")


def install():
    url = f"https://github.com/gitleaks/gitleaks/releases/download/v{VERSION}/gitleaks_{VERSION}_{SYSTEM}.tar.gz"
    data = subprocess.check_output(["curl", "-fsSL", url])
    verified(data)
    ARCHIVE.parent.mkdir(exist_ok=True, parents=True)
    ARCHIVE.write_bytes(data)


def scan(data):
    import io
    archive = ARCHIVE.read_bytes()
    verified(archive)
    with tempfile.TemporaryDirectory() as folder:
        tool = Path(folder) / "gitleaks"
        with tarfile.open(fileobj=io.BytesIO(archive), mode="r:gz") as tar:
            tool.write_bytes(tar.extractfile("gitleaks").read())
        tool.chmod(0o700)
        for value in PUBLIC:
            data = data.replace(value, b"public")
        result = subprocess.run([tool, "stdin", "--redact=100", "--no-banner", "--ignore-gitleaks-allow",
                                 "--max-decode-depth=2"], cwd=folder, input=data,
                                env={"PATH": os.environ["PATH"], "HOME": folder},
                                capture_output=True)
        if result.returncode:
            raise ValueError(f"Gitleaks rejected input or failed (exit {result.returncode})")


def payload(data):
    if data.startswith((b"hsqs", b"sqsh", b"UBI#", b"HDR0", bytes.fromhex("d00dfeed"),
                        bytes.fromhex("27051956"), b"\x1f\x8b", b"PK\x03\x04")):
        raise ValueError("Unexpected image or archive signature")
    return b"\n".join(re.findall(rb"[ -~]{5,}", data)) if b"\0" in data else data


def artifacts(paths):
    parts = []
    for path in paths:
        if path.name.endswith((".tar", ".tar.gz")):
            with tarfile.open(path) as tar:
                for member in tar:
                    if not member.isfile():
                        raise ValueError("Unexpected archive member")
                    parts.append(payload(tar.extractfile(member).read()))
        else:
            parts.append(payload(path.read_bytes()))
    scan(b"\n".join(parts))


if __name__ == "__main__":
    if sys.argv[1:] == ["install"]:
        install()
    elif sys.argv[1] == "message":
        from source_checks import inspect
        data = Path(sys.argv[2]).read_bytes()
        inspect(Path("message.txt"), data)
        scan(data)
    else:
        artifacts(list(map(Path, sys.argv[1:])))
