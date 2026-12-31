"""Offline checks for repository contents. Never print a matching secret."""
from pathlib import Path
import hashlib
import json
import re
import subprocess

PROHIBITED = {
    ".bin", ".img", ".squashfs", ".pcap", ".pcapng", ".pem", ".key", ".p12",
    ".pfx", ".der", ".crt", ".ovpn", ".profraw", ".log", ".dump", ".sqlite",
    ".tar", ".zip", ".gz", ".tgz", ".xz", ".zst", ".7z", ".bak", ".core",
}
SECRET = re.compile(
    r"-----BEGIN (?:[A-Z0-9 ]+ )?PRIVATE KEY-----|"
    r"(?:ssh-(?:rsa|ed25519)|ecdsa-sha2-\S+)\s+AAAA|"
    r"(?:AKIA|ASIA)[A-Z0-9]{16}|gh[porsu]_[\w]{20,}|github_pat_[\w]{20,}|"
    r"sk-(?:proj-)?[\w-]{24,}|xox[baprs]-[\w-]{12,}|"
    r"eyJ[\w-]{10,}\.eyJ[\w-]+\.[\w-]+|"
    r"\$(?:1|5|6|2[aby])\$[./\w]{4,}\$[./\w]{16,}|"
    r"(?i:^\s*(?:export\s+)?(?:\w+_)?(?:password|passphrase|psk|secret|api_key|token)\s*[:=]\s*[a-z0-9+/_-]{6,}\s*$)|"
    r"(?i:bearer\s+[\w.-]{12,}|://[^\s/:]+:[^\s/@]+@|"
    r'''\b(?:passw(?:or)?d|passphrase|secret|(?:access|auth)[_-]?token|api[_-]?key|client[_-]?secret|psk|token)["']?\s*[:=]\s*["'][^"'$\s]{4,}["'])'''
)
DEVICE = re.compile(
    r'''(?i)\b(?:serial_number|device_mac|bssid|private_key|wifi_key|wireless_password)["']?\s*[:=]\s*["'][^"'$\s]{5,}["']'''
    r"|^\s*(?:bus_window=|ready_work=|traffic=\w+ tcp_tx=|root@[^ ]+:~# )"
)
MAC = re.compile(r"(?i)\b(?:[0-9a-f]{2}:){5}[0-9a-f]{2}\b")


def inspect(path, data):
    if re.search(rb"(?m)^\s*config (?:interface|wifi-iface|wifi-device|dhcp|system)\s+['\"]", data):
        raise ValueError(f"{path}: possible router configuration export")
    if (path.parts[0] in {"target", "bin", ".tools"} or ".ssh" in path.parts
            or path.name.lower() in {"router-backup", "sysupgrade.conf"}
            or path.suffix.lower() in PROHIBITED or path.name.lower().startswith(".env")
            or path.name in {"id_rsa", "id_ed25519", "shadow", "authorized_keys", "known_hosts"}
            or (path.parts[0] == "benchmarks" and path.suffix.lower() in {".json", ".jsonl"})
            or len(data) > 2**20 or b"\0" in data or data.startswith(b"version https://git-lfs.github.com/")):
        raise ValueError(f"{path}: binary, local artifact or prohibited file")
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError:
        raise ValueError(f"{path}: source must be UTF-8 text") from None
    for number, line in enumerate(text.splitlines(), 1):
        if SECRET.search(line):
            raise ValueError(f"{path}:{number}: possible credential")
        if DEVICE.search(line) or any(not mac.lower().startswith(("02:", "00:00:00:", "ff:ff:ff:"))
                                      for mac in MAC.findall(line)):
            raise ValueError(f"{path}:{number}: possible device record")
    return text


PAGES_WORKFLOW = Path(".github/workflows/pages.yml")


def check_pages(text):
    # Only the reviewed HTML mirror may use the organization site's deploy key.
    if hashlib.sha256(text.encode()).hexdigest() != "237a412d2f1ce8a1a317e1b1adf1bc9aa6a83dd6d1fc3e32d5703b398dce83d9":
        raise ValueError("Unexpected Pages workflow change")


def check_location(path):
    if path.parts[0] == "targets" and path.parts[1:2] != ("gl-mt3000",):
        raise ValueError(f"{path}: unsupported hardware target")
    if path.parts[:2] == (".github", "workflows") and path not in (Path(".github/workflows/userspace.yml"), PAGES_WORKFLOW):
        raise ValueError(f"{path}: unexpected workflow")


def check_sources(paths):
    for path in sorted(paths):
        check_location(path)
        if path.is_symlink() or path.stat().st_size > 2**20:
            raise ValueError(f"{path}: link or oversized file")
        text = inspect(path, path.read_bytes())
        if path.suffix == ".sh" or path.parts[0] == ".githooks":
            shell = "bash" if "bash" in text.split("\n", 1)[0] else "sh"
            subprocess.run([shell, "-n", path], check=True)
        if path.suffix == ".py":
            compile(text, str(path), "exec")
        if path.suffix == ".json":
            json.loads(text)
        if path.suffix == ".jsonl":
            for row in text.splitlines():
                event = json.loads(row)
                if event.get("source") != "fixture" or not event.get("device_id", "").startswith("synthetic-"):
                    raise ValueError(f"{path}: only synthetic event fixtures may be tracked")
        if path == PAGES_WORKFLOW:
            check_pages(text)
        elif path.parts[:2] == (".github", "workflows"):
            if (path.name != "userspace.yml" or "\n  contents: read\n" not in text
                    or "persist-credentials: false" not in text or "- run: make verify-clean" not in text
                    or re.search(r"(?im):\s*write\b|write-all|\b(?:publish|deploy)\b|git push|gh release", text)):
                raise ValueError(f"{path}: unexpected CI permissions, job or publication step")
        if path.name in {"worker_message.rs", "broker_operation.rs"}:
            check_protocol(path, text)
    for hook in ("pre-commit", "pre-merge-commit", "commit-msg"):
        path = Path(".githooks") / hook
        if path not in paths or not path.stat().st_mode & 0o111:
            raise ValueError(f"Missing executable hook: {path}")
    if Path(".github/workflows/userspace.yml") not in paths:
        raise ValueError("Missing clean verification workflow")
    print(f"Checked {len(paths)} source files for local artifacts and credentials")


def check_protocol(path, text):
    # Keep worker encoding separate from privileged validation and dispatch.
    denied = (r"\b(?:broker_operation|privileged|parent_call|forward|call_operation|mediated_proxy)\b"
              if path.name == "worker_message.rs" else r"\b(?:worker_message|Message::|edge_route_bytes)\b")
    if re.search(denied, text):
        raise ValueError(f"{path}: worker and privileged protocol implementations must stay independent")
