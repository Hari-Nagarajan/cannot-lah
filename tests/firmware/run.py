"""Differential GL-MT3000 nginx tests in fresh, networkless ARM64 guests."""
from collections import Counter
import csv
import gzip
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import tarfile
import tempfile
import zlib

from operations import outcome, validate_operations

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
CACHE = ROOT / "target/vm"
FIRMWARE = "320902010e976ce82843b121569913c4b1b2727df3a6ffbd0b2390a828c1e750"
NETBOOT = "https://dl-cdn.alpinelinux.org/alpine/v3.22/releases/aarch64/netboot/"
PINS = {
    "vmlinuz-virt": "ebf299aa6829b15166008db24b076ac0a8b3e778c72ed66be488742aaf05d741",
    "initramfs-virt": "0f7da92ca19e6b87b8f0a250e3ce84cc8335c16b2369b18d96f68cc486d638b8",
}
IDENTITY = {"baseline": "0 0 0", "candidate": "60001 1 2"}


def verify(path, digest):
    if hashlib.sha256(path.read_bytes()).hexdigest() != digest:
        raise ValueError(f"Unexpected SHA-256 for {path}. Expected {digest}")


def prepare(work):
    firmware = Path(os.environ.get("FIRMWARE", ROOT / "target/firmware-mt3000-op24-beta1.bin"))
    verify(firmware, FIRMWARE)
    for name, pin in PINS.items():
        dest = CACHE / name
        if not dest.exists():
            tmp = work / name
            subprocess.run(["curl", "-fsSL", "--max-time", "90", NETBOOT + name,
                            "-o", tmp], check=True)
            verify(tmp, pin)
            tmp.replace(dest)
        verify(dest, pin)

    # The pinned Alpine EFI zboot wrapper carries a gzip-compressed ARM64 Image.
    kernel = (CACHE / "vmlinuz-virt").read_bytes()
    offset = int.from_bytes(kernel[8:12], "little")
    (work / "Image").write_bytes(zlib.decompress(kernel[offset:], 31))
    with tarfile.open(firmware) as archive, (work / "root.img").open("wb") as out:
        shutil.copyfileobj(archive.extractfile("sysupgrade-glinet_gl-mt3000/root"), out)
        # Loop devices must expose the last full 4 KiB block.
        out.write(bytes(-out.tell() % 4096))
    release = ROOT / "target/aarch64-unknown-linux-musl/release"
    shutil.copy(release / "examples/firmware_panel", work / "panel")
    shutil.copy(release / "cannotlah-ubus-broker", work / "broker")
    # Use the actual trial's Lua adapters so a production change is exercised.
    trial = (ROOT / "targets/gl-mt3000/web-path-remote.sh").read_text()
    shutil.copy(release / "cannotlah-fcgi-gate", work / "gate")
    shutil.copy(release / "cannotlah-web-boot-supervisor", work / "network-policy")
    shutil.copy(CACHE / "glc", work)
    policy = trial.split("""cat > "$work/policy.json" <<'JSON'\n""", 1)[1].split("\nJSON\n", 1)[0]
    (work / "policy.json").write_text(policy + "\n")
    (work / "upgrade.lua").write_text(
        (ROOT / "targets/gl-mt3000/upgrade-base.lua").read_text() + "return module\n")
    for obj in ("ui", "dns", "edgerouter", "luci", "local-access"):
        shutil.copy(ROOT / f"targets/gl-mt3000/{obj}-override.lua", work / f"{obj}.lua")
    shutil.copy(ROOT / "targets/gl-mt3000/nginx-listen.conf", work / "nginx-listen.conf")
    shutil.copy(HERE / "seed", work)
    shutil.copy(HERE / "setup-panel", work)
    shutil.copy(HERE / "dispatch.lua", work)
    shutil.copy(ROOT / "tests/rpc_guard.lua", work)
    for name in ("panel-shadow", "shadow-schema", "shadow-reads", "shadow-edit", "rpc-guard", "board-read"):
        shutil.copy(ROOT / f"targets/gl-mt3000/{name}.lua", work)

    shutil.copy(HERE / "test-init", work)
    shutil.copy(HERE / "upload-probe", work)
    shutil.copy(ROOT / "targets/gl-mt3000/upload-limited.lua", work)
    for name in ("factory-upload-guard.lua", "factory-upload.lua", "factory-logfeedback.lua"):
        shutil.copy(ROOT / "targets/gl-mt3000" / name, work)
    shutil.copy(HERE / "factory_upload_guard.lua", work)
    shutil.copy(CACHE / "filter.so", work)


def canonical(value):
    return json.dumps(value, sort_keys=True, allow_nan=False)


WRITES = ["ui.set_lang", "dns.set_config", "edgerouter.set_config"]


def validate(mode, output, expected, handlers):
    lines = iter(output.splitlines())

    def require(wanted):
        actual = next(lines, "")
        if actual != wanted:
            raise ValueError(f"{mode}: expected {wanted}, got {actual[:100]}. "
                             f"See target/vm/{mode}.log")

    identity = IDENTITY[mode]
    require("WORKER " + identity)
    require("ASSETS 370")
    require("AUTH login")
    for name, kind in handlers.items():
        require(f"ROUTE {name} {kind}")
    results = {}
    for name, value in expected.items():
        line = next(lines, "")
        prefix = f"READ {name} "
        if not line.startswith(prefix):
            raise ValueError(f"{mode}: expected {name}, got {line[:100]}")
        results[name] = json.loads(line[len(prefix):])
        if canonical(results[name]) != canonical(value):
            raise ValueError(f"{mode} changed {name}. See target/vm/{mode}.log")
    for name in WRITES:
        require("WRITE " + name)
    require("AUTH logout")
    if mode == "candidate":
        require("RESTART confined_worker=60001,1,2 panel=passed luci_cgi=403 protected_files=unchanged")
    require("END " + identity)
    if next(lines, None) is not None:
        raise ValueError("unexpected trailing guest output")
    return results


def validate_upload(mode, output):
    identity = IDENTITY.get(mode, "0 0 0")
    expected = [f"WORKER {identity}"]
    if mode == "guarded":
        expected.append("UPLOAD_GUARD paths=accepted_and_rejected")
    expected += (["UPLOAD fixed status=403 file=removed",
                  "UPLOAD nul_prefix status=413 file=removed",
                  "UPLOAD feedback status=200 file=removed"] if mode == "baseline" else
                 ["UPLOAD fixed status=401 file=present",
                  "UPLOAD nul_prefix status=401 file=present",
                  "UPLOAD feedback status=401 file=present"] if mode == "guarded" else
                 ["UPLOAD fixed status=403 file=present",
                  "UPLOAD nul_prefix status=403 file=present",
                  "UPLOAD feedback status=403 file=present"])
    if mode != "candidate":
        expected += [f"AUTH_UPLOAD {label} status=200 bytes={len('cannotlah-disposable-') + len(label) + 1}"
                     for label in ("cellular", "openvpn", "wireguard", "firmware")]
    if mode == "guarded":
        expected += ["REJECT_PATH nul_prefix status=403 file=present",
                     "REJECT_PATH traversal status=403 file=present",
                     "REJECT_HEADER ambiguous status=403 file=present"]
    if mode != "candidate":
        expected.append("AUTH_FEEDBACK status=500 vm_model=missing")
    expected.append(f"END {identity}")
    actual = output.replace("\r", "").splitlines()
    if actual != expected:
        raise ValueError(f"{mode} upload result changed: {actual[-8:]!r}")
    return actual[1:-1]


def boot(work, profile, mode, expected, handlers, snapshots=None):
    (work / "profile").write_text(profile + "\n")
    (work / "mode").write_text(mode + "\n")
    cases = expected
    if snapshots is not None:
        cases = [json.dumps(item) for item in expected.items()]
    (work / "cases").write_text("\n".join(cases) + "\n")
    with (work / "guest.cpio").open("wb") as out:
        with gzip.open(CACHE / "initramfs-virt") as base:
            shutil.copyfileobj(base, out)
        subprocess.run(["cpio", "-o", "-H", "newc", "--quiet"], cwd=work, check=True,
                       input=b"root.img\nseed\ngate\nnetwork-policy\nglc\npolicy.json\npanel-shadow.lua\nshadow-schema.lua\nshadow-reads.lua\nshadow-edit.lua\nrpc-guard.lua\nboard-read.lua\nrpc_guard.lua\ndispatch.lua\nui.lua\ndns.lua\nedgerouter.lua\nluci.lua\nlocal-access.lua\nupgrade.lua\nnginx-listen.conf\nsetup-panel\npanel\nbroker\ninventory\ntest-init\nupload-probe\nupload-limited.lua\nfactory-upload-guard.lua\nfactory-upload.lua\nfactory-logfeedback.lua\nfactory_upload_guard.lua\nfilter.so\nmode\nprofile\ncases\n", stdout=out)
    tag = f"operations-{mode}" if snapshots is not None else f"upload-{mode}" if profile == "upload" else mode
    log = CACHE / f"{tag}.log"
    with log.open("wb") as console:
        subprocess.run([CACHE / "boot"], cwd=work, stdout=console, timeout=90, check=True)
    if profile == "upload":
        return validate_upload(mode, log.read_text())
    if snapshots is not None:
        return validate_operations(mode, log.read_text(), IDENTITY[mode], expected, snapshots)
    return validate(mode, log.read_text(), expected, handlers)


def require_parity(missing, differences=()):
    if missing or differences:
        raise SystemExit(f"Deployment parity unverified. {len(missing)} dispatch-only methods. "
                         f"{len(differences)} operation differences." + (f" {', '.join(differences)}" if differences else ""))


def verification_map(coverage=HERE / "coverage.csv"):
    expected = json.loads((HERE / "expected.json").read_text())
    with coverage.open() as source:
        rows = list(csv.DictReader(source))
    handlers = {row["pair"]: row["handler"] for row in rows}
    if len(rows) != len(handlers):
        raise ValueError("Duplicate coverage rows")
    operations = json.loads((HERE / "operations.json").read_text())
    snapshots = json.loads((HERE / "operation-results.json").read_text())
    if (list(operations) != list(snapshots) or not operations.keys() <= handlers.keys()
            or operations.keys() & (expected.keys() | set(WRITES))):
        raise ValueError("Operations must be distinct inventory pairs in fixture order")
    if any(canonical(pair["candidate"]) != canonical(pair["baseline"]) for pair in snapshots.values()):
        raise ValueError("Every operation must match the factory observation")
    if not {"network.get_available_address_list", "zerotier.get_status"} <= expected.keys():
        raise ValueError("Missing address or service regression case")
    outcomes = {key: outcome(pair["baseline"], pair["candidate"])
                for key, pair in snapshots.items()}
    differences = [k for k, v in outcomes.items() if v not in ("read matched", "write/readback")]
    for row in rows:
        name = row["pair"]
        status = (outcomes[name] if name in outcomes else
                  "write/readback" if name in WRITES else
                  "read matched" if name in expected else "dispatch only")
        if row["local_result"] != status or not row["remaining_check"]:
            raise ValueError(f"Stale coverage for {name}")
    # Pin the ordered factory UI object.method pairs independently of coverage results.
    inventory = list(handlers)
    fingerprint = hashlib.sha256("\n".join(inventory).encode()).hexdigest()
    if len(inventory) != 320 or fingerprint != "ad63274003a8ef2d0cba75b874e29d3079717184355a9e81c655995d49b23801":
        raise ValueError("UI inventory changed. Review dispatch fixtures before running.")
    missing = sorted(set(inventory) - expected.keys() - set(WRITES) - operations.keys())
    matched = sum(row["local_result"] in ("read matched", "write/readback") for row in rows)
    if len(inventory) - len(missing) < 145 or matched < 145:
        raise ValueError("Firmware regression floor requires 145 functional cases and 145 matches")
    return expected, inventory, rows, handlers, operations, snapshots, differences, missing


def main():
    expected, inventory, rows, handlers, operations, snapshots, differences, missing = verification_map()
    (CACHE / "untested.txt").write_text("".join(name + "\n" for name in missing))
    print("Expected inventory results:", dict(Counter(row["local_result"] for row in rows)),
          flush=True)
    with tempfile.TemporaryDirectory(dir=CACHE) as directory:
        work = Path(directory)
        (work / "inventory").write_text("\n".join(inventory) + "\n")
        prepare(work)
        for mode in ("baseline", "guarded", "candidate"):
            observations = boot(work, "upload", mode, {}, {})
            print(f"Upload {mode}: {'; '.join(observations)}", flush=True)
        for cycle in range(1, 3):
            for mode in IDENTITY:
                boot(work, "operations", mode, operations, handlers, snapshots)
            print(f"Operations cycle {cycle}: {len(operations)} methods, "
                  f"{len(differences)} known differences. See tests/firmware/coverage.csv", flush=True)
        for profile in ("defaults", "configured"):
            if profile == "configured":
                expected["led.get_config"]["led_enable"] = False
                expected["ipv6.get_ipv6"]["enable"] = True
                expected["network.get_ipv6_neigh_list"] = {"entries": []}
            for cycle in range(1, 3):
                baseline = boot(work, profile, "baseline", expected, handlers)
                boot(work, profile, "candidate", baseline, handlers)
                print(f"{profile} cycle {cycle}: 370 files, login/logout, 320 routes, "
                      f"{len(expected)} matching reads, {len(WRITES)} writes.", flush=True)
    if destination := os.environ.get("CANNOTLAH_FIRMWARE_RESULT"):
        Path(destination).write_text(json.dumps(dict(
            functional=len(handlers) - len(missing), differences=len(differences),
            dispatch_only=len(missing))))
    print(f"Reproduced {len(handlers)-len(missing)} functional cases, "
          f"{len(differences)} differences, "
          f"{len(missing)} dispatch-only. Deployment parity is unverified.", flush=True)
    if os.environ.get("REQUIRE_PARITY") == "1":
        require_parity(missing, differences)


if __name__ == "__main__":
    main()
