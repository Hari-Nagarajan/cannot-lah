"""Package a fixed panel trial and check its exit and recovery conditions."""
import hashlib
import io
from pathlib import Path
import subprocess
import sys
import tarfile
import tempfile

from . import router_ssh
from .web_boot_bundle import FILES, ROOT

TARGET = ROOT / "targets/gl-mt3000"
WORKER = """broker luci-override.lua local-access-override.lua system-override.lua
logread-override.lua nginx-listen.conf ui-override.lua dns-override.lua
edgerouter-override.lua upgrade-base.lua oui-utils.lua.in oui-iwinfo.lua""".split()
CONFINED = """worker-filter.so fcgi-gate firmware-stage online-metadata edgerouter-status
metadata-filter.so logread-filter.so firmware-check.sh ws-limited.lua download-limited.lua
upload-limited.lua worker-init.lua.in upgrade-online.lua""".split()
FAILURES = {"confined-fail": "fail_probe", "confined-stall": "stall_probe",
            "confined-install-fail": "fail_install"}
LIVE = ("live_lang", "live_dns", "trace_online", "live_route")


def plan(kind, *args):
    files = {"launcher": FILES["launcher"], "remote.sh": "targets/gl-mt3000/web-path-remote.sh",
             "runner.sh": "targets/gl-mt3000/web-path-runner.sh"}
    if kind in ("path", "path-live") and not args:
        return files, dict(mode="root", hold=str(int(kind == "path-live")))
    if kind == "live" and len(args) <= len(LIVE):
        options = dict.fromkeys(LIVE, "0")
        options.update(zip(LIVE, args))
        if (set(args) - {"0", "1"} or options["live_lang"] == options["live_dns"] == "1"
                or (options["live_route"] == "1" and args.count("1") > 1)):
            raise ValueError("Invalid live trial options")
        options.update(mode="confined", hold="1")
    elif (kind == "live-board" and args in ((), ("ovpn",), ("wg",), ("tailscale",), ("category",), ("preflight",), ("malware",))) or (
            kind == "worker" and args == ("confined-board",)):
        if kind == "live-board":
            files["board-check.html"] = "targets/gl-mt3000/board-check.html"
        files["board-read.lua"] = "targets/gl-mt3000/board-read.lua"
        options = dict(mode="confined", hold=str(int(kind == "live-board")), live_board="1")
        if args == ("malware",):
            options["malware_trial"] = "1"
        elif args == ("preflight",):
            options["preflight"] = "1"
        elif args == ("category",):
            options["category_trial"] = "1"
        elif kind == "live-board" and args:
            options["inactive_vpn"] = args[0]
    elif (kind == "live-led" and not args) or (kind == "worker" and args == ("confined-led",)):
        options = dict(mode="confined", hold=str(int(kind == "live-led")), live_led="1")
    elif kind == "worker" and len(args) <= 1:
        mode = (args and args[0]) or "nobody"
        if mode == "confined-bus":
            files["bus-observer"] = "target/trace-test"
            mode = "confined"
        if mode not in ("nobody", "confined", *FAILURES):
            raise ValueError("Invalid worker trial")
        options = dict(mode=mode, hold="0")
        if mode != "nobody":
            options.update({key: str(int(mode == case)) for case, key in FAILURES.items()})
    else:
        raise ValueError("Invalid panel trial")
    files.update({key: FILES[key] for key in WORKER})
    files["rpc-guard.lua"] = "targets/gl-mt3000/rpc-guard.lua"
    files["network-policy"] = FILES["boot-supervisor"]
    files["broker-probe"] = "target/ubus-broker-probe"
    if options["mode"] != "nobody":
        files.update({key: FILES[key] for key in CONFINED})
        files["worker-probe.so"] = "target/libcannotlah_worker_probe.so"
    return files, options


# Destinations are fixed by the host. Never take a path from the manifest.
DESTINATIONS = {
    "board-check.html": "board-check.html",
    "launcher": "launcher",
    "broker": "broker",
    "broker-probe": "broker-probe",
    "nginx-listen.conf": "lua/nginx-listen.conf",
    "oui-iwinfo.lua": "lua/oui/iwinfo.lua",
    "ui-override.lua": "lua/ui-override.lua",
    "luci-override.lua": "lua/luci-override.lua",
    "local-access-override.lua": "lua/local-access-override.lua",
    "edgerouter-override.lua": "lua/edgerouter-override.lua",
    "dns-override.lua": "lua/dns-override.lua",
    "system-override.lua": "lua/system-override.lua",
    "upgrade-base.lua": "lua/upgrade-override.lua",
    "logread-override.lua": "lua/logread-override.lua",
    "ws-limited.lua": "lua/ws-limited.lua",
    "fcgi-gate": "fcgi-gate",
    "firmware-stage": "firmware-stage",
    "online-metadata": "online-metadata",
    "edgerouter-status": "edgerouter-status",
    "metadata-filter.so": "metadata-filter.so",
    "logread-filter.so": "logread-filter.so",
    "firmware-check.sh": "firmware-check.sh",
    "worker-filter.so": "worker-filter.so",
    "worker-probe.so": "worker-probe.so",
}


def inventory(files):
    cases = [f'    {name}) destination="$work/{destination}" ;;'
             for name, destination in DESTINATIONS.items() if name in files]
    template = (TARGET / "web-trial-inventory.sh").read_text()
    installed = " ".join(dest for name, dest in DESTINATIONS.items() if name in files)
    template = template.replace("__INSTALLED__", installed)
    return template.replace("# destinations", "\n".join(cases)).encode()


def package(stream, files, options):
    # Hash the exact bytes included in this transfer. No shared staging directory.
    with tarfile.open(fileobj=stream, mode="w", format=tarfile.USTAR_FORMAT) as archive:
        def add(name, data, mode):
            entry = tarfile.TarInfo(name)
            entry.mode = mode
            entry.size = len(data)
            archive.addfile(entry, io.BytesIO(data))

        manifest = []
        files = {**files, "inventory.sh": None}
        for name in sorted(set(files) | set(options)):
            if name == "inventory.sh":
                data, mode = inventory(files), 0o600
            elif name in options:
                data, mode = (options[name] + "\n").encode(), 0o600
            else:
                path = ROOT / files[name]
                data, mode = path.read_bytes(), path.stat().st_mode & 0o777
            add(name, data, mode)
            manifest.append(f"{hashlib.sha256(data).hexdigest()}  {name}\n")
        data = "".join(manifest).encode()
        add("manifest", data, 0o600)
    stream.seek(0)
    names = " ".join(sorted(set(files) | set(options) | {"manifest"}))
    script = (TARGET / "web-path-start-remote.sh").read_text()
    return script.replace("__FILES__", names).replace("__DIGEST__", hashlib.sha256(data).hexdigest())


def ssh(script, stream=None, ports=(), *, capture=False, timeout=None):
    argv = router_ssh.command_base(ports)
    result = subprocess.run([*argv, script],
                          stdin=stream or subprocess.DEVNULL, capture_output=capture, timeout=timeout)
    return result if capture else result.returncode


def run(kind, *args, transport=ssh):
    files, options = plan(kind, *args)
    with tempfile.TemporaryFile() as stream:
        script = package(stream, files, options)
        ports = {"live-board": (18086, 18087), "live-led": (18086, 18087), "live": (18086, 18087), "path-live": (18086,)}.get(kind, ())
        status = transport(script, stream, ports)
    if options["mode"] in FAILURES:
        if status != 97 or transport((TARGET / "web-worker-recovered.sh").read_text()) != 0:
            raise RuntimeError("Expected failure and confirmed rollback")
        print("forced_failure_rollback_verified=yes")
    elif status:
        raise RuntimeError(f"Panel trial exited with {status}")


if __name__ == "__main__":
    run(*sys.argv[1:])
