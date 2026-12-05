"""SSH transport shared by the Mac device runners."""
import ipaddress
import os
from pathlib import Path
import re
import subprocess
import sys


ENV_FILE = Path(__file__).resolve().parents[1] / ".env"


def settings():
    # Literal values only. Never run the contents of a checkout as shell code.
    values = {}
    if ENV_FILE.is_file():
        for line in ENV_FILE.read_text().splitlines():
            key, separator, value = line.partition("=")
            if separator and key.strip().startswith("CANNOTLAH_"):
                values.setdefault(key.strip(), value.strip())
    values.update(os.environ)
    return values


def setting(config, name):
    value = config.get("CANNOTLAH_" + name)
    if not value:
        raise ValueError(f"Set CANNOTLAH_{name} for device tests")
    return value


def command_base(ports=(), *, require_source=False):
    config = settings()
    interface = setting(config, "INTERFACE")
    if not re.fullmatch(r"[a-zA-Z][a-zA-Z0-9_.-]*", interface):
        raise ValueError("Invalid lab interface")
    router = ipaddress.IPv4Address(setting(config, "ROUTER"))
    if not any(router in ipaddress.IPv4Network(net) for net in
               ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")):
        raise ValueError("Expected a private IPv4 gateway")
    key = Path(setting(config, "SSH_KEY")).expanduser()
    if not key.is_absolute():
        raise ValueError("Use an absolute SSH key path")
    port = int(config.get("CANNOTLAH_SSH_PORT", "22"))
    if not 1 <= port <= 65535:
        raise ValueError("Invalid SSH port")

    def network(operation, *args):
        return subprocess.check_output(["ipconfig", operation, interface, *args],
                                       stdin=subprocess.DEVNULL, text=True).strip()

    if network("getoption", "router") != str(router):
        raise ValueError("Unexpected router on the configured interface")
    source = ipaddress.IPv4Address(network("getifaddr"))
    if require_source or config.get("CANNOTLAH_SOURCE_IP"):
        if source != ipaddress.IPv4Address(setting(config, "SOURCE_IP")):
            raise ValueError("Unexpected source address on the configured interface")
    argv = ["ssh", "-T", "-F", "/dev/null", "-o", "StrictHostKeyChecking=yes",
            "-o", "UpdateHostKeys=no", "-o", "BatchMode=yes", "-o", "IdentitiesOnly=yes",
            "-o", "ConnectTimeout=5", "-o", "LogLevel=ERROR",
            "-p", str(port), "-i", str(key), "-b", str(source)]
    if ports:
        argv.extend(["-o", "ExitOnForwardFailure=yes"])
        for local in ports:
            argv.extend(["-L", f"127.0.0.1:{local}:127.0.0.1:{local}"])
    return [*argv, f"root@{router}"]


if __name__ == "__main__":
    try:
        base = command_base()
        if sys.argv[1:] == ["--router"]:
            print(base[-1].split("@")[1])
        else:
            os.execvp("ssh", [*base, *sys.argv[1:]])
    except (OSError, ValueError, subprocess.CalledProcessError) as error:
        sys.exit(str(error))
