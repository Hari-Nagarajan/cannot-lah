"""Compare the ordered GL.iNet configuration workflows in two disposable guests."""
import json
import re


def normalize(name, record):
    # Preserve all fields except wall time and a per-request group identifier.
    if name == "plugins.get_repository_status" and "result" in record:
        now = record["result"].pop("time_current")
        if type(now) is not int or now <= 0:
            raise ValueError("Invalid repository clock")
    if name == "parental-control.add_group" and "result" in record["reply"]:
        identifier = record["reply"]["result"]["id"]
        if not re.fullmatch(r"group[0-9]+", identifier):
            raise ValueError("Invalid parental group identifier")
        record["reply"]["result"]["id"] = "<created>"
        for group in record["after"]["result"]["groups"]:
            if group["id"] == identifier:
                group["id"] = "<created>"
    return record


def outcome(control, trial):
    if "reply" not in control:
        if "result" not in control:
            raise ValueError("Missing control result")
        if control == trial:
            return "read matched"
        return "RPC error" if "rpc" in trial else "read mismatch"
    if ("result" not in control["reply"] or "result" not in control["before"]
            or "result" not in control["after"] or control["before"] == control["after"]):
        raise ValueError("Control write has no observable transition")
    if "rpc" in trial["reply"]:
        return "RPC error"
    if "http" in trial["reply"]:
        return "HTTP " + str(trial["reply"]["http"])
    if trial["before"] == trial["after"]:
        return "unchanged readback"
    return "write/readback" if trial == control else "write mismatch"


def validate_operations(mode, output, identity, operations, snapshots):
    lines = output.splitlines()
    if (lines[:3] != ["WORKER " + identity, "ASSETS 370", "AUTH login"]
            or lines[-2:] != ["AUTH logout", "END " + identity]
            or len(lines) != len(operations) + 5):
        raise ValueError(f"Incomplete {mode} operations run. See target/vm/operations-{mode}.log")
    for line, name in zip(lines[3:-2], operations):
        prefix = f"OP {name} "
        if not line.startswith(prefix):
            raise ValueError(f"Missing {mode} operation {name}")
        actual = normalize(name, json.loads(line[len(prefix):]))
        wanted = snapshots[name][mode]
        if json.dumps(actual, sort_keys=True, allow_nan=False) != json.dumps(wanted, sort_keys=True):
            raise ValueError(f"{mode} changed {name}. See target/vm/operations-{mode}.log")
