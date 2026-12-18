"""Reconstruct each synthetic event stream without reading device data."""
import json
from pathlib import Path

NETWORK, CONFIG, PROCESS = "network_connection", "configuration_access", "process_lifecycle"
DNS = NETWORK, "resolver", "dns_upstream", "attempted"
CLOCK = NETWORK, "clock", "time_server", "completed"
CONFIGURED = CONFIG, "resolver", "dns_config", "completed"
WORKER = PROCESS, "resolver", "worker", "completed"
ADMIN = CONFIG, "resolver", "management_config"
SETS = {
    "training": [DNS, CONFIGURED, WORKER, DNS, CLOCK, CLOCK, (*CLOCK[:3], "attempted", "partial")],
    "normal": [CLOCK, DNS, WORKER, CONFIGURED, (*ADMIN, "denied")],
    "gaps": [(*ADMIN, "attempted", "partial"), (NETWORK, "unknown", "dns_upstream", "completed"),
             (*CLOCK[:3], "unknown"), (CONFIG, "resolver", "unknown", "unobservable", "unobservable")],
    "withheld": [(*ADMIN, "completed"), (NETWORK, "clock", "lab_mirror", "attempted"),
                 (*ADMIN, "attempted"), (*DNS[:3], "completed")],
    "boot-a": [(PROCESS, "resolver", "", "completed"), (*DNS, "partial"), (*ADMIN, "denied"),
               ("sensor_health", "unknown", "", "unknown", "unknown"),
               (NETWORK, "unknown", "", "unobservable", "unobservable")],
}


def generate():
    for group, rows in SETS.items():
        first = group == "boot-a"
        path = "events.jsonl" if first else f"offline-audit/{group}.jsonl"
        lines = []
        for i, (category, role, resource, outcome, *coverage) in enumerate(rows, 1):
            record = dict(schema_version=1 if first else 2, device_id="synthetic-01", session_id=group,
                          event_id=f"e{i}" if first else f"{group}-{i}",
                          monotonic_ns=i * (10**9 if first else 10**6), category=category,
                          process={"resolver": "42:10", "clock": "50:20", "unknown": None}[role],
                          source="fixture", outcome=outcome, coverage=(coverage or ["observed"])[0])
            if not first:
                record.update(firmware="4.9.0-op24", role_id=role, resource_class=resource)
            elif i == 1:
                record.update(wall_unix_ms=1700000000000)
            lines.append(json.dumps(record, separators=(",", ":")) + "\n")
        yield Path("tests/fixtures") / path, "".join(lines).encode()


def check(paths):
    expected = dict(generate())
    if set(expected) != {p for p in paths if p.suffix == ".jsonl"}:
        raise ValueError("Unexpected or missing synthetic event fixture")
    for path, data in expected.items():
        if path.read_bytes() != data:
            raise ValueError(f"{path}: synthetic fixture differs from generator")


if __name__ == "__main__":
    for dest, content in generate():
        dest.write_bytes(content)
