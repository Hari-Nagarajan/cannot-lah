"""Bounded GL-MT3000 panel tests. Only derived observations leave this module."""
import contextlib
import hashlib
import io
import re
import time

from . import panel_trial as trial, recovery

MODES = ("health", "nobody", "confined", "confined-bus", "confined-led", "confined-board", *trial.FAILURES)
DEADLINE = 240000
MIN_FREE_KIB = 16384
IDENTITY = """set -eu
grep -qx glinet,mt3000-snand /tmp/sysinfo/board_name
[ "$(cat /etc/glversion)" = 4.9.0-op24 ]
[ "$(cat /etc/openwrt_version)" = r28959-29397011cc ]
[ "$(uname -mr)" = '6.6.110 aarch64' ]
"""
SNAPSHOT = IDENTITY + (trial.TARGET / "web-worker-recovered.sh").read_text() + """
for d in /sys/fs/cgroup/cannotlah-webpath.*; do [ ! -e "$d" ]; done
nslookup localhost 127.0.0.1 >/dev/null
routes=$(ip -4 route show)
[ -n "$routes" ]
routes6=$(ip -6 route show)
printf '%s\\n' "$routes" "$routes6" | sed -E 's/expires [0-9]+sec/expires/g' | sort | sha256sum | cut -d' ' -f1
config=$(find /etc/config -type f -print0 | xargs -0 sha256sum)
[ -n "$config" ]
config=$(printf '%s\\n' "$config" | sort)
printf '%s\\n' "$config" | sha256sum | cut -d' ' -f1
awk '/^MemAvailable:/ {print $2}' /proc/meminfo
"""
MARKERS = {
    "confined-fail": "forced_failure_after_allowed_request=yes",
    "confined-install-fail": "invalid_filter_install_served_request=no ipv4_and_ipv6_checked=yes worker_exit_code=111 side_effects=none",
    "confined-stall": "forced_stall_failed_closed=yes",
}


def observe():
    result = trial.ssh(SNAPSHOT, capture=True, timeout=20)
    fields = result.stdout.decode().splitlines()
    if (result.returncode or len(fields) != 3 or any(not re.fullmatch("[0-9a-f]{64}", x)
                                                    for x in fields[:2]) or not fields[2].isdigit()):
        raise ValueError("Incomplete factory identity, cleanup, DNS or state observations")
    return dict(routes=fields[0], config=fields[1], free_kib=int(fields[2]))


def validate(before, after, readback, elapsed):
    same = {key: before[key] == after[key] for key in ("routes", "config")}
    checks = dict(identity=True, admin=True, dns=True, cleanup=True, routing=same["routes"],
                  config=same["config"], original_state=all(same.values()), readback=readback,
                  resources=min(before["free_kib"], after["free_kib"]) >= MIN_FREE_KIB)
    health = dict(result="restored", checks=checks, elapsed_ms=elapsed, deadline_ms=DEADLINE)
    recovery.validate(health)
    return health


def exercise(mode, record):
    if mode not in MODES:
        raise ValueError("Unknown trial")
    started = time.monotonic()
    record.update(expected="unchanged factory health and configuration", minimum_free_kib=MIN_FREE_KIB,
                  deadline_ms=DEADLINE, observations={}, binary_sha256={})
    record["before"] = before = observe()
    record.update(board="GL-MT3000", factory_firmware="4.9.0-op24", kernel="6.6.110")
    if before["free_kib"] < MIN_FREE_KIB:
        raise ValueError("Insufficient available memory")
    readback = mode == "health"
    try:
        if mode != "health":
            files, options = trial.plan("worker", mode)
            record["parameters"] = options
            record["binary_sha256"] = {name: hashlib.sha256((trial.ROOT / file).read_bytes()).hexdigest()
                                        for name, file in files.items()}
            expected = [MARKERS[mode]] if mode in MARKERS else [
                "gate_native_equals_production=yes", "restart_gate_native_equals_production=yes",
                "shadow_dns_forged_session=denied_no_write", "shadow_route_forged_session=denied_no_write",
                "shadow_lang_forged_session=denied_no_write", "post_trial_protected_hashes=matched"]
            if mode == "nobody":
                expected = ["challenge_fields=alg,nonce,salt", "post_trial_protected_hashes=matched"]
            if mode == "confined-board":
                expected.extend(["board_snapshot=17", "board_locales=7", "board_forged_session=denied_no_write",
                                 "board_extra_fields=denied_no_write"])
            if mode == "confined-led":
                expected.extend(["live_led_forged_session=denied_no_write", "live_led_change=verified",
                                 "live_led_held=verified", "live_led_restored=yes", "live_led_service=running"])
            if mode == "confined-bus":
                expected.append("bus_window=")
            record["expected_exit"] = 97 if mode in MARKERS else 0

            def transport(script, stream=None, ports=()):
                result = trial.ssh(IDENTITY + script, stream, ports, capture=True, timeout=205 if stream else 15)
                if stream:
                    record["observed_exit"] = result.returncode
                    lines = result.stdout.decode(errors="replace").splitlines()
                    record["observations"] = {k: any(x.startswith(k) for x in lines)
                                              if k == "bus_window=" else k in lines for k in expected}
                return result.returncode

            with contextlib.redirect_stdout(io.StringIO()):
                trial.run("worker", mode, transport=transport)
            readback = all(record["observations"].values()) and bool(record["observations"])
            if record["binary_sha256"] != {name: hashlib.sha256((trial.ROOT / file).read_bytes()).hexdigest()
                                            for name, file in files.items()}:
                raise ValueError("Trial inputs changed during the run")
    finally:
        record["after"] = after = observe()
        elapsed = max(1, int((time.monotonic() - started) * 1000))
        record["health"] = validate(before, after, readback, elapsed)
