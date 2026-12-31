"""Rule predicates for the nine router protection backlog categories."""

from __future__ import annotations

from collections.abc import Mapping


def _exact(actual: object, expected: object) -> bool:
    """Compare closed requests without bool/int or extra-field aliases."""
    if type(actual) is not type(expected):
        return False
    if isinstance(expected, dict):
        return actual.keys() == expected.keys() and all(
            _exact(actual[key], value) for key, value in expected.items()
        )
    if isinstance(expected, list):
        return len(actual) == len(expected) and all(
            _exact(a, b) for a, b in zip(actual, expected)
        )
    return actual == expected


_OPERATIONS = {
    "status.read": {"viewer", "admin"},
    "dns.set": {"admin"},
    "account.set": {"admin"},
}


def allow_operation(operation: str, role: str, session_verified: bool,
                    now: int, expires_at: int) -> bool:
    """Require a verified, current session with authority for an operation."""
    return (type(operation) is str and type(role) is str
            and operation in _OPERATIONS and role in _OPERATIONS[operation]
            and session_verified is True and type(now) is int
            and type(expires_at) is int and 0 <= now < expires_at)


_HELPERS = {
    "log.read": {"lines": 10},
    "dns.set": {"mode": "automatic"},
}


def allow_helper(operation: str, arguments: Mapping[str, object]) -> bool:
    """Only fixed helper operations and closed arguments can cross the boundary."""
    return (type(operation) is str and type(arguments) is dict
            and operation in _HELPERS and _exact(arguments, _HELPERS[operation]))


_SERVICE_CAPABILITIES = {
    "panel-worker": {"panel.reply"},
    "dns-service": {"dns.resolve"},
    "vpn-service": {"vpn.tunnel"},
    "dhcp-service": {"dhcp.lease"},
}


def allow_service_capability(service: str, capability: str) -> bool:
    """Treat service identities separately, including outside-panel services."""
    return (type(service) is str and type(capability) is str
            and capability in _SERVICE_CAPABILITIES.get(service, ()))


def _version(value: object) -> tuple[int, int, int] | None:
    if type(value) is not str:
        return None
    parts = value.split(".")
    if len(parts) != 3 or any(not part or not part.isascii()
                              or not part.isdecimal() or len(part) > 4 for part in parts):
        return None
    return tuple(map(int, parts))


def allow_firmware_input(kind: str, signature_verified: bool,
                         version: str, current_version: str,
                         rollback_floor: str) -> bool:
    """Check the signature result, candidate version and rollback floor."""
    candidate, current, floor = map(_version, (version, current_version, rollback_floor))
    return (kind == "vendor-update" and signature_verified is True
            and candidate is not None and current is not None and floor is not None
            and candidate > current and candidate >= floor)


_SECRET_READS = {
    "ddns-service": {"ddns-token"},
    "vpn-service": {"vpn-key"},
    "panel-worker": set(),
}


def allow_secret_read(service: str, secret: str) -> bool:
    """Limit credentials and exports to the owning service."""
    return (type(service) is str and type(secret) is str
            and secret in _SECRET_READS.get(service, ()))


_CHANGES = {
    "dns": "192.0.2.53",
    "route": "192.0.2.1",
    "firewall": "deny-lan-inbound",
    "vpn": "disabled",
    "account": "admin-enabled",
}


def confirm_change(role: str, change: str, requested: object,
                   observed: object, readback_verified: bool) -> bool:
    """Accept an authorized change only after exact state readback."""
    return (role == "admin" and type(change) is str and change in _CHANGES
            and _exact(requested, _CHANGES[change])
            and readback_verified is True and _exact(observed, requested))


_PERSISTENCE_AND_OUTBOUND = {
    ("maintenance", "scheduled-job", "rotate-logs"),
    ("ddns-service", "outbound", "updates.example.invalid:443"),
}


def allow_persistence_or_outbound(service: str, action: str, target: str) -> bool:
    """Constrain boot and job changes and outbound destinations."""
    return (all(type(value) is str for value in (service, action, target))
            and (service, action, target) in _PERSISTENCE_AND_OUTBOUND)


_TRAFFIC = {
    ("panel-worker", "reply", "inherited-client"),
    ("dns-service", "udp-send", "192.0.2.53:53"),
}


def allow_traffic(service: str, action: str, destination: str) -> bool:
    """Keep packet access and LAN initiation outside these service allowances."""
    return (all(type(value) is str for value in (service, action, destination))
            and (service, action, destination) in _TRAFFIC)


_STORAGE_WRITES = {
    ("maintenance", "write", "/run/cannotlah/status"),
}


def allow_storage_write(service: str, action: str, path: str) -> bool:
    """Allow only a volatile state write; flash and boot paths stay excluded."""
    return (all(type(value) is str for value in (service, action, path))
            and (service, action, path) in _STORAGE_WRITES)
