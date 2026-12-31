"""Allow and deny examples for each router protection backlog category."""

import unittest

from tools import backlog_rules as rules


class BacklogRulesTests(unittest.TestCase):
    def test_auth(self):
        self.assertTrue(rules.allow_operation("dns.set", "admin", True, 10, 11))
        self.assertTrue(rules.allow_operation("status.read", "viewer", True, 10, 11))
        for request in [
            ("dns.set", "admin", False, 10, 11),  # forged session
            ("dns.set", "admin", True, 11, 11),   # expired session
            ("dns.set", "viewer", True, 10, 11), # lower privilege
            ("debug.exec", "admin", True, 10, 11),
            ("dns.set", "admin", 1, 10, 11),
        ]:
            with self.subTest(request=request):
                self.assertFalse(rules.allow_operation(*request))

    def test_helper(self):
        self.assertTrue(rules.allow_helper("log.read", {"lines": 10}))
        for operation, arguments in [
            ("shell.exec", {"command": "id"}),
            ("log.read", {"lines": 10, "command": "id"}),
            ("log.read", {"lines": 100}),
            ("log.read", {"lines": True}),
            ("dns.set", {"mode": "automatic; id"}),
        ]:
            with self.subTest(operation=operation, arguments=arguments):
                self.assertFalse(rules.allow_helper(operation, arguments))

    def test_service(self):
        self.assertTrue(rules.allow_service_capability("dns-service", "dns.resolve"))
        for service, capability in [
            ("dns-service", "vpn.tunnel"),
            ("vpn-service", "panel.reply"),
            ("panel-worker", "dhcp.lease"),
            ("unknown", "dns.resolve"),
        ]:
            self.assertFalse(rules.allow_service_capability(service, capability))

    def test_firmware(self):
        allowed = ("vendor-update", True, "2.1.0", "2.0.0", "1.9.0")
        self.assertTrue(rules.allow_firmware_input(*allowed))
        for request in [
            ("vendor-update", False, "2.1.0", "2.0.0", "1.9.0"),
            ("imported-config", True, "2.1.0", "2.0.0", "1.9.0"),
            ("vendor-update", True, "1.8.0", "1.7.0", "1.9.0"),
            ("vendor-update", True, "2.0.0", "2.0.0", "1.9.0"),
            ("vendor-update", True, "2.1;id.0", "2.0.0", "1.9.0"),
            ("vendor-update", 1, "2.1.0", "2.0.0", "1.9.0"),
        ]:
            with self.subTest(request=request):
                self.assertFalse(rules.allow_firmware_input(*request))

    def test_secrets(self):
        self.assertTrue(rules.allow_secret_read("ddns-service", "ddns-token"))
        for service, secret in [
            ("panel-worker", "ddns-token"),
            ("ddns-service", "vpn-key"),
            ("vpn-service", "admin-backup"),
            ("unknown", "ddns-token"),
        ]:
            self.assertFalse(rules.allow_secret_read(service, secret))

    def test_changes(self):
        for change, desired in [
            ("dns", "192.0.2.53"), ("route", "192.0.2.1"),
            ("firewall", "deny-lan-inbound"), ("vpn", "disabled"),
            ("account", "admin-enabled"),
        ]:
            self.assertTrue(rules.confirm_change("admin", change, desired, desired, True))
            self.assertFalse(rules.confirm_change("viewer", change, desired, desired, True))
            self.assertFalse(rules.confirm_change("admin", change, desired, "unchanged", True))
            self.assertFalse(rules.confirm_change("admin", change, desired, desired, False))
        self.assertFalse(rules.confirm_change("admin", "dns", "203.0.113.8", "203.0.113.8", True))

    def test_persistence(self):
        self.assertTrue(rules.allow_persistence_or_outbound(
            "maintenance", "scheduled-job", "rotate-logs"))
        self.assertTrue(rules.allow_persistence_or_outbound(
            "ddns-service", "outbound", "updates.example.invalid:443"))
        for request in [
            ("panel-worker", "boot-hook", "/etc/rc.local"),
            ("panel-worker", "scheduled-job", "rotate-logs"),
            ("ddns-service", "outbound", "command.example.invalid:443"),
            ("ddns-service", "outbound", "192.168.8.10:443"),
        ]:
            self.assertFalse(rules.allow_persistence_or_outbound(*request))

    def test_traffic(self):
        self.assertTrue(rules.allow_traffic("panel-worker", "reply", "inherited-client"))
        self.assertTrue(rules.allow_traffic("dns-service", "udp-send", "192.0.2.53:53"))
        for request in [
            ("panel-worker", "raw-socket", "all-packets"),
            ("panel-worker", "tcp-connect", "192.168.8.10:22"),
            ("dns-service", "udp-send", "192.168.8.10:53"),
            ("vpn-service", "proxy", "inherited-client"),
        ]:
            self.assertFalse(rules.allow_traffic(*request))

    def test_storage(self):
        self.assertTrue(rules.allow_storage_write(
            "maintenance", "write", "/run/cannotlah/status"))
        for request in [
            ("panel-worker", "write", "/run/cannotlah/status"),
            ("maintenance", "write", "/dev/mtd0"),
            ("maintenance", "erase", "/dev/mtd0"),
            ("maintenance", "write", "/boot/loader"),
        ]:
            self.assertFalse(rules.allow_storage_write(*request))

    def test_malformed_fields_fail_closed(self):
        malformed = [
            (rules.allow_operation, ([], "admin", True, 10, 11)),
            (rules.allow_helper, ([], {"lines": 10})),
            (rules.allow_service_capability, ([], "dns.resolve")),
            (rules.allow_firmware_input, ([], True, "2.1.0", "2.0.0", "1.9.0")),
            (rules.allow_secret_read, ([], "ddns-token")),
            (rules.confirm_change, ("admin", [], "192.0.2.53", "192.0.2.53", True)),
            (rules.allow_persistence_or_outbound, ([], "outbound", "updates.example.invalid:443")),
            (rules.allow_traffic, ([], "reply", "inherited-client")),
            (rules.allow_storage_write, ([], "write", "/run/cannotlah/status")),
        ]
        for rule, request in malformed:
            with self.subTest(rule=rule.__name__):
                self.assertFalse(rule(*request))


if __name__ == "__main__":
    unittest.main()
