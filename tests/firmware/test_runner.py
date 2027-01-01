import unittest

from operations import normalize, outcome, validate_operations
from run import require_parity, validate, validate_upload, verification_map, HERE
from pathlib import Path
import tempfile


class VerificationMap(unittest.TestCase):
    def test_current(self):
        verification_map()

    def test_inventory_order(self):
        lines = (HERE / "coverage.csv").read_text().splitlines(keepends=True)
        lines[1], lines[2] = lines[2], lines[1]
        with tempfile.TemporaryDirectory() as directory:
            copy = Path(directory) / "coverage.csv"
            copy.write_text("".join(lines))
            with self.assertRaisesRegex(ValueError, "UI inventory changed"):
                verification_map(copy)

    def test_drift(self):
        path = HERE / "coverage.csv"
        data = path.read_text()
        for bad in (data + data.splitlines()[1] + "\n",
                    data.replace("read matched", "dispatch only", 1)):
            with tempfile.TemporaryDirectory() as directory:
                copy = Path(directory) / "coverage.csv"
                copy.write_text(bad)
                with self.assertRaises(ValueError):
                    verification_map(copy)


class GuestProtocol(unittest.TestCase):
    expected = {"led.get_config": {"led_enable": True}}
    output = """WORKER 60001 1 2
ASSETS 370
AUTH login
ROUTE led.get_config lua
READ led.get_config {"led_enable":true}
WRITE ui.set_lang
WRITE dns.set_config
WRITE edgerouter.set_config
AUTH logout
RESTART confined_worker=60001,1,2 panel=passed luci_cgi=403 protected_files=unchanged
END 60001 1 2
"""

    def test_matching(self):
        self.assertEqual(validate("candidate", self.output, self.expected, {"led.get_config": "lua"}), self.expected)

    def test_parity_blocks_release(self):
        with self.assertRaisesRegex(SystemExit, "network.get_available_address_list"):
            require_parity([], ["network.get_available_address_list"])
        with self.assertRaisesRegex(SystemExit, "1 dispatch-only"):
            require_parity(["unknown.method"])

    def test_known_failure_is_specific(self):
        output = self.output.replace('READ led.get_config {"led_enable":true}',
                                     'HTTP network.get_available_address_list 500')
        expected = {"network.get_available_address_list": {}}
        handlers = {"led.get_config": "lua"}
        with self.assertRaises(ValueError):
            validate("candidate", output, expected, handlers)
        with self.assertRaises(ValueError):
            validate("candidate", output.replace("500", "403"), expected, handlers)

    def test_regressions(self):
        for original, replacement in [
            ("true", "false"),
            ("true", "1"),
            ("60001 1 2", "0 0 0"),
            ("370", "369"),
            ("AUTH login", ""),
            ("AUTH logout", ""),
            ("RESTART confined_worker", ""),
            ("WRITE dns.set_config", ""),
            ("ROUTE led.get_config lua", "ROUTE led.get_config unresolved"),
            ("END", "FAILED"),
            ("led.get_config", "other.get_config"),
        ]:
            with self.subTest(change=replacement), self.assertRaises(ValueError):
                validate("candidate", self.output.replace(original, replacement), self.expected, {"led.get_config": "lua"})

    def test_upload_vm_contract(self):
        uploads = "".join(f"AUTH_UPLOAD {label} status=200 bytes={len('cannotlah-disposable-') + len(label) + 1}\n"
                          for label in ("cellular", "openvpn", "wireguard", "firmware"))
        baseline = ("WORKER 0 0 0\nUPLOAD fixed status=403 file=removed\n"
                    "UPLOAD nul_prefix status=413 file=removed\n"
                    "UPLOAD feedback status=200 file=removed\n" + uploads +
                    "AUTH_FEEDBACK status=500 vm_model=missing\nEND 0 0 0\n")
        guarded = ("WORKER 0 0 0\nUPLOAD_GUARD paths=accepted_and_rejected\n"
                   "UPLOAD fixed status=401 file=present\nUPLOAD nul_prefix status=401 file=present\n"
                   "UPLOAD feedback status=401 file=present\n" + uploads +
                   "REJECT_PATH nul_prefix status=403 file=present\n"
                   "REJECT_PATH traversal status=403 file=present\n"
                   "REJECT_HEADER ambiguous status=403 file=present\n"
                   "AUTH_FEEDBACK status=500 vm_model=missing\nEND 0 0 0\n")
        candidate = ("WORKER 60001 1 2\nUPLOAD fixed status=403 file=present\n"
                     "UPLOAD nul_prefix status=403 file=present\n"
                     "UPLOAD feedback status=403 file=present\nEND 60001 1 2\n")
        for transcript, mode in ((baseline, "baseline"), (guarded, "guarded"), (candidate, "candidate")):
            self.assertTrue(validate_upload(mode, transcript))
            for original, changed in (("file=removed", "file=present"),
                                      ("file=present", "file=removed"),
                                      ("status=403", "status=200"),
                                      ("status=200", "status=401"),
                                      ("END", "FAILED")):
                if original in transcript:
                    with self.subTest(mode=mode, change=changed), self.assertRaises(ValueError):
                        validate_upload(mode, transcript.replace(original, changed, 1))
        probe = (HERE / "upload-probe").read_text()
        self.assertIn("printf '\\000wg_upload.conf'", probe)
        self.assertIn("probe fixed /upload /tmp/firmware.img 1", probe)
        self.assertIn("probe nul_prefix /upload /www/js/matemplateXcsv", probe)
        self.assertIn("probe feedback /logfeedback", probe)
        self.assertNotIn('name="sid"', probe)
        self.assertNotIn('name="file"', probe)
        guest = (HERE / "test-init").read_text()
        self.assertIn("content_by_lua_file /usr/share/gl-ngx/oui-upload.lua", guest)
        self.assertIn("content_by_lua_file /vm/upload-limited.lua", guest)
        self.assertIn("content_by_lua_file /vm/factory-upload.lua", guest)


class OperationChecks(unittest.TestCase):
    def test_success_reply_does_not_imply_a_write(self):
        old, new = {"result": False}, {"result": True}
        control = {"before": old, "reply": {"result": []}, "after": new}
        silent = dict(control, after=old)
        self.assertEqual(outcome(control, silent), "unchanged readback")
        self.assertEqual(outcome(control, control), "write/readback")
        with self.assertRaises(ValueError):
            outcome(silent, silent)

    def test_generated_identifier_must_match_readback(self):
        observed = {"reply": {"result": {"id": "group321"}},
                    "after": {"result": {"groups": [{"id": "group123"}, {"id": "group321"}]}}}
        value = normalize("parental-control.add_group", observed)
        groups = value["after"]["result"]["groups"]
        self.assertEqual(groups, [{"id": "group123"}, {"id": "<created>"}])

    def test_operation_transcript(self):
        log = ('WORKER 60001 1 2\nASSETS 370\nAUTH login\n'
               'OP test.get {"rpc":-32603}\nAUTH logout\nEND 60001 1 2\n')
        fixtures = {"test.get": {"candidate": {"rpc": -32603}}}

        def check(data):
            validate_operations("candidate", data, "60001 1 2", ["test.get"], fixtures)

        check(log)
        for bad in [log.replace("-32603", "-32602"), log.replace("test.get", "other"),
                    log.replace("AUTH logout", ""), log + "FAILED\n"]:
            with self.assertRaises(ValueError):
                check(bad)


if __name__ == "__main__":
    unittest.main()
