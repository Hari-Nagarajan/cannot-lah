"""Pinned local image check; CI has no firmware image and skips that branch."""

from pathlib import Path
import hashlib
import json
import tarfile
import tempfile
import unittest

from tools import extract_factory_nginx


ROOT = Path(__file__).resolve().parent.parent
FIRMWARE = ROOT / "target/firmware-mt3000-op24-beta1.bin"
PINS = {
    "usr/share/gl-ngx/oui-access.lua": "58a1c81330bbb382a0f90b2690f562e2cc006a4a8ddf8f549a0ea72e50868de5",
    "usr/share/gl-ngx/oui-rpc.lua": "47c2ce27ceb40d7861692f9ecc418e490d63f7f720a7c486f5463e7cbe3c4823",
    "usr/share/gl-ngx/oui-init.lua": "8da3b3231effe5c23afee95215e45a20621cdec3875bce0040aa746db8a5ea47",
    "usr/lib/lua/oui/ubus.lua": "dcb3d1d98c1d4f878433e5338756ea470fbe0fe608549b78883adad0fae6e535",
    "usr/lib/lua/oui/rpc.lua": "aa159dd603cb0ba1bf4f4b2efefa608133c9ec06e75709df2e0b3308554148b2",
    "usr/share/gl-eth-ports.json": "4a10be017707a7ac901779ae200ad6cbf58ce7e30b892c470e634f0c7b5ea5a6",
    "etc/nginx/mime.types": "6f95d1d7d75e3c072907d845622a69d23110d1266c16ff122b3109b8b21f3ae9",
    "etc/nginx/fastcgi_params": "f37852d0113de30fa6bfc3d9b180ef99383c06739530dd482a8538503afd5a58",
}


class FactoryInitExtractionTest(unittest.TestCase):
    def test_rejects_a_different_firmware_before_writing(self):
        with tempfile.TemporaryDirectory() as directory:
            source = Path(directory) / "wrong.bin"
            output = Path(directory) / "nginx.init"
            source.write_bytes(b"wrong firmware")
            with self.assertRaises(ValueError):
                extract_factory_nginx.extract(source, output)
            self.assertFalse(output.exists())

    @unittest.skipUnless(FIRMWARE.exists(), "pinned local firmware image unavailable")
    def test_pinned_firmware_yields_exact_factory_init(self):
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory) / "nginx.init"
            digest = extract_factory_nginx.extract(FIRMWARE, output)
            self.assertEqual(digest, extract_factory_nginx.INIT_SHA256)
            contents = output.read_bytes()
            self.assertEqual(len(contents), 536)
            self.assertIn(b"wait_for_wifi_ready", contents)
            self.assertIn(b"/etc/init.d/nginx start", contents)
            self.assertIn(b"procd_set_param respawn 5 5 -1", contents)

    @unittest.skipUnless(FIRMWARE.exists(), "pinned local firmware image unavailable")
    def test_preparer_factory_inputs_match_pinned_image(self):
        with tarfile.open(FIRMWARE) as archive:
            image = archive.extractfile(extract_factory_nginx.ROOT_MEMBER).read()
        reader = extract_factory_nginx.PinnedSquashfs(image)
        preparer = (ROOT / "targets/gl-mt3000/web-boot-prepare.rs").read_text()
        for path, digest in PINS.items():
            with self.subTest(path=path):
                data = reader.read_small_file(path)
                self.assertEqual(hashlib.sha256(data).hexdigest(), digest)
                self.assertIn(digest, preparer)
        self.assertEqual(reader.read_small_file("usr/lib/lua/oui/ubus.lua").count(
            b"/var/run/ngx-ubus-proxy.sock"), 1)
        rpc = reader.read_small_file("usr/lib/lua/oui/rpc.lua")
        self.assertEqual(rpc.count(b"uci.cursor()"), 1)
        self.assertEqual(rpc.count(b'local script = "/usr/lib/oui-httpd/rpc/" .. object'), 1)
        self.assertEqual(json.loads(reader.read_small_file("usr/share/gl-eth-ports.json"))["mt3000"], {
            "wan": {"port": "eth0", "silk": "WAN"},
            "lan": [{"name": "lan", "port": "eth1", "silk": "LAN"}],
        })

    @unittest.skipUnless(FIRMWARE.exists(), "pinned local firmware image unavailable")
    def test_factory_procd_stop_and_reload_contract(self):
        with tarfile.open(FIRMWARE) as archive:
            image = archive.extractfile(extract_factory_nginx.ROOT_MEMBER).read()
        reader = extract_factory_nginx.PinnedSquashfs(image)
        rc = reader.read_small_file("etc/rc.common")
        procd = reader.read_small_file("lib/functions/procd.sh")
        self.assertEqual(hashlib.sha256(rc).hexdigest(),
                         "dd8ae95c78d10cccf78cb487874f163ace4c1ee14dace05fe28393b19ba639e4")
        self.assertEqual(hashlib.sha256(procd).hexdigest(),
                         "41da6baa59cf7043163b9ecf4a89596df4a08e038df53c3485bc3d771bf9f5a9")
        self.assertIn(b'stop_service "$@"\n\t\tprocd_kill', rc)
        self.assertIn(b'reload_service "$@"', rc)
        self.assertIn(b'_procd_ubus_call delete', procd)
        init = (ROOT / "targets/gl-mt3000/nginx-procd.init.in").read_bytes()
        self.assertIn(b'reload_service() {\n    stop\n    start\n}', init)


if __name__ == "__main__":
    unittest.main()
