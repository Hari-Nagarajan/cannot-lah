"""Pin the reviewed adapters after the CannotLah namespace change."""

import hashlib
from pathlib import Path
import unittest


ROOT = Path(__file__).resolve().parent.parent / "targets/gl-mt3000"
PINS = {
    "ui": "1ee7eb195fe2c8ad6cecec3d2982dd9389c055415d3fd5e4ba5b84bda4779d44",
    "dns": "2f17606243c39fe954b097b3ab73d51d7946960e291c33a5d71eb6007d4e8a7d",
    "edgerouter": "11e26896cf1537d7e706a0468080b028cd2298ad9984230e4a4b37e28295fb35",
    "upgrade-base": "e8998c8d3eea52b496170804732863c24f4095f59662987c6f3103584099f877",
    "upgrade-online": "7b1e3e8c265938c61994865abbd18d15539837e631d9e5c98c71bd0875f24e2e",
    "oui-iwinfo": "d1d86a9269dd8ce282bb9f2d3279727e9e7ef4503965b2850c241eb015115d7c",
    "oui-utils": "966023f478c09082e5c32841547c019607e48853138867bc2c1e190c5a5bb4d9",
}


class PanelAdaptersTest(unittest.TestCase):
    def test_extracted_base_handlers_keep_reviewed_bytes(self):
        for name, expected in PINS.items():
            with self.subTest(name=name):
                filename = name if name.startswith(("upgrade-", "oui-")) else f"{name}-override"
                suffix = ".lua.in" if name == "oui-utils" else ".lua"
                actual = hashlib.sha256((ROOT / f"{filename}{suffix}").read_bytes()).hexdigest()
                self.assertEqual(actual, expected)

    def test_oui_utils_runtime_projection(self):
        template = (ROOT / "oui-utils.lua.in").read_text()
        runtime = "/tmp/cannotlah-webpath.ABC123"
        rendered = template.replace("__CANNOTLAH_WORK__", runtime)
        self.assertIn(f"{runtime}/gl-eth-ports.json", rendered)
        self.assertNotIn("__CANNOTLAH_WORK__", rendered)


if __name__ == "__main__":
    unittest.main()
