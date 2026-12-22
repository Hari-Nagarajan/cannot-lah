"""Structural checks for the offline procd init template, not a device boot test."""

from pathlib import Path
import subprocess
import unittest


TEMPLATE = Path(__file__).resolve().parent.parent / "targets/gl-mt3000/nginx-procd.init.in"


class WebBootInitTest(unittest.TestCase):
    def test_template_checks_independent_pins_and_only_registers_runner(self):
        source = TEMPLATE.read_text()
        self.assertEqual(source.count("__CANNOTLAH_MANIFEST_SHA256__"), 1)
        self.assertEqual(source.count("__CANNOTLAH_VERIFIER_SHA256__"), 1)
        self.assertIn("factory_sha256=4b002d05d2f2c31e56ae29057e7b7d96a916398399c179c906ae9aecbfdc2340", source)
        self.assertIn(". \"$factory_init\"", source)
        self.assertIn("procd_set_param command \"$install_dir/boot-runner\"", source)
        self.assertIn("procd_set_param file /etc/nginx/nginx.conf", source)
        self.assertIn("procd_set_param respawn 5 5 -1", source)
        self.assertNotIn("/usr/sbin/nginx", source)
        rendered = source.replace("__CANNOTLAH_MANIFEST_SHA256__", "a" * 64)
        rendered = rendered.replace("__CANNOTLAH_VERIFIER_SHA256__", "b" * 64)
        self.assertNotIn("__CANNOTLAH_", rendered)
        subprocess.run(["sh", "-n"], input=rendered, text=True, check=True)


if __name__ == "__main__":
    unittest.main()
