"""Exercise the offline stage with a synthetic verifier and init fixture."""

import hashlib
import stat
from pathlib import Path
import tarfile
import tempfile
import unittest
from unittest.mock import patch

from tools import web_boot_bundle, web_boot_stage


def sha(data):
    return hashlib.sha256(data).hexdigest()


class WebBootStageTest(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.verifier = b"\x7fELF" + bytes(14) + b"\xb7\0" + b"synthetic-verifier"
        (self.root / "boot-verify").write_bytes(self.verifier)
        self.factory = b"#!/bin/sh /etc/rc.common\nSTART=80\n"
        (self.root / "factory.init").write_bytes(self.factory)
        self.bundle = self.root / "bundle.tar"
        web_boot_bundle.build(self.root, self.bundle, {"boot-verify": "boot-verify"})

    def test_stage_has_independent_init_pins_and_root_metadata(self):
        with patch.object(web_boot_bundle, "FILES", {"boot-verify": "boot-verify"}):
            receipt = web_boot_stage.stage(
                self.bundle, sha(self.bundle.read_bytes()), self.root / "factory.init",
                self.root / "staged", factory_sha=sha(self.factory),
            )
        self.assertEqual(receipt["file_count"], 4)
        self.assertEqual(receipt["verifier_sha256"], sha(self.verifier))
        init = (self.root / "staged/nginx.init").read_bytes()
        self.assertEqual(stat.S_IMODE((self.root / "staged/nginx.init").stat().st_mode), 0o600)
        self.assertEqual(receipt["switch_init_sha256"], sha(init))
        self.assertEqual(receipt["switch_path"], "/etc/init.d/nginx")
        self.assertEqual(receipt["installer_sha256"],
                         sha((self.root / "staged/install-prerequisites.sh").read_bytes()))
        self.assertEqual(receipt["remover_sha256"],
                         sha((self.root / "staged/remove-prerequisites.sh").read_bytes()))
        self.assertEqual(receipt["watchdog_sha256"],
                         sha((self.root / "staged/watchdog.sh").read_bytes()))
        self.assertEqual(receipt["trial_sha256"],
                         sha((self.root / "staged/trial-remote.sh").read_bytes()))
        with tarfile.open(self.root / "staged/prerequisites.tar") as archive:
            names = set(archive.getnames())
            self.assertFalse(names.intersection({"etc", "etc/init.d", "usr", "usr/lib"}))
            self.assertNotIn("etc/init.d/nginx", names)
            self.assertIn("usr/lib/cannotlah", names)
            self.assertIn("usr/lib/cannotlah/web-boot-v1", names)
            self.assertIn("usr/lib/cannotlah/factory-nginx.init", names)
            self.assertIn("usr/lib/cannotlah/rollback-nginx.sh", names)
            self.assertIn("usr/lib/cannotlah/web-boot-v1/boot-verify", names)
            self.assertIn("usr/lib/cannotlah/web-boot-v1/manifest.json", names)
            self.assertTrue(all(entry.uid == entry.gid == 0 and entry.mtime == 0
                                for entry in archive.getmembers()))
            self.assertEqual(sha((self.root / "staged/prerequisites.tar").read_bytes()),
                             receipt["prerequisites_sha256"])
            self.assertIn("manifest_sha256=" + receipt["manifest_sha256"], init.decode())
            self.assertIn("verifier_sha256=" + sha(self.verifier), init.decode())

    def test_bad_independent_pin_creates_no_stage(self):
        with self.assertRaises(ValueError):
            web_boot_stage.stage(self.bundle, "0" * 64, self.root / "factory.init",
                                 self.root / "staged", factory_sha=sha(self.factory))
        self.assertFalse((self.root / "staged").exists())


if __name__ == "__main__":
    unittest.main()
