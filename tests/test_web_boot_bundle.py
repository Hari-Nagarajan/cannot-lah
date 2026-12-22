"""Offline integrity checks for the web boot staging artifact."""

import importlib.util
import io
from pathlib import Path
import tarfile
import tempfile
import unittest


SCRIPT = Path(__file__).resolve().parent.parent / "tools" / "web_boot_bundle.py"
SPEC = importlib.util.spec_from_file_location("web_boot_bundle", SCRIPT)
bundle = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(bundle)
ARM = b"\x7fELF" + b"\0" * 14 + b"\xb7\0" + b"payload"


class BundleTest(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.output = self.root / "bundle.tar"
        self.sources = {"launcher": "launcher", "ws-limited.lua": "ws-limited.lua"}
        (self.root / "launcher").write_bytes(ARM)
        (self.root / "ws-limited.lua").write_text("return {}\n")

    def test_repeatable_and_verified(self):
        bundle.build(self.root, self.output, self.sources)
        first = self.output.read_bytes()
        self.assertEqual(set(bundle.verify(self.output, set(self.sources))["files"]), set(self.sources))
        bundle.build(self.root, self.output, self.sources)
        self.assertEqual(first, self.output.read_bytes())

    def test_reject_symlink_source(self):
        (self.root / "launcher").unlink()
        (self.root / "launcher").symlink_to("ws-limited.lua")
        with self.assertRaisesRegex(ValueError, "symlink"):
            bundle.build(self.root, self.output, self.sources)

    def test_reject_tampered_payload(self):
        bundle.build(self.root, self.output, self.sources)
        with tarfile.open(self.output, "a") as archive:
            entry = tarfile.TarInfo("extra")
            entry.size = 1
            archive.addfile(entry, io.BytesIO(b"x"))
        with self.assertRaisesRegex(ValueError, "extra"):
            bundle.verify(self.output, set(self.sources))

    def test_reject_payload_change_with_original_manifest(self):
        bundle.build(self.root, self.output, self.sources)
        changed = self.root / "changed.tar"
        with tarfile.open(self.output) as original, tarfile.open(changed, "w") as altered:
            for entry in original.getmembers():
                blob = original.extractfile(entry).read()
                if entry.name == "ws-limited.lua":
                    blob = b"return {x=1}\n"
                    entry.size = len(blob)
                altered.addfile(entry, io.BytesIO(blob))
        with self.assertRaisesRegex(ValueError, "manifest mismatch"):
            bundle.verify(changed, set(self.sources))

    def test_reject_wrong_architecture(self):
        (self.root / "launcher").write_bytes(b"not an ELF")
        with self.assertRaisesRegex(ValueError, "AArch64"):
            bundle.build(self.root, self.output, self.sources)


if __name__ == "__main__":
    unittest.main()
