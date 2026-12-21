"""Pin the rendered pre-input Lua hook to the reviewed CannotLah template."""

import hashlib
from pathlib import Path
import subprocess
import unittest


ROOT = Path(__file__).resolve().parent.parent
TEMPLATE = ROOT / "targets/gl-mt3000/worker-init.lua.in"
WORK = "/tmp/cannotlah-webpath.ABC123"
RENDERED_DIGEST = "5cc7f5c21424b6ea653ab9b57973f821d64d65b6271f65ab7597d1e08e8cf481"


def render(config):
    return subprocess.check_output([
        "sed", "-e", f"s#__CANNOTLAH_WORK__#{WORK}#g",
        "-e", f"s#__CANNOTLAH_CONFIG__#{config}#g", str(TEMPLATE),
    ])


class WorkerInitTest(unittest.TestCase):
    def test_normal_render_preserves_reviewed_hook(self):
        rendered = render(WORK + "/config")
        self.assertEqual(hashlib.sha256(rendered).hexdigest(), RENDERED_DIGEST)
        self.assertLess(rendered.index(b"package.loadlib"), rendered.index(b"io.popen ="))
        self.assertLess(rendered.index(b"install(\""), rendered.index(b"io.popen ="))
        self.assertNotIn(b"__CANNOTLAH_", rendered)

    def test_invalid_config_source_is_still_selectable_for_failure_trial(self):
        rendered = render(WORK + "/invalid-config-source")
        self.assertIn(b'install("' + WORK.encode() + b'/invalid-config-source")', rendered)
        self.assertNotIn(b"__CANNOTLAH_", rendered)


if __name__ == "__main__":
    unittest.main()
