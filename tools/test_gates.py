import subprocess
import unittest
from unittest.mock import patch

import recovery
import verify
from line_coverage import check_floor


class Gates(unittest.TestCase):
    def test_release_requires_clean_commit(self):
        for commit, dirty in [(None, False), ("abc", True)]:
            with self.assertRaises(ValueError):
                verify.require_clean(commit, dirty)
        with self.assertRaises(ValueError):
            verify.package(None, {"passed": False, "mode": "release"})

    def test_failure_stops_sequence(self):
        report = {"steps": []}
        with patch("builtins.print"), patch("verify.subprocess.run", return_value=subprocess.CompletedProcess(
                ["make", "gates"], 2, stdout="bad input")) as run:
            with self.assertRaises(subprocess.CalledProcessError):
                verify.run_steps(report, ".")
            self.assertEqual(run.call_count, 1)
            self.assertEqual(report["steps"][0]["exit_code"], 2)

    def test_floor(self):
        check_floor({"covered": 76, "count": 100})
        for n, total in [(75, 100), (0, 0)]:
            with self.assertRaises(ValueError):
                check_floor({"covered": n, "count": total})

    def test_health(self):
        for result, extra in [("restored", "original_state"), ("committed", "commit_authorized")]:
            checks = dict.fromkeys(recovery.HEALTH | {"cleanup", extra}, True)
            record = dict(result=result, checks=checks, elapsed_ms=30, deadline_ms=40)
            recovery.validate(record)
            for name in checks:
                with self.assertRaises(ValueError):
                    recovery.validate(dict(record, checks={**checks, name: None}))
            with self.assertRaises(ValueError):
                recovery.validate(dict(record, elapsed_ms=41))

    def test_recovery_deadline(self):
        for phase in ("initial", "armed", "pending", "healthy", "abandoned"):
            self.assertEqual(list(recovery.transitions(phase, 1)), [("expire", "restored")])

    def test_bad_model(self):
        for bad_edge in [("modify", "pending"), ("authorized commit", "committed"),
                         ("stall", "abandoned")]:
            def broken(phase, ticks):
                yield from recovery.transitions(phase, ticks)
                if phase in ("initial", "abandoned"):
                    yield bad_edge
            with self.assertRaises(ValueError):
                recovery.explore(broken)


if __name__ == "__main__":
    unittest.main()
