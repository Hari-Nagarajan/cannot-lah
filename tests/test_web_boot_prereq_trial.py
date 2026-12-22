"""Host checks for the independent stage pin and failure cleanup path."""

from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch

from tools import web_boot_prereq_trial as trial


class PrerequisiteControllerTest(unittest.TestCase):
    def test_wrong_receipt_pin_stops_before_device_access(self):
        with tempfile.TemporaryDirectory() as directory:
            Path(directory, "receipt.json").write_text("{}")
            with self.assertRaisesRegex(trial.TrialError, "receipt pin mismatch"):
                trial.checked_stage(Path(directory), "0" * 64)

    def test_driver_failure_still_waits_for_watchdog_and_cleans_stage(self):
        work = "/tmp/cannotlah-web-boot.ABC123"
        before = {"route": "lan", "luci_packages": "21", "hash_network": "a", "hash_dhcp": "b",
                  "hash_oui-httpd": "c", "hash_nginx.conf": "d", "overlay_free_kib": "100000"}
        receipt = {key: "a" * 64 for key in
                   ("prerequisites_sha256", "manifest_sha256", "installer_sha256",
                    "watchdog_sha256", "trial_sha256")}
        for mode, returncode, output in (
            ("normal", 1, b"prerequisite_trial_install=verified"),
            ("crash", 0, b"prerequisite_trial_install=verified\nprerequisite_trial_driver_forced_crash=yes"),
            ("prepare", 0, b"prerequisite_trial_install=verified"),
            ("prepare-crash", 1, b"prerequisite_trial_install=verified\nprerequisite_trial_driver_forced_crash=yes"),
        ):
            with self.subTest(mode=mode):
                commands = []

                def fake_remote(_base, command, input_bytes=None, timeout=20, check=True):
                    commands.append(command)
                    if command.startswith("mktemp -d"):
                        return subprocess.CompletedProcess([], 0, (work + "\n").encode(), b"")
                    if "trial-remote.sh" in command and "sha256sum -c" in command:
                        return subprocess.CompletedProcess([], returncode, output, b"")
                    if command.startswith("if [ -f"):
                        return subprocess.CompletedProcess([], 0,
                            b"prerequisites=removed factory_nginx=running\n", b"")
                    if "service list" in command:
                        return subprocess.CompletedProcess([], 0, b"{}\n", b"")
                    return subprocess.CompletedProcess([], 0, b"", b"")

                with patch.object(trial, "remote", side_effect=fake_remote), \
                     patch.object(trial, "transfer_bytes", return_value=b"tar"), \
                     patch.object(trial, "snapshot", return_value=before), \
                     patch.object(trial, "authenticated_admin"):
                    with self.assertRaisesRegex(trial.TrialError, "watchdog restored factory state"):
                        trial.run_trial([], Path("/unused"), receipt, mode, before, Path("/unused-password"))
                self.assertTrue(any(command.startswith("if [ -f") for command in commands))
                self.assertTrue(any(command.startswith("rm -f") and "rmdir" in command for command in commands))

    def test_transfer_failure_removes_unarmed_staging_directory(self):
        work = "/tmp/cannotlah-web-boot.ABC123"
        commands = []

        def fake_remote(_base, command, input_bytes=None, timeout=20, check=True):
            commands.append(command)
            if command.startswith("mktemp -d"):
                return subprocess.CompletedProcess([], 0, (work + "\n").encode(), b"")
            if command.startswith("tar -xf"):
                raise trial.TrialError("transfer failed")
            return subprocess.CompletedProcess([], 0, b"", b"")

        with patch.object(trial, "remote", side_effect=fake_remote), \
             patch.object(trial, "transfer_bytes", return_value=b"tar"):
            with self.assertRaisesRegex(trial.TrialError, "transfer failed"):
                trial.run_trial([], Path("/unused"), {}, "normal", {}, Path("/unused-password"))
        self.assertTrue(any(command.startswith("rm -f") and "rmdir" in command for command in commands))
        self.assertFalse(any("sha256sum -c" in command for command in commands))


if __name__ == "__main__":
    unittest.main()
