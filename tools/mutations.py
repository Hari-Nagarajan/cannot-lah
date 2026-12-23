"""A mutant counts only if the designated test passes first and then fails."""
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile

# File, original, replacement, exact test.
CASES = [
    ("targets/gl-mt3000/recovery.rs", "fs::rename(&staging, path)", "fs::rename(&staging, &staging)",
     "recovery::restore_preserves_foreign_staging_files_and_rejects_links"),
    ("targets/gl-mt3000/broker_operation.rs", "let [op] = code;", "let op = b'J';",
     "broker_operation::worker_frames_are_checked_before_dispatch"),
    ("src/events.rs", "(1..=64).contains", "(1..=65).contains",
     "events::tests::rejects_invalid_fields"),
    ("src/events.rs", "buf.len() > MAX_LINE", "buf.len() >= MAX_LINE",
     "events::tests::bounded_lines"),
    ("src/policy.rs", "|| self.model != MODEL", "",
     "no_silent_downgrade_or_unfrozen_audit"),
    ("src/policy.rs", "s != hash", "s.is_empty()",
     "no_silent_downgrade_or_unfrozen_audit"),
    ("src/audit.rs", 'return (\n                "violation",',
     'return (\n                "expected",', "withheld_outcomes_are_distinct"),
    ("src/audit.rs", "fw != policy.firmware", "fw == policy.firmware",
     "incomplete_or_unscoped_is_indeterminate"),
    ("targets/gl-mt3000/luci-restore.rs", "open(8080) && open(8443)",
     "open(8080) || open(8443)", "tests::both_listeners_must_return"),
    ("tools/recovery.py", "elapsed <= limit", "elapsed <= limit + 1",
     "test_health"),
    ("tools/recovery.py", 'if ticks == 1:', 'if ticks == 0:',
     "test_recovery_deadline"),
]


def exercise(root, source, test, mutant):
    python = source.endswith(".py")
    if python:
        command = [sys.executable, "-B", "tools/test_gates.py", "-v", "Gates." + test]
    else:
        suite = ["--bin", "cannotlah"] if "::" in test else ["--test", "cli"]
        if source.endswith("recovery.rs"):
            suite = ["--lib"]
        if source.endswith("broker_operation.rs"):
            suite = ["--bin", "cannotlah-ubus-broker"]
        if source.endswith("luci-restore.rs"):
            suite = ["--bin", "cannotlah-luci-restore"]
        command = ["cargo", "test", "--frozen", *suite, test, "--", "--exact"]
    env = os.environ.copy()
    env.pop("CARGO_TARGET_DIR", None)
    result = subprocess.run(command, cwd=root, text=True, env=env,
                            stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    if python:
        expected = "FAILED (failures=1)" if mutant else "OK"
        valid = (result.returncode == int(mutant) and "Ran 1 test" in result.stdout
                 and result.stdout.strip().endswith(expected) and test in result.stdout)
    else:
        expected = "FAILED" if mutant else "ok"
        valid = (result.returncode == (101 if mutant else 0)
                 and f"test {test} ... {expected}" in result.stdout.splitlines())
    if not valid:
        raise RuntimeError(f"Expected {test} to report {expected}\n{result.stdout}")
    print(source, test, "mutant rejected" if mutant else "baseline passed")


def main():
    with tempfile.TemporaryDirectory() as directory:
        root = Path(directory)
        for name in ("Cargo.toml", "Cargo.lock", "rust-toolchain.toml"):
            shutil.copy(name, root)
        for name in ("src", "schemas", "tests/fixtures", "policies/examples", "targets", "tools"):
            shutil.copytree(name, root / name, ignore=shutil.ignore_patterns("__pycache__"))
        shutil.copy("tests/cli.rs", root / "tests")
        for source, before, after, test in CASES:
            path = root / source
            original = path.read_text()
            if original.count(before) != 1:
                raise ValueError(f"Stale mutation: {before}")
            exercise(root, source, test, False)
            path.write_text(original.replace(before, after))
            exercise(root, source, test, True)
            path.write_text(original)


if __name__ == "__main__":
    main()
