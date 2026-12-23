"""Run the preceding CLI contract against the new implementation and frozen inputs."""
from pathlib import Path
import shutil
import subprocess
import tempfile


def run(base):
    with tempfile.TemporaryDirectory() as folder:
        root = Path(folder)
        for name in ("Cargo.toml", "Cargo.lock", "rust-toolchain.toml"):
            shutil.copy(name, root)
        for name in ("src", "targets", "schemas"):
            shutil.copytree(name, root / name)
        names = subprocess.check_output(["git", "ls-tree", "-rz", "--name-only", base, "--",
                                         "tests/cli.rs", "tests/fixtures", "policies/examples"])
        for raw in filter(None, names.decode().split("\0")):
            path = root / raw
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(subprocess.check_output(["git", "show", base + ":" + raw]))
        output = subprocess.check_output(["cargo", "test", "--frozen", "--test", "cli"],
                                         cwd=root, text=True)
        if "test cli_contract ... ok" not in output:
            raise ValueError("Missing previous CLI contract result")
        print("Previous CLI contract", base, output.split("test result:")[-1].strip())
