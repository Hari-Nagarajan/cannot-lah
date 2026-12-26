"""Enable this repository's tracked hooks without replacing another hook."""
from pathlib import Path
import os
import subprocess
import sys


def install():
    for name in ("pre-commit", "pre-merge-commit", "commit-msg"):
        hook = Path(".githooks") / name
        if not hook.is_file() or not os.access(hook, os.X_OK):
            sys.exit(f"Missing executable {name} hook")
    existing = subprocess.run(["git", "config", "--get", "core.hooksPath"],
                              capture_output=True, text=True)
    if existing.returncode != 1 and existing.stdout.strip() != ".githooks":
        sys.exit("Existing core.hooksPath found. Preserve it and chain .githooks/pre-commit.")
    default = Path(subprocess.check_output(["git", "rev-parse", "--git-path", "hooks"], text=True).strip())
    if existing.returncode == 1 and any(p.is_file() and not p.name.endswith(".sample")
                                        and os.access(p, os.X_OK) for p in default.glob("*")):
        sys.exit("Existing Git hooks found. Preserve them and chain .githooks/pre-commit.")
    subprocess.run(["git", "config", "--local", "core.hooksPath", ".githooks"], check=True)
    print("Installed local Git hooks. Run make verify-staged to test the index.")


if __name__ == "__main__":
    install()
