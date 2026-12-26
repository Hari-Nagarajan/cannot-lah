"""Run the offline workflow against an immutable Git tree, without stashing."""
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import uuid


def git(*args, **kwargs):
    return subprocess.check_output(["git", *args], **kwargs).decode().strip()


def isolated_environment():
    # Git exports the caller's index (sometimes a temporary index) and worktree.
    env = {k: v for k, v in os.environ.items()
           if not k.startswith(("GIT_", "CANNOTLAH_", "PYTHON", "BASH_FUNC_", "RUST_TEST_"))
           and k not in ("MAKEFLAGS", "MFLAGS", "MAKEOVERRIDES", "GNUMAKEFLAGS",
                         "CARGO_TARGET_DIR", "FIRMWARE", "RUSTC_WRAPPER", "RUSTC_WORKSPACE_WRAPPER",
                         "RUSTFLAGS", "CARGO_ENCODED_RUSTFLAGS", "RUSTUP_TOOLCHAIN", "MAKEFILES", "MAKELEVEL", "MAKE", "BASH_ENV", "ENV")}
    env.update(CARGO_NET_OFFLINE="true", PYTHONDONTWRITEBYTECODE="1",
               GIT_CONFIG_NOSYSTEM="1", GIT_CONFIG_GLOBAL=os.devnull)
    local = Path.cwd() / ".tools"
    env["CANNOTLAH_SCANNER"] = str(local / "gitleaks.tar.gz")
    parent = subprocess.run(["git", "rev-parse", "--verify", "--quiet", "HEAD"],
                            text=True, capture_output=True)
    if parent.returncode == 0:
        env["CANNOTLAH_PARENT"] = parent.stdout.strip()
    if (local / "cargo/bin/cargo").is_file():
        env.update(CARGO_HOME=str(local / "cargo"), RUSTUP_HOME=str(local / "rustup"),
                   PATH=str(local / "cargo/bin") + os.pathsep + env["PATH"])
    return env


def entries(tree):
    raw = subprocess.check_output(["git", "ls-tree", "-rlz", tree])
    for row in raw.split(b"\0"):
        if not row:
            continue
        info, name = row.split(b"\t", 1)
        mode, kind, oid, size = info.split()
        if kind != b"blob" or mode not in (b"100644", b"100755") or int(size) > 2**20:
            raise ValueError(f"Unsupported link, submodule or large file: {os.fsdecode(name)}")
        yield name, mode == b"100755", oid.decode()


def check_snapshot(root, listing):
    digest = hashlib.sha256()
    for name, executable, oid in listing:
        path = root / os.fsdecode(name)
        if path.is_symlink() or not path.is_file() or bool(path.stat().st_mode & 0o111) != executable:
            raise ValueError(f"Wrong file or mode: {path}")
        data = path.read_bytes()
        algorithm = "sha1" if len(oid) == 40 else "sha256"
        if hashlib.new(algorithm, b"blob %d\0" % len(data) + data).hexdigest() != oid:
            raise ValueError(f"Checkout differs from staged bytes: {path}")
        digest.update(name + b"\0" + bytes([executable]))
        digest.update(hashlib.sha256(data).digest())
    return digest.hexdigest()


def check(tree):
    listing = sorted(entries(tree))
    env = isolated_environment()
    run = uuid.uuid4().hex
    env["CANNOTLAH_RUN_ID"] = run
    dest = Path("target/commit-checks")
    dest.mkdir(parents=True, exist_ok=True)
    log = dest / f"{run}.log"
    print(f"Testing staged tree {tree} with make verify. Log in {log}", flush=True)
    with tempfile.TemporaryDirectory() as folder:
        root = Path(folder)
        env["GIT_ALTERNATE_OBJECT_DIRECTORIES"] = git("rev-parse", "--path-format=absolute",
                                                      "--git-path", "objects")
        git("init", "-q", "--template=", "--object-format=" + git("rev-parse", "--show-object-format"),
            cwd=root, env=env)
        git("read-tree", "--reset", "-u", tree, cwd=root, env=env)
        source = check_snapshot(root, listing)
        log.touch(mode=0o600, exist_ok=False)
        with log.open("w") as stream:
            result = subprocess.run(["make", "verify"], cwd=root, env=env, stdin=subprocess.DEVNULL,
                                    stdout=stream, stderr=subprocess.STDOUT)
        if result.returncode:
            # Keep raw compiler and test diagnostics in the owner-only log.
            print("Check the private log for diagnostics.", file=sys.stderr)
            raise ValueError(f"Staged verification failed. See {log}")
        # Load the same evidence validator used by cannotlah-dev from the tested tree.
        sys.path.insert(0, str(root / "tools"))
        import verify
        path = root / "target/verification.json"
        if check_snapshot(root, listing) != source or not verify.host_result(path, run, source, "verify"):
            raise ValueError("Missing or inconsistent staged verification evidence")
        report = json.loads(path.read_text())
        report["git_tree"] = tree
        report["parent_at_check"] = verify.revision()
        if git("write-tree") != tree:
            raise ValueError("The staged files changed during testing. Retry the commit.")
        evidence = dest / f"{run}.json"
        evidence.touch(mode=0o600, exist_ok=False)
        evidence.write_text(json.dumps(report, indent=2) + "\n")
        print(f"Staged verification passed. Evidence in {evidence}")


if __name__ == "__main__":
    try:
        check(sys.argv[1])
    except (OSError, ValueError, KeyError, subprocess.CalledProcessError) as error:
        sys.exit(f"Commit blocked: {error}")
