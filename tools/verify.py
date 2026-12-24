"""Host verification and clean Git release of cannotlah only."""
from collections import Counter
import re
import hashlib
import json
import math
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import tarfile
import time
import uuid

if __package__:
    from .line_coverage import PANEL, check_floor
else:
    from line_coverage import PANEL, check_floor

TARGET = Path("target")
STEPS = [
    ["make", "gates"],
    ["make", "check", "evaluate", "arm64", "trace-build", "web-boot-bundle"],
    ["make", "coverage"],
    ["make", "mutations"],
]


def git(*args):
    return subprocess.check_output(["git", *args]).decode().strip()


def revision():
    result = subprocess.run(["git", "rev-parse", "--verify", "--quiet", "HEAD"],
                            stdout=subprocess.PIPE, text=True)
    return result.stdout.strip() or None


def fingerprint(root=Path(".")):
    paths = subprocess.check_output(["git", "ls-files", "--cached", "--others",
                                     "--exclude-standard", "-z"], cwd=root).split(b"\0")
    result = hashlib.sha256()
    for name in sorted(set(filter(None, paths))):
        path = root / os.fsdecode(name)
        if path.is_file():
            result.update(name + b"\0" + bytes([bool(path.stat().st_mode & 0o111)]))
            result.update(hashlib.sha256(path.read_bytes()).digest())
    return result.hexdigest()


def require_clean(commit, dirty):
    if not commit or dirty:
        raise ValueError("A clean committed checkout is required. Use make verify for work in progress.")


def host_result(path, run_id, source, suite):
    """Accept only measurements for this invocation and source snapshot."""
    try:
        record = json.loads(path.read_text())
        if record["run_id"] != run_id or record["source_sha256"] != source:
            return None
        lines = record["cli_lines"]
        panel = record["panel_lines"]
        if not isinstance(panel, dict) or set(panel) != set(PANEL):
            return None
        for metric in [lines, *panel.values()]:
            n, covered, percent = metric["count"], metric["covered"], metric["percent"]
            if (type(n) is not int or type(covered) is not int or not 0 < covered <= n
                    or type(percent) not in (int, float)
                    or not math.isclose(percent, 100 * covered / n, abs_tol=0.0001)):
                return None
        check_floor(lines)
        result = {"cli_lines": lines, "panel_lines": panel}
        if suite == "verify":
            steps = record["steps"]
            if (record["mode"] != suite or record["passed"] is not True
                    or [step["command"] for step in steps] != STEPS
                    or type(steps[1].get("cargo_tests")) is not int or steps[1]["cargo_tests"] <= 0
                    or any(type(step["exit_code"]) is not int or step["exit_code"] for step in steps)):
                return None
            result["steps"] = [{k: v for k, v in step.items() if k != "output"} for step in steps]
        return result
    except (OSError, KeyError, TypeError, ValueError, OverflowError):
        return None


def check_execution(listing, output):
    expected = Counter(re.findall(r"^(\S+): test$", listing, re.M))
    passed = Counter(re.findall(r"^test (\S+) \.\.\. ok$", output, re.M))
    if not expected or expected - passed:
        raise ValueError(f"Missing Cargo test results: {sorted((expected - passed).elements())}")
    return sum(expected.values())


def run_steps(report, root):
    env = os.environ.copy()
    for key in ("MAKEFLAGS", "MFLAGS", "MAKEOVERRIDES", "GNUMAKEFLAGS", "CARGO_TARGET_DIR"):
        env.pop(key, None)
    for command in STEPS:
        step = {"command": command}
        report["steps"].append(step)
        start = time.monotonic()
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "coverage.json"
            coverage = command == ["make", "coverage"]
            local = env.copy()
            if coverage:
                local.update(CANNOTLAH_RUN_ID=report["run_id"], CANNOTLAH_COVERAGE_RESULT=str(path))
            result = subprocess.run(command, cwd=root, env=local, stdout=subprocess.PIPE,
                                    stderr=subprocess.STDOUT, text=True)
            print(result.stdout, end="", flush=True)
            step.update(output=result.stdout, exit_code=result.returncode,
                        seconds=round(time.monotonic() - start, 3))
            result.check_returncode()
            if "check" in command:
                from scanner import artifacts
                artifacts([root / p for p in ("target/web-boot-bundle.tar", "bin/cannotlah",
                                               "target/aarch64-unknown-linux-musl/release/cannotlah",
                                               "target/trace-test")])
                listing = subprocess.check_output(["cargo", "test", "--frozen", "--all-targets",
                                                   "--", "--list"], cwd=root, env=local, text=True)
                step["cargo_tests"] = check_execution(listing, result.stdout)
            if coverage:
                measured = host_result(path, report["run_id"], report["source_sha256"], "coverage")
                if not measured:
                    raise ValueError("Missing or invalid coverage evidence")
                report.update(measured)


def verify_archive(path, report, hashes):
    binaries = ("cannotlah-arm64", "cannotlah-host")
    with tarfile.open(path, "r:gz") as archive:
        if sorted(archive.getnames()) != sorted(["SHA256SUMS", "verification.json", *binaries]):
            raise ValueError("Unexpected archive members")
        for member in archive.getmembers():
            if not member.isfile() or (member.name in binaries and not member.mode & 0o111):
                raise ValueError("Wrong release file type or permissions")
        actual = "".join(hashlib.sha256(archive.extractfile(name).read()).hexdigest()
                         + "  " + name + "\n" for name in binaries)
        if (actual != hashes or archive.extractfile("SHA256SUMS").read() != hashes.encode()
                or json.load(archive.extractfile("verification.json")) != report):
            raise ValueError("Release contents do not match the verified build")


def package(root, report):
    if not report["passed"] or report["mode"] != "release":
        raise ValueError("Unverified release")
    dest = TARGET / "dist"
    dest.mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(dir=dest) as directory:
        stage = Path(directory)
        for name, source in [("cannotlah-host", "bin/cannotlah"),
                             ("cannotlah-arm64", "target/aarch64-unknown-linux-musl/release/cannotlah")]:
            shutil.copy(root / source, stage / name)
        hashes = "".join(f"{hashlib.sha256(p.read_bytes()).hexdigest()}  {p.name}\n"
                         for p in sorted(stage.iterdir()))
        (stage / "SHA256SUMS").write_text(hashes)
        (stage / "verification.json").write_text(json.dumps(report, indent=2))
        with tarfile.open(stage / "release.tar.gz", "w:gz") as archive:
            for name in ("cannotlah-host", "cannotlah-arm64", "SHA256SUMS", "verification.json"):
                archive.add(stage / name, arcname=name)
        verify_archive(stage / "release.tar.gz", report, hashes)
        from scanner import artifacts
        artifacts([stage / "release.tar.gz"])
        artifact = dest / f"cannotlah-{report['commit']}.tar.gz"
        (stage / "release.tar.gz").replace(artifact)
        print(artifact)


def main(mode):
    TARGET.mkdir(exist_ok=True)
    report = {"mode": mode, "passed": False, "steps": [], "scope": "host and ARM64 build only",
              "evidence_version": 1, "outcomes": dict(host="untested", arm64="untested",
                                                      device="skipped", firmware="skipped")}
    report["run_id"] = os.environ.get("CANNOTLAH_RUN_ID", uuid.uuid4().hex)
    evidence = TARGET / "verification.json"
    evidence.unlink(missing_ok=True)
    try:
        commit = revision()
        dirty = bool(git("status", "--porcelain", "--untracked-files=all"))
        os.environ.setdefault("CANNOTLAH_SCANNER", str(Path(".tools/gitleaks.tar.gz").resolve()))
        if commit and dirty:
            base = commit
        elif commit:
            parent = subprocess.run(["git", "rev-parse", "--verify", "--quiet", "HEAD^"],
                                    capture_output=True, text=True)
            base = parent.stdout.strip()
        else:
            base = os.environ.get("CANNOTLAH_PARENT")
        if base:
            os.environ["CANNOTLAH_PARENT"] = base
        else:
            os.environ.pop("CANNOTLAH_PARENT", None)
        report.update(baseline=base, commit=commit, dirty=dirty, source_sha256=fingerprint(),
                      compiler=subprocess.check_output(["rustc", "-Vv"], text=True))
        with tempfile.TemporaryDirectory() as directory:
            root = Path.cwd()
            if mode != "verify":
                require_clean(commit, dirty)
                root = Path(directory) / "checkout"
                subprocess.run(["git", "clone", "--quiet", "--no-checkout", "--no-hardlinks",
                                ".", root], check=True)
                subprocess.run(["git", "checkout", "--quiet", "--detach", commit], cwd=root, check=True)
            if base and subprocess.run(["git", "cat-file", "-e", base + ":tools/regression.py"],
                                       stderr=subprocess.DEVNULL).returncode == 0:
                guard = git("show", base + ":tools/regression.py")
                subprocess.run([sys.executable, "-I", "-B", "-c", guard, base], cwd=root, check=True)
            run_steps(report, root)
            if fingerprint() != report["source_sha256"] or revision() != commit:
                raise ValueError("Source changed during verification")
            report["outcomes"].update(host="verified", arm64="verified")
            report["passed"] = True
            if mode == "release":
                package(root, report)
    except BaseException as error:
        report["outcomes"]["host"] = "failed"
        report.update(passed=False, error=str(error))
        raise
    finally:
        evidence.write_text(json.dumps(report, indent=2) + "\n")


if __name__ == "__main__":
    try:
        main(sys.argv[1])
    except (ValueError, subprocess.CalledProcessError) as error:
        sys.exit(str(error))
