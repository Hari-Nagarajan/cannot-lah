"""Measure production CLI lines exercised by subprocess integration tests."""
import json
import os
from pathlib import Path
import subprocess
import tempfile


def check_floor(lines, minimum=76):
    if not lines["count"] or 100 * lines["covered"] < minimum * lines["count"]:
        raise ValueError(f"cannotlah line coverage below {minimum}%: {lines}")


# Measure the modules with native host tests separately from CLI behavior.
PANEL = ("panel_network.rs", "bus.rs", "broker_operation.rs", "worker_message.rs",
         "ubus-broker.rs", "web-boot-supervisor.rs", "web-boot-runner.rs", "recovery.rs")


def panel_coverage(dest, llvm):
    with tempfile.TemporaryDirectory(dir=dest) as folder:
        work = Path(folder)
        env = dict(os.environ, RUSTFLAGS="-C instrument-coverage",
                   LLVM_PROFILE_FILE=str(work / "%p-%m.profraw"))
        env.pop("CARGO_ENCODED_RUSTFLAGS", None)
        build = subprocess.check_output([
            "cargo", "test", "--frozen", "--target-dir", dest, "--no-run", "--message-format=json",
            "--lib", "--bin", "cannotlah-ubus-broker", "--bin", "cannotlah-web-boot-supervisor",
            "--bin", "cannotlah-web-boot-runner"], env=env, text=True)
        executables = [row["executable"] for row in map(json.loads, build.splitlines())
                       if row.get("executable") and row["profile"]["test"]]
        if len(executables) != 4:
            raise ValueError("Missing instrumented panel tests")
        for binary in executables:
            subprocess.run([binary, "--quiet"], env=env, check=True)
        profile = work / "panel.profdata"
        subprocess.run([llvm / "llvm-profdata", "merge", "-sparse",
                        *work.glob("*.profraw"), "-o", profile], check=True)
        objects = [flag for binary in executables for flag in ("-object", binary)]
        report = json.loads(subprocess.check_output([
            llvm / "llvm-cov", "export", "-summary-only", "-instr-profile", profile, *objects]))
        target = Path("targets/gl-mt3000").resolve()
        lines = {Path(f["filename"]).name: f["summary"]["lines"]
                 for f in report["data"][0]["files"]
                 if Path(f["filename"]).resolve().parent == target and Path(f["filename"]).name in PANEL}
        if set(lines) != set(PANEL) or any(not r["covered"] for r in lines.values()):
            raise ValueError("Missing panel file or no executed lines")
        print("Panel host line coverage", json.dumps(lines, sort_keys=True))
        return lines


def measure():
    lib = subprocess.check_output(["rustc", "--print", "target-libdir"], text=True)
    llvm = Path(lib.strip()).parent / "bin"
    dest = Path("target/coverage").resolve()
    dest.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=dest) as directory:
        work = Path(directory)
        env = dict(os.environ, RUSTFLAGS="-C instrument-coverage",
                   LLVM_PROFILE_FILE=str(work / "%p-%m.profraw"))
        env.pop("CARGO_ENCODED_RUSTFLAGS", None)
        subprocess.run(["cargo", "test", "--frozen", "--target-dir", dest,
                        "--test", "cli"], env=env, check=True)
        profile = work / "merged.profdata"
        subprocess.run([llvm / "llvm-profdata", "merge", "-sparse",
                        *work.glob("*.profraw"), "-o", profile], check=True)
        report = json.loads(subprocess.check_output([
            llvm / "llvm-cov", "export", "-summary-only", "-instr-profile", profile,
            dest / "debug/cannotlah", "src/"]))
        files = report["data"][0]["files"]
        if {Path(f["filename"]).resolve() for f in files} != set(Path("src").resolve().glob("*.rs")):
            raise ValueError("CLI coverage file set changed")
        lines = report["data"][0]["totals"]["lines"]
        print(json.dumps(lines))
        check_floor(lines)
        panel = panel_coverage(dest, llvm)
        if destination := os.environ.get("CANNOTLAH_COVERAGE_RESULT"):
            from verify import fingerprint
            Path(destination).write_text(json.dumps(dict(
                run_id=os.environ["CANNOTLAH_RUN_ID"], source_sha256=fingerprint(), cli_lines=lines, panel_lines=panel)))


if __name__ == "__main__":
    measure()
