"""Offline verification, firmware comparisons and explicit bounded device tests."""
import argparse
from collections import Counter
import csv
from datetime import datetime, timezone
import fcntl
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
import time
import uuid

from .verify import fingerprint, host_result

ROOT = Path(__file__).resolve().parents[1]
STORE = ROOT / "target/cannotlah-dev"
SUITES = {
    "host": ("test", "Local Rust tests and command tests"),
    "verify": ("verify", "All offline gates, builds, coverage and mutations"),
    "gates": ("gates", "Repository rules, firmware fixtures and recovery checks"),
    "evaluate": ("evaluate", "Frozen policy and example events"),
    "mutations": ("mutations", "Check whether tests detect selected faults"),
    "coverage": ("coverage", "Measure CLI and panel line coverage with LLVM"),
    "firmware": ("firmware-test", "Host and isolated firmware tests on Apple silicon"),
    "parity": ("firmware-parity", "Require complete firmware compatibility"),
}
BROKER = {
    "dns": "shadow_dns_accepts_only_auto_mode_and_exact_boolean_flags",
    "routing": "shadow_route_has_exact_schema_and_root_byte_validation",
    "language": "shadow_language_requires_bounded_session_and_enum",
    "upgrade": "shadow_upgrade_accepts_only_two_boolean_fields_and_root_sid",
    "logs": "fixed_log_read_rejects_worker_selected_commands_and_filters",
}
PASS = {"read matched", "write/readback"}


def features():
    with (ROOT / "tools/features.csv").open() as stream:
        result = {r["command"]: (["--test", "cli"], r["test"], r["observation"])
                  for r in csv.DictReader(stream)}
    for name, test in BROKER.items():
        result[name] = (["--bin", "cannotlah-ubus-broker"], "tests::" + test,
                        "Offline broker check: " + test.replace("_", " "))
    result["recovery"] = (["--bin", "cannotlah-luci-restore"], "tests::both_listeners_must_return",
                          "Both simulated listeners must return")
    return result


def command(kind, name):
    if kind == "suite":
        if name not in SUITES:
            raise ValueError(f"Unknown suite {name}. Use test list.")
        return ["make", SUITES[name][0]]
    if kind == "feature":
        if name not in features():
            raise ValueError(f"Unknown feature {name}. Use test list.")
        flags, test, _ = features()[name]
    elif kind == "case" and re.fullmatch(r"[A-Za-z0-9_:]+", name):
        flags, test = ["--all-targets"], name
    else:
        raise ValueError("Invalid test selection")
    return ["cargo", "test", "--frozen", *flags, test, "--", "--exact"]


def environment():
    env = os.environ.copy()
    for key in ("MAKEFLAGS", "MFLAGS", "GNUMAKEFLAGS", "MAKEOVERRIDES",
                "CARGO_TARGET_DIR", "REQUIRE_PARITY", "CANNOTLAH_RUN_ID", "CANNOTLAH_COVERAGE_RESULT",
                "CANNOTLAH_FIRMWARE_RESULT", "GIT_DIR", "GIT_WORK_TREE", "GIT_INDEX_FILE"):
        env.pop(key, None)
    local = ROOT / ".tools"
    if (local / "cargo/bin/cargo").exists():
        env.update(CARGO_HOME=str(local / "cargo"), RUSTUP_HOME=str(local / "rustup"),
                   PATH=str(local / "cargo/bin") + os.pathsep + env["PATH"])
    env["CANNOTLAH_SCANNER"] = str(local / "gitleaks.tar.gz")
    env["CARGO_TERM_COLOR"] = "never"
    return env


def git(root, *args):
    proc = subprocess.run(["git", *args], cwd=root, capture_output=True, text=True)
    if proc.returncode:
        raise ValueError(proc.stderr.strip() or "Git operation failed")
    return proc.stdout.strip()


def firmware_counts(root):
    with (root / "tests/firmware/coverage.csv").open() as stream:
        counts = Counter(row["local_result"] for row in csv.DictReader(stream))
    total = sum(counts.values())
    checked = total - counts["dispatch only"]
    return dict(total=total, functional=checked, matched=sum(counts[k] for k in PASS),
                dispatch_only=counts["dispatch only"], by_result=dict(counts))


def analyze(output, status, kind, name, firmware=None, lines=None):
    tests = re.findall(r"^test (\S+) \.\.\. (ok|FAILED|ignored)\b", output, re.M)
    failures = [case for case, result in tests if result == "FAILED"]
    failures.extend(re.findall(r"^(?:FAIL|ERROR): (.+)$", output, re.M))
    diagnostics = []
    if status:
        diagnostics = [line for line in output.splitlines() if re.search(
            r"^(?:error[\[:]|Error:|\w*Error:|FAIL:|ERROR:|make.*\*\*\*|Deployment parity|thread .*panicked)", line)]
        if not diagnostics:
            diagnostics = output.splitlines()[-8:]
    if not status and kind in ("case", "feature"):
        expected = name if kind == "case" else features().get(name, (None, None))[1]
        if tests != [(expected, "ok")]:
            diagnostics.append("Expected exactly one passing test. Check the exact name or the feature map.")
    if not status and kind == "suite" and name in ("verify", "coverage") and not lines:
        diagnostics.append("Missing or invalid host evidence for this run and source.")
    if not status and kind == "suite" and name == "host" and not tests:
        diagnostics.append("No Rust test results were recorded.")
    if not status and kind == "suite" and name in ("firmware", "parity") and firmware is None:
        diagnostics.append("Missing firmware comparison results.")
    return dict(passed=not (status or failures or diagnostics), failures=failures,
                diagnostics=diagnostics[:20], rust_cases=dict(tests),
                rust_executions=dict(Counter(result for _, result in tests)),
                cli_lines=lines)


def diagnosis(report):
    output = report["output"]
    if report["passed"]:
        return None
    if "Deployment parity" in output:
        return "Check the known differences and dispatch-only rows in tests/firmware/coverage.csv."
    if "Expected exactly one passing test" in " ".join(report["diagnostics"]):
        return "Run cannotlah-dev test list --cases and select an exact test name."
    if "line coverage below" in output:
        return "Compare CLI coverage with a previous run and check which changed behavior lacks a test."
    if report["failures"]:
        return "Inspect the failing assertions in the saved output. Run the affected test in isolation."
    if "FileNotFoundError" in output or "not found" in output:
        return "Check the named file or tool and the prerequisites in DEVELOPMENT.md."
    if "error[E" in output or "could not compile" in output:
        return "Resolve the compiler diagnostic before interpreting test results."
    return "Inspect the first error and the command in the saved evidence."


def outcomes(report):
    firmware = report["name"] in ("firmware", "parity") and report["kind"] == "suite"
    scope = "device" if report["kind"] == "device" else "firmware" if firmware else "host"
    states = dict.fromkeys(("host", "arm64", "firmware", "device"), "untested")
    states[scope] = "verified" if report["passed"] else "failed"
    if scope == "host" and report["kind"] == "suite" and report["name"] == "verify":
        if report["passed"]:
            states["arm64"] = "verified"
        states["device"] = states["firmware"] = "skipped"
    if report.get("arm64_built"):
        states["arm64"] = "verified"
    if firmware and report.get("firmware"):
        counts = report["firmware"]
        report["operations"] = dict(verified=counts["matched"], failed=counts["differences"],
                                    untested=counts["dispatch_only"])
    report.update(scope=scope, outcomes=states, evidence_version=1)


def device_test(mode):
    from .device import exercise
    source = fingerprint(ROOT)
    start = time.monotonic()
    report = dict(id=f"{time.time_ns()}-{uuid.uuid4().hex[:8]}", origin="worktree",
                  started=datetime.now(timezone.utc).isoformat(), commit=git(ROOT, "rev-parse", "HEAD"),
                  dirty=bool(git(ROOT, "status", "--porcelain")), source_sha256=source,
                  kind="device", name=mode, command=["cannotlah-dev", "test", "device", mode],
                  failures=[], diagnostics=[], rust_executions={}, cli_lines=None, passed=False,
                  policy_sha256={name: hashlib.sha256((ROOT / "targets/gl-mt3000" / name).read_bytes()).hexdigest()
                                 for name in ("panel_network.rs", "broker_operation.rs", "worker-filter.rs")})
    try:
        if mode != "health":
            subprocess.run(["make", "web-path-build", "trace-build"], cwd=ROOT, env=environment(),
                           check=True, capture_output=True)
            report["arm64_built"] = True
        exercise(mode, report)
        if source != fingerprint(ROOT) or report["commit"] != git(ROOT, "rev-parse", "HEAD"):
            raise ValueError("Source changed during the trial")
        report["passed"] = True
    except (ValueError, RuntimeError, OSError, subprocess.SubprocessError) as error:
        report["diagnostics"].append(str(error) if isinstance(error, (ValueError, RuntimeError))
                                     else type(error).__name__)
    report.update(seconds=round(time.monotonic() - start, 3), exit_code=int(not report["passed"]))
    save(report)
    return report, report["exit_code"]


def save(report):
    outcomes(report)
    # Keep partial writes out of the history even when the command is interrupted.
    with tempfile.NamedTemporaryFile("w", dir=STORE, delete=False) as stream:
        json.dump(report, stream, indent=2)
        stream.write("\n")
    Path(stream.name).replace(STORE / (report["id"] + ".json"))


def history():
    return sorted(STORE.glob("*.json"), reverse=True)


def read(run_id):
    if run_id == "latest":
        paths = history()
        if not paths:
            raise ValueError("No test history. Use cannotlah-dev test run first.")
        path = paths[0]
    elif re.fullmatch(r"[0-9]+-[0-9a-f]{8}", run_id):
        path = STORE / (run_id + ".json")
    else:
        raise ValueError(f"Invalid run ID: {run_id}")
    return json.loads(path.read_text())


def comparison_result(path, inventory):
    try:
        counts = json.loads(path.read_text())
    except (OSError, ValueError):
        return None
    if not isinstance(counts, dict) or set(counts) != {"functional", "differences", "dispatch_only"}:
        return None
    if any(type(n) is not int or n < 0 for n in counts.values()):
        return None
    counts["matched"] = counts["functional"] - counts["differences"]
    return counts if all(counts[k] == inventory[k] for k in ("functional", "matched", "dispatch_only")) else None


def execute(root, kind, name, origin, quiet):
    argv = command(kind, name)
    if kind == "suite":
        tiers = json.loads((ROOT / "tools/targets.json").read_text())
        if tiers.get(argv[1]) not in (0, 1):
            raise ValueError("This target is outside the local test suites.")
    source = fingerprint(root)
    commit = git(root, "rev-parse", "HEAD")
    report = dict(id=f"{time.time_ns()}-{uuid.uuid4().hex[:8]}", origin=origin,
                  started=datetime.now(timezone.utc).isoformat(), commit=commit,
                  dirty=bool(git(root, "status", "--porcelain")), source_sha256=source,
                  kind=kind, name=name, command=argv)
    env = environment()
    if kind == "suite" and name in ("firmware", "parity") and root != ROOT:
        env["FIRMWARE"] = str(Path(env.get("FIRMWARE", ROOT / "target/firmware-mt3000-op24-beta1.bin")).resolve())
        cache = root / "target/vm"
        cache.mkdir(parents=True, exist_ok=True)
        for item in ("vmlinuz-virt", "initramfs-virt"):
            if (ROOT / "target/vm" / item).is_file():
                shutil.copy(ROOT / "target/vm" / item, cache)
        lib = subprocess.check_output(["rustc", "--print", "target-libdir"], env=env, cwd=root, text=True)
        env["PATH"] += os.pathsep + str(Path(lib.strip()).parent / "bin")
    start = time.monotonic()
    if not quiet:
        print(f"{origin}: {' '.join(argv)}", file=sys.stderr, flush=True)
    firmware = None
    host = {}
    with tempfile.TemporaryDirectory() as folder:
        path = Path(folder) / "comparison.json"
        comparison = kind == "suite" and name in ("firmware", "parity")
        if kind == "suite" and name in ("coverage", "verify"):
            env["CANNOTLAH_RUN_ID"] = report["id"]
            if name == "coverage":
                env["CANNOTLAH_COVERAGE_RESULT"] = str(path)
            else:
                path = root / "target/verification.json"
        if comparison:
            env["CANNOTLAH_FIRMWARE_RESULT"] = str(path)
        result = subprocess.run(argv, cwd=root, env=env, text=True, errors="replace",
                                stdout=subprocess.PIPE, stderr=subprocess.STDOUT, stdin=subprocess.DEVNULL)
        if kind == "suite" and name in ("coverage", "verify"):
            host = host_result(path, report["id"], source, name) or {}
        if comparison:
            firmware = comparison_result(path, firmware_counts(root))
    report.update(seconds=round(time.monotonic() - start, 3), exit_code=result.returncode,
                  output=result.stdout, **analyze(result.stdout, result.returncode, kind, name, firmware, host.get("cli_lines")))
    if kind == "suite" and name == "coverage":
        report["firmware_inventory"] = firmware_counts(root)
    report.update(host)
    if firmware is not None:
        report["firmware"] = firmware
    if source != fingerprint(root) or commit != git(root, "rev-parse", "HEAD"):
        report["passed"] = False
        report["diagnostics"].append("Source changed while tests were running. Repeat on a stable tree.")
    report["diagnosis"] = diagnosis(report)
    save(report)
    return report


def summary(report):
    return {k: v for k, v in report.items() if k not in ("output", "rust_cases")}


def compare(old, new):
    if (old["kind"], old["name"]) != (new["kind"], new["name"]):
        raise ValueError("Compare runs with the same suite, feature or case.")
    if old["kind"] == "device":
        raise ValueError("Use device evidence to compare observations.")
    before, after = old["rust_cases"], new["rust_cases"]
    changes = {test: [before.get(test), after.get(test)] for test in sorted(before.keys() | after.keys())
               if before.get(test) != after.get(test)}
    delta = {}
    if old["cli_lines"] and new["cli_lines"]:
        delta["coverage_points"] = round(new["cli_lines"]["percent"] - old["cli_lines"]["percent"], 3)
    if "firmware" in old and "firmware" in new:
        for key in ("matched", "functional", "dispatch_only"):
            delta[key] = new["firmware"][key] - old["firmware"][key]
    return dict(baseline=summary(old), current=summary(new), changes=changes, delta=delta,
                new_failures=sorted(set(new["failures"]) - set(old["failures"])),
                resolved=sorted(set(old["failures"]) & {k for k, v in after.items() if v == "ok"}))


def catalog(cases):
    listing = dict(suites={key: desc for key, (_, desc) in SUITES.items()},
                   features={key: {"test": test, "scope": scope}
                             for key, (_, test, scope) in features().items()})
    if cases:
        result = subprocess.run(["cargo", "test", "--frozen", "--all-targets", "--", "--list"],
                                cwd=ROOT, env=environment(), text=True, capture_output=True)
        if result.returncode:
            raise ValueError(result.stderr or result.stdout)
        listing["cases"] = sorted(set(re.findall(r"^(\S+): test$", result.stdout, re.M)))
    return listing


def selection(parser):
    group = parser.add_mutually_exclusive_group()
    group.add_argument("--suite", choices=SUITES, help="Default: host")
    group.add_argument("--feature", choices=features())
    group.add_argument("--case", help="Exact Rust test name from list --cases")


class Parser(argparse.ArgumentParser):
    def error(self, message):
        raise ValueError(message)


def parser():
    cli = Parser(prog="cannotlah-dev", description=__doc__)
    cli.add_argument("--json", action="store_true", help="Output JSON. Valid anywhere in the command.")
    commands = cli.add_subparsers(dest="command", required=True)
    graph = commands.add_parser("graph", help="Update or query the local code graph")
    queries = graph.add_subparsers(dest="action", required=True)
    queries.add_parser("sync", help="Index new and changed files and remove stale entries")
    for action, term in (("find", "substring"), ("refs", "symbol"), ("impact", "path"), ("tests", "command, rule or path")):
        queries.add_parser(action).add_argument("term", metavar=term)
    test = commands.add_parser("test", help="Discover, run and compare checks")
    actions = test.add_subparsers(dest="action", required=True)
    from .device import MODES
    from . import task
    task.parser(commands, MODES)
    actions.add_parser("device", help="Run a bounded Beryl AX trial").add_argument("mode", choices=MODES)
    listing = actions.add_parser("list", help="List the supported suites and features")
    listing.add_argument("--cases", action="store_true", help="Compile and list Cargo tests too")
    selection(actions.add_parser("run", help="Run a suite, feature or exact test"))
    for name, help_text in (("failures", "Diagnose the latest run"),
                            ("evidence", "Show the complete test record"),
                            ("coverage", "Measure CLI coverage and summarize the firmware inventory")):
        sub = actions.add_parser(name, help=help_text)
        sub.add_argument("--run", help="Read a saved run ID instead")
    actions.add_parser("history", help="List saved runs, newest first")
    diff = actions.add_parser("compare", help="Compare with a local Git commit or saved run")
    diff.add_argument("--baseline", required=True, help="Trusted local Git revision or saved run ID")
    diff.add_argument("--run", help="Compare a saved run instead of running the current tree")
    selection(diff)
    return cli


def dispatch(args):
    action = args.action
    if action == "device":
        return device_test(args.mode)
    if action == "list":
        return catalog(args.cases), 0
    if action == "history":
        return {"runs": [summary(read(p.stem)) for p in history()]}, 0
    if action in ("evidence", "failures") or (action == "coverage" and args.run):
        record = read(args.run or "latest")
        record["matches_worktree"] = record["source_sha256"] == fingerprint(ROOT)
        if action == "failures":
            return summary(record), 0
        if action == "coverage":
            if not record["cli_lines"] and "firmware" not in record:
                raise ValueError("This run recorded no coverage. Run test coverage.")
            return summary(record), 0
        return record, 0
    if action == "coverage":
        result = execute(ROOT, "suite", "coverage", "worktree", args.json)
        return summary(result), int(not result["passed"])
    if args.feature:
        kind, name = "feature", args.feature
    elif args.case:
        kind, name = "case", args.case
    else:
        kind, name = "suite", args.suite or "host"
    if action == "run":
        result = execute(ROOT, kind, name, "worktree", args.json)
        return summary(result), int(not result["passed"])

    if args.run and (args.feature or args.suite or args.case):
        raise ValueError("A saved run already specifies its test selection.")
    current = read(args.run) if args.run else None
    if current:
        kind, name = current["kind"], current["name"]
    if re.fullmatch(r"[0-9]+-[0-9a-f]{8}", args.baseline):
        old = read(args.baseline)
        if not (current or args.suite or args.feature or args.case):
            kind, name = old["kind"], old["name"]
    else:
        commit = git(ROOT, "rev-parse", "--verify", "--end-of-options", args.baseline + "^{commit}")
        with tempfile.TemporaryDirectory() as folder:
            checkout = Path(folder) / "baseline"
            git(ROOT, "clone", "--quiet", "--no-checkout", "--no-hardlinks", ".", str(checkout))
            git(checkout, "checkout", "--quiet", "--detach", commit)
            old = execute(checkout, kind, name, "baseline", args.json)
    if not current:
        current = execute(ROOT, kind, name, "worktree", args.json)
    return compare(old, current), int(not (current["passed"] and old["passed"]))


def display(record):
    status = "PASS" if record["passed"] else "FAIL"
    print(f"{status}  {record['kind']} {record['name']}  {record['seconds']}s  {record['id']}")
    if "outcomes" in record:
        print(" ".join(f"{k}={v}" for k, v in record["outcomes"].items()))
    if record["rust_executions"]:
        print("Rust test executions:", record["rust_executions"])
    lines = record["cli_lines"]
    if lines:
        print(f"CLI lines: {lines['covered']}/{lines['count']} ({lines['percent']:.2f}%)")
    for name, metric in sorted(record.get("panel_lines", {}).items()):
        print(f"{name}: {metric['covered']}/{metric['count']} ({metric['percent']:.2f}%)")
    for key, title in [("firmware_inventory", "Recorded firmware inventory (no VM run)"),
                       ("firmware", "Reproduced firmware results")]:
        if isinstance(record.get(key), dict):
            counts = record[key]
            print(f"{title}: {counts['matched']}/{counts['functional']} matched, "
                  f"{counts['dispatch_only']} dispatch only")
    if record.get("matches_worktree") is False:
        print("This record describes different source files.")
    for message in record["failures"] + record["diagnostics"]:
        print(message)
    if not record["passed"]:
        if record.get("diagnosis"):
            print(record["diagnosis"])
        print(f"Full log: cannotlah-dev test evidence --run {record['id']}")


def render(action, result):
    if action == "list":
        for key, values in result.items():
            print(key.upper())
            if key == "cases":
                print("\n".join(values))
            else:
                for name, detail in values.items():
                    print(f"  {name:18} {detail if key == 'suites' else detail['scope']}")
    elif action == "history":
        for run in result["runs"]:
            print(run["id"], run["started"], run["commit"][:10], run["origin"],
                  run["kind"], run["name"], "PASS" if run["passed"] else "FAIL")
    elif action == "compare":
        for key in ("baseline", "current"):
            print(key, result[key]["commit"][:10], end="  ")
            display(result[key])
        for name, (old, new) in result["changes"].items():
            print(f"  {name}: {old or 'absent'} -> {new or 'absent'}")
        print("Changed Rust results:", len(result["changes"]), "Metric changes:", result["delta"])
    elif action == "evidence":
        print(json.dumps(result, indent=2))
    else:
        display(result)


def main(argv=None):
    arguments = list(sys.argv[1:] if argv is None else argv)
    machine = "--json" in arguments
    if machine:
        arguments.remove("--json")
        arguments.insert(0, "--json")
    try:
        args = parser().parse_args(arguments)
        STORE.mkdir(mode=0o700, parents=True, exist_ok=True)
        if args.command == "graph":
            from .code_graph import run
            result = run(ROOT, STORE, args.action, getattr(args, "term", None))
            code = 0
        elif args.action in ("history", "failures", "evidence") or (
                args.action == "list" and not args.cases) or (
                args.action == "coverage" and args.run):
            result, code = dispatch(args)
        else:
            result, code = locked_dispatch(args)
        if machine or args.command == "task":
            print(json.dumps(result, indent=None if machine else 2))
        elif args.command == "graph":
            if args.action == "sync":
                print("Code graph: {files} files, {updated} updated, {removed} removed".format(**result))
            for row in result.get("matches", []):
                print("{path}:{line}  {kind}  {name} {context}".format(**row).rstrip())
        else:
            render(args.action, result)
        return code
    except (ValueError, OSError, KeyError, subprocess.CalledProcessError) as error:
        if machine:
            print(json.dumps({"error": str(error)}))
        else:
            print(f"cannotlah-dev: {error}", file=sys.stderr)
        return 2


def locked_dispatch(args):
    with (STORE / "lock").open("a") as lock:
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            raise ValueError("Another test is active in this checkout.")
        if args.command == "task":
            from . import task
            return task.run(args)
        return dispatch(args)
