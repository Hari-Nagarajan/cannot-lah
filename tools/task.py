"""Local task intake and evidence review. Only the existing test CLI operates devices."""
from datetime import datetime, timezone
from pathlib import Path
import json
import re
import tempfile
import uuid

from . import code_graph, recovery
from .commit_policy import review


def parser(commands, modes):
    task = commands.add_parser("task", help="Plan a change and review its verification evidence")
    actions = task.add_subparsers(dest="action", required=True)
    start = actions.add_parser("start", help="Record the goal and gather source and test context")
    start.add_argument("--goal", required=True)
    start.add_argument("--accept", required=True, action="append")
    start.add_argument("--path", required=True, action="append")
    start.add_argument("--feature", action="append", default=[])
    start.add_argument("--firmware", action="store_true", help="Include isolated firmware regression")
    start.add_argument("--device", choices=modes, help="Record the planned trial without running it.")
    actions.add_parser("verify", help="Run offline checks only").add_argument("id")
    sub = actions.add_parser("review", help="Prepare the independent review after verification")
    sub.add_argument("id")
    sub.add_argument("--device-run", help="Run ID from the device test")
    check = actions.add_parser("check", help="Validate the independent review and evidence")
    check.add_argument("id")
    check.add_argument("--review", help="JSON file written by the independent reviewer")


def write(path, record):
    with tempfile.NamedTemporaryFile("w", dir=path.parent, delete=False) as out:
        json.dump(record, out, indent=2)
    Path(out.name).replace(path)


def start(args, dev, folder):
    if any(not text.strip() for text in [args.goal, *args.accept]):
        raise ValueError("Supply a goal and observable acceptance criteria")
    context = {}
    for name in args.path:
        path = (dev.ROOT / name).resolve().relative_to(dev.ROOT)
        if not (dev.ROOT / path).is_file() or path.parts[0] in (".git", "target", "bin", ".tools"):
            raise ValueError("Use an existing project source path")
        context[str(path)] = {action: code_graph.run(dev.ROOT, dev.STORE, action, str(path))["matches"]
                              for action in ("impact", "tests")}
    for feature in args.feature:
        dev.command("feature", feature)
    record = dict(id=uuid.uuid4().hex[:12], goal=args.goal, criteria=args.accept,
                  started=datetime.now(timezone.utc).isoformat(), base=dev.git(dev.ROOT, "rev-parse", "HEAD"),
                  initial_source=dev.fingerprint(dev.ROOT), context=context,
                  features=list(dict.fromkeys(args.feature)), firmware=args.firmware,
                  device=args.device, runs={})
    path = folder / (record["id"] + ".json")
    write(path, record)
    return record


def validate_run(report, key, record, source, commit):
    if (report["origin"] != "worktree" or report["commit"] != commit
            or report["source_sha256"] != source or report["passed"] is not True
            or report["kind"] + "/" + report["name"] != key
            or datetime.fromisoformat(report["started"]) < datetime.fromisoformat(record["started"])):
        raise ValueError(f"{key}: failed, stale or unrelated evidence")
    if report["kind"] == "device":
        if report["health"]["result"] != "restored":
            raise ValueError("Expected restored device state")
        recovery.validate(report["health"])


def run(args):
    from . import cannotlah_dev as dev

    folder = dev.STORE / "tasks"
    folder.mkdir(exist_ok=True)
    if args.action == "start":
        record = start(args, dev, folder)
    else:
        if not re.fullmatch("[0-9a-f]{12}", args.id):
            raise ValueError("Invalid task ID")
        path = folder / (args.id + ".json")
        record = json.loads(path.read_text())
        if record["id"] != args.id:
            raise ValueError("Wrong task record")
    checks = [("feature", name) for name in record["features"]] + [("suite", "verify")]
    if record["firmware"]:
        checks.append(("suite", "firmware"))
    result = dict(record, offline=[f"./cannotlah-dev test run --{k} {n}" for k, n in checks])
    if record["device"]:
        result["device_scope"] = "GL-MT3000 factory firmware. Check the target and recovery plan."
    if args.action == "start":
        return dict(result, stage="review context and acceptance criteria"), 0

    source = dev.fingerprint(dev.ROOT)
    commit = dev.git(dev.ROOT, "rev-parse", "HEAD")
    runs = record["runs"]
    if args.action == "verify":
        runs.clear()
        record.pop("review", None)
        result.pop("review", None)
        record.pop("verified_at", None)
        result.pop("verified_at", None)
        write(path, record)
        for kind, name in checks:
            report = dev.execute(dev.ROOT, kind, name, "worktree", args.json)
            runs[kind + "/" + name] = report["id"]
            write(path, record)
            if not report["passed"] or report["source_sha256"] != source:
                return dict(result, stage="inspect failed or changed run", run=report["id"]), 1
        record["verified_at"] = datetime.now(timezone.utc).isoformat()
        result["verified_at"] = record["verified_at"]
        write(path, record)
    for kind, name in checks:
        key = kind + "/" + name
        if key not in runs:
            return dict(result, stage="offline verification required"), 1
        report = dev.read(runs[key])
        if report["id"] != runs[key]:
            raise ValueError("Wrong test record")
        validate_run(report, key, record, source, commit)
    trial = getattr(args, "device_run", None)
    if trial and (not record["device"] or trial == "latest"):
        raise ValueError("Specify a planned device mode and an explicit run ID")
    if record["device"]:
        key = "device/" + record["device"]
        trial = trial or runs.get(key)
        if not trial:
            return dict(result, stage="offline passed, device evidence pending"), int(args.action != "verify")
        report = dev.read(trial)
        if report["id"] != trial or report["started"] < record["verified_at"]:
            raise ValueError("Device run must follow offline verification")
        validate_run(report, key, record, source, commit)
        if runs.get(key) != trial:
            record.pop("review", None)
        runs[key] = trial
    if source != dev.fingerprint(dev.ROOT) or commit != dev.git(dev.ROOT, "rev-parse", "HEAD"):
        raise ValueError("Source changed during evidence review")
    if args.action == "verify":
        return dict(result, stage="offline passed, independent review required"), 0
    outcome = review(record, source, commit, args.action, getattr(args, "review", None))
    if trial or getattr(args, "review", None):
        write(path, record)
    if args.action == "check" and outcome[1] == 0:
        write(folder / "approved.json", {"id": record["id"], "review_id": outcome[0]["review_id"]})
    return outcome
