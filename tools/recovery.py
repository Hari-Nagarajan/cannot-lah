"""Offline evidence contract and finite-state specification for guarded trials."""
import json
from pathlib import Path
import sys

HEALTH = {"identity", "admin", "dns", "routing", "config", "readback", "resources"}
RECOVERY = {"cleanup", "original_state"}


def validate(record):
    result = record["result"]
    if result not in ("restored", "committed"):
        raise ValueError("Unknown outcome")
    required = HEALTH | (RECOVERY if result == "restored" else {"cleanup", "commit_authorized"})
    if any(record["checks"].get(name) is not True for name in required):
        raise ValueError("Missing or failed health observation")
    limit, elapsed = record["deadline_ms"], record["elapsed_ms"]
    if type(limit) is not int or type(elapsed) is not int or not 0 < elapsed <= limit:
        raise ValueError("Missing or expired deadline")


# Abstract watchdog ticks. Assume an independent timer, reliable restoration
# within one final tick, and no concurrent writer or power loss.
def transitions(phase, ticks):
    if phase in ("restored", "committed"):
        return
    if ticks == 1:
        yield "expire", "restored"
        return
    yield "driver crash", "abandoned"
    yield "wait", phase
    if phase == "initial":
        yield "watchdog ready", "armed"
    if phase == "armed":
        yield "modify", "pending"
    if phase == "pending":
        yield "health passed", "healthy"
    if phase == "healthy":
        yield "health failed", "abandoned"
        yield "authorized commit", "committed"


def explore(edges=transitions):
    todo = [("initial", 6, ())]
    terminal = set()
    paths = 0
    while todo:
        phase, ticks, trace = todo.pop()
        if ticks < 0:
            raise ValueError(f"Deadline exceeded: {trace}")
        choices = list(edges(phase, ticks))
        if not choices:
            if phase not in ("committed", "restored"):
                raise ValueError(f"Unrecovered trial: {trace}")
            terminal.add(phase)
            paths += 1
        for action, target in choices:
            history = trace + (action,)
            if action == "modify" and "watchdog ready" not in trace:
                raise ValueError(f"Unarmed write: {history}")
            if target == "committed" and tuple(a for a in history if a != "wait") != (
                    "watchdog ready", "modify", "health passed", "authorized commit"):
                raise ValueError(f"Unsafe commit: {history}")
            todo.append((target, ticks - 1, history))
    if terminal != {"restored", "committed"}:
        raise ValueError("A required outcome is unreachable")
    return paths


if __name__ == "__main__":
    if len(sys.argv) == 2:
        validate(json.loads(Path(sys.argv[1]).read_text()))
        print("Device evidence satisfies the declared contract")
    else:
        print(f"Recovery model: {explore()} terminal traces checked")
