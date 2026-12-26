"""Shared review checks. Git runs this file from the parent with isolated Python."""
import hashlib
import json
from pathlib import Path
import re
import subprocess
import sys


def git(*args):
    return subprocess.check_output(["git", *args])


def merge_heads():
    path = Path(git("rev-parse", "--git-path", "MERGE_HEAD").decode().strip())
    return path.read_text().splitlines() if path.exists() else []


def review(record, source, commit, action, filename):
    packet = {k: record[k] for k in ("id", "goal", "criteria", "base", "runs")}
    packet.update(source_sha256=source, commit=commit, merge_heads=merge_heads())
    digest = hashlib.sha256(json.dumps(packet, sort_keys=True).encode()).hexdigest()
    packet["review_id"] = digest
    if action == "review":
        return dict(packet, stage="independent review required"), 0
    feedback = json.loads(Path(filename).read_text()) if filename else record.get("review")
    if feedback is None and not filename:
        return dict(packet, stage="independent review missing"), 1
    if not isinstance(feedback, dict) or feedback.get("review_id") != digest:
        raise ValueError("Review does not match the task, source and evidence")
    notes = feedback.get("assessments")
    expected = {f"AC-{i+1}" for i in range(len(packet["criteria"]))}
    if (not isinstance(notes, dict) or set(notes) != expected or
            any(not isinstance(s, str) or not s.strip() for s in
                [feedback.get("reviewer"), feedback.get("diff_review"), *notes.values()])):
        raise ValueError("Require reviewer, diff review and one assessment per criterion")
    if feedback.get("decision") not in ("approve", "request_changes"):
        raise ValueError("Expected approve or request_changes")
    record["review"] = feedback
    approved = feedback["decision"] == "approve"
    return dict(packet, review=feedback, stage="review passed" if approved else "changes requested"), int(not approved)


def staged_source(tree):
    """Reproduce verify.fingerprint from Git blobs, independent of working files."""
    files = []
    for row in git("ls-tree", "-rlz", tree).split(b"\0"):
        if not row:
            continue
        info, name = row.split(b"\t", 1)
        mode, kind, oid, size = info.split()
        if kind != b"blob" or mode not in (b"100644", b"100755") or int(size) > 2**20:
            raise ValueError("Unsupported staged entry")
        files.append((name, mode == b"100755", oid, int(size)))
    files.sort()
    contents = subprocess.check_output(["git", "cat-file", "--batch"],
                                       input=b"".join(oid + b"\n" for _, _, oid, _ in files))
    digest = hashlib.sha256()
    offset = 0
    for name, executable, oid, size in files:
        header = oid + b" blob " + str(size).encode() + b"\n"
        if not contents.startswith(header, offset):
            raise ValueError("Unexpected Git blob")
        offset += len(header)
        digest.update(name + b"\0" + bytes([executable]))
        digest.update(hashlib.sha256(contents[offset:offset + size]).digest())
        offset += size + 1
    return digest.hexdigest()


def require_approval(tree):
    folder = Path("target/cannotlah-dev/tasks")
    if not (folder / "approved.json").is_file():
        raise ValueError("Missing independent review. Run cannotlah-dev task check ID --review FILE")
    approval = json.loads((folder / "approved.json").read_text())
    if not re.fullmatch("[0-9a-f]{12}", approval["id"]):
        raise ValueError("Invalid approved task ID")
    record = json.loads((folder / (approval["id"] + ".json")).read_text())
    parent = git("rev-parse", "--verify", "HEAD").decode().strip()
    if record["id"] != approval["id"] or not record["criteria"] or not record["runs"].get("suite/verify"):
        raise ValueError("Incomplete task or missing verification")
    packet, status = review(record, staged_source(tree), parent, "check", None)
    if status or packet["review_id"] != approval["review_id"]:
        raise ValueError("Independent approval missing or superseded")
    if git("write-tree").decode().strip() != tree:
        raise ValueError("Index changed during review check")


def conventional_message(text):
    lines = text.splitlines()
    header = r"[A-Za-z][A-Za-z0-9_-]*(?:\([^()\s]+\))?!?: \S.*"
    if not lines or not re.fullmatch(header, lines[0]):
        raise ValueError("Use a Conventional Commit header, e.g. feat(cli): add a review check")
    if len(lines) > 1 and lines[1].strip():
        raise ValueError("Separate the commit header and body with a blank line")


if __name__ == "__main__":
    try:
        if len(sys.argv) == 3:
            conventional_message(Path(sys.argv[2]).read_text())
        require_approval(sys.argv[1])
    except (OSError, ValueError, KeyError, TypeError, subprocess.CalledProcessError) as error:
        sys.exit(f"Commit blocked: {error}")
