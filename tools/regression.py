"""Compare a candidate with the preceding Git tree. Standard library only."""
import ast
import json
from pathlib import Path
import re
import subprocess
import sys


def git(*args):
    return subprocess.check_output(["git", *args])


def literal(text, key):
    for node in ast.parse(text).body:
        if isinstance(node, ast.Assign) and any(getattr(t, "id", None) == key for t in node.targets):
            return ast.literal_eval(node.value)
    raise ValueError(f"Missing {key}")


def tests(text, name):
    if name.endswith(".py"):
        return {n.name for n in ast.walk(ast.parse(text)) if isinstance(n, ast.FunctionDef)
                and n.name.startswith("test_") and n.body and not any("skip" in ast.dump(d)
                for d in n.decorator_list) and not isinstance(n.body[0], (ast.Pass, ast.Return))}
    return set(re.findall(r"#\[test\]\s*fn\s+(\w+)\s*\([^)]*\)\s*\{(?!\s*\})", text))


def reduced(name, old, new):
    if name.endswith((".rs", ".py")) and tests(old, name) - tests(new, name):
        return "removed or disabled test"
    if not new and name in {"tools/line_coverage.py", "tests/firmware/run.py", "tools/verify.py",
                            "tools/mutations.py", "tools/targets.json", "tools/suppressions.json"}:
        return "removed verification file"
    if name == "tools/line_coverage.py":
        def minimum(text):
            return int(re.search(r"def check_floor\(lines, minimum=(\d+)\)", text)[1])
        if minimum(new) < minimum(old) or set(literal(old, "PANEL")) - set(literal(new, "PANEL")):
            return "reduced coverage"
    if name == "tests/firmware/run.py":
        def floors(text):
            return list(map(int, re.search(r"len\(missing\) < (\d+) or matched < (\d+)", text).groups()))
        if any(a > b for a, b in zip(floors(old), floors(new))):
            return "reduced firmware floor"
    if name in ("tools/verify.py", "tools/mutations.py"):
        key = "STEPS" if name.endswith("verify.py") else "CASES"
        if any(item not in literal(new, key) for item in literal(old, key)):
            return "removed step or mutation"
    if name == "tools/targets.json":
        tiers = json.loads(new)
        if any(tiers.get(k, -1) < v for k, v in json.loads(old).items()):
            return "lower risk tier"
    if name == "tools/suppressions.json" and any(x not in json.loads(old) for x in json.loads(new)):
        return "new suppression"
    if name.startswith("schemas/") and name.endswith(".schema.json") and (not new or json.loads(old) != json.loads(new)):
        return "published schema changed in place"
    return None


def check(base, tree=None):
    # Only existing files have a baseline. Treat a rename as removal plus addition.
    changes = git("diff", "--no-renames", "--diff-filter=MDT", "--name-status", "-z",
                  base, *([tree] if tree else [])).decode()
    fields = iter(changes.rstrip("\0").split("\0"))
    for status, name in zip(fields, fields):
        if not name.endswith((".rs", ".py", ".schema.json")) and name not in (
                "tools/targets.json", "tools/suppressions.json"):
            continue
        old = git("show", base + ":" + name)
        if status == "D":
            new = b""
        elif tree:
            new = git("show", tree + ":" + name)
        else:
            new = Path(name).read_bytes() if Path(name).is_file() else b""
        if old == new:
            continue
        reason = reduced(name, old.decode(), new.decode())
        if reason == "published schema changed in place":
            raise ValueError(f"{name}: add a new schema version instead")
        if reason:
            raise ValueError(f"{name}: {reason}")
    print("Compared verification rules, tests and published schemas with", base)


if __name__ == "__main__":
    try:
        if sys.argv[1:]:
            check(*sys.argv[1:])
        else:
            import os
            base = os.environ.get("CANNOTLAH_PARENT")
            if base:
                from previous_tests import run
                check(base)
                run(base)
    except (ValueError, OSError, AttributeError, SyntaxError) as error:
        sys.exit(str(error))
