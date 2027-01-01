"""Static checks for project sources, documentation and verification rules."""
from collections import Counter
import csv
import json
from pathlib import Path
import re
import shlex
import subprocess
from urllib.parse import unquote, urlsplit

ROOT = Path(__file__).resolve().parents[1]


def files():
    raw = subprocess.check_output(["git", "ls-files", "-co", "--exclude-standard", "-z"])
    return {Path(name) for name in raw.decode().split("\0") if name and Path(name).is_file()}


def suppressions(path, text):
    patterns = []
    if path.suffix == ".rs":
        patterns.append(r"#\s*!?\s*\[\s*(?:cfg_attr\s*\([^\]]*?\b)?(?:allow|expect|warn|ignore|rustfmt\s*::\s*skip)\b[^\]]*\]")
    if path.suffix in (".toml", ".mk", ".sh", ".yml", ".yaml", ".py") or path.name == "Makefile":
        patterns.append(r"(?<!\w)(?:-A\s*[a-zA-Z_]|--(?:allow|cap-lints)\b)[^\n]*")
    if path.suffix in (".toml", ".mk") or path.name == "Makefile":
        patterns.append(r'''(?m)^.*(?:=\s*["'](?:allow|warn)["']|(?:-W|--warn[ =])\w|\bRUSTFLAGS\s*[:?]?=\s*["']?\s*$).*''')
    if path.suffix in (".py", ".sh", ".yml", ".yaml"):
        patterns.append(r"#\s*(?:noqa|type:\s*ignore|shellcheck\s+disable|ruff:\s*noqa|fmt:\s*off|pragma:\s*no cover)\b[^\n]*")
    for pattern in patterns:
        for match in re.finditer(pattern, text):
            yield str(path), text.count("\n", 0, match.start()) + 1, match.group()


def check_exceptions(found, entries):
    allowed = []
    for row in entries:
        if not row["reason"].strip():
            raise ValueError("Suppression requires a reason")
        allowed.append((row["file"], row["line"], row["directive"]))
    if Counter(found) != Counter(allowed):
        raise ValueError(f"Unlisted or stale suppression: {set(found) ^ set(allowed)}")


def make_rules(text):
    rules = {}
    for match in re.finditer(r"^([a-z][\w./ -]*):([^\n]*)\n((?:\t[^\n]*\n)*)", text, re.M):
        for name in match[1].split():
            if match[2].startswith("=") or match[2].strip().startswith("export "):
                continue
            if name in rules:
                raise ValueError(f"Duplicate target {name}")
            rules[name] = (match[2].split(), match[3])
    return rules


def check_targets(rules, tiers):
    if {name for name in rules if "/" not in name} != tiers.keys():
        raise ValueError("Every Make target needs exactly one risk tier in tools/targets.json")
    for name, (deps, recipe) in rules.items():
        tier = tiers.get(name, 0)
        if type(tier) is not int or tier not in range(5):
            raise ValueError(f"Invalid tier for {name}")
        if any(tiers.get(dep, 0) > tier for dep in deps):
            raise ValueError(f"Higher risk prerequisite for {name}")
        if tier < 2 and re.search(r"(?m)^(?!\s*(?:ba)?sh -n ).*?(?:\bssh\b|\bscp\b|\b(?:ba)?sh targets/|cannotlah-dev\s+test\s+device\b|tools\.panel_trial\b|tools[./]web_deploy\b|\brouter_ssh\b|--example forward\b)", recipe):
            raise ValueError(f"Device command in offline target {name}")


def check_link(doc, link, paths):
    parts = urlsplit(link)
    if parts.scheme in ("https", "http", "mailto"):
        return
    target = (doc.parent / unquote(parts.path) if parts.path else doc).resolve().relative_to(ROOT)
    if target not in paths and not any(target in p.parents for p in paths):
        raise ValueError(f"{doc}: missing destination {link}")
    if parts.fragment:
        headings = re.findall(r"^#{1,6} (.*)", target.read_text(), re.M)
        anchors = {re.sub(r"[^\w -]", "", h.lower()).replace(" ", "-") for h in headings}
        if unquote(parts.fragment) not in anchors:
            raise ValueError(f"{doc}: missing heading {link}")


def check_command(doc, line, rules, cli, paths):
    # Only parse literal examples. Never execute text from a document.
    line = re.sub(r"^(?:[A-Z_]+=[^ ]+\s+)+", "", line)
    if not re.match(r"^(?:make|cargo|rustup|(?:\./)?(?:bin/)?cannotlah|python3|bash|sh)\s", line):
        return
    words = shlex.split(line)
    name = words[0].split("/")[-1]
    if name == "make":
        for word in words[1:]:
            if "=" in word:
                break
            if not word.startswith("-") and word not in rules:
                raise ValueError(f"{doc}: unknown Make target {word}")
    elif name == "cannotlah" and words[1] not in cli:
        raise ValueError(f"{doc}: unknown CLI command {words[1]}")
    elif name in ("cargo", "rustup") and words[1] not in (
            "test", "fetch", "build", "run", "component", "target", "fmt", "clippy", "show"):
        raise ValueError(f"{doc}: unknown tool command {line}")
    for word in words[1:]:
        if word.endswith((".py", ".sh")) and "$" not in word and Path(word) not in paths:
            raise ValueError(f"{doc}: missing script {word}")
        if word.startswith(("tests/", "src/", "examples/", "tools/", "targets/", "policies/", "schemas/")):
            if Path(word) not in paths:
                raise ValueError(f"{doc}: missing file {word}")


def check_docs(paths, rules, cli):
    count = 0
    for path in paths:
        if re.search(r"(?:^|/)[mM]\d+(?:[./_-]|$)", str(path)):
            raise ValueError(f"Use a descriptive project file name: {path}")
    for doc in sorted(paths):
        if doc.suffix == ".csv":
            for destination in re.findall(r"\(([\w.-]+\.md)\)", doc.read_text()):
                check_link(doc, destination, paths)
            continue
        if doc.suffix != ".md":
            continue
        text = doc.read_text()
        for link in re.findall(r"\]\(([^)]+)\)", text):
            check_link(doc, link, paths)
            count += 1
        for example in re.findall(r"(?<!`)`([^`\n]+)`(?!`)", text):
            check_command(doc, example, rules, cli, paths)
            if re.fullmatch(r"(?:src|tools|tests|docs|targets|policies|examples|benchmarks|skills)/[\w./-]+", example):
                if Path(example) not in paths and not any(Path(example) in p.parents for p in paths):
                    raise ValueError(f"{doc}: unknown path {example}")
        for block in re.findall(r"```(?:sh|bash|shell)\s*\n(.*?)```", text, re.S):
            for line in block.splitlines():
                check_command(doc, line.strip(), rules, cli, paths)
    print(f"Checked documentation and {count} link destinations")


def check_repository():
    from source_checks import check_sources
    paths = files()
    import fixtures
    import scanner
    check_sources(paths)
    fixtures.check(paths)
    scanner.scan(b"\n".join(scanner.payload(p.read_bytes()) for p in sorted(paths)))
    sources = [p for p in sorted(paths)
               if p.suffix in (".rs", ".sh", ".py", ".toml", ".mk", ".yml", ".yaml") or p.name == "Makefile"]
    found = [item for path in sources for item in suppressions(path, path.read_text())]
    check_exceptions(found, json.loads(Path("tools/suppressions.json").read_text()))
    rules = make_rules(Path("Makefile").read_text())
    tiers = json.loads(Path("tools/targets.json").read_text())
    check_targets(rules, tiers)
    cli = set(re.findall(r'cmd == "([^"]+)"', Path("src/main.rs").read_text()))
    check_docs(paths, rules, cli)


def check_cli(dispatch, suite, rows):
    commands = set(re.findall(r'cmd == "([^"]+)"', dispatch))
    tests = set(re.findall(r"#\[test\]\s+fn (\w+)\(", suite))
    if not commands or Counter(row["command"] for row in rows) != Counter(commands):
        raise ValueError("CLI command map has drifted")
    for row in rows:
        if row["test"] not in tests or not row["observation"].strip():
            raise ValueError(f"Missing test or observation for {row['command']}")


def inventory_text(rows):
    lines = ["| Rule | Check or example of a failure |", "| --- | --- |"]
    for row in rows:
        check = (f"Judgment. {row['example']}" if row["gate"] == "judgment"
                 else f"`make {row['gate']}` · `{row['negative_test']}`")
        lines.append(f"| {row['rule']} | {check} |")
    return "\n".join(lines)


# A rule must still invoke its check. A target name alone is insufficient.
BINDINGS = {
    "baseline": "tools/regression.py",
    "authority": "tools/test_workflow.py",
    "versioned": "tools/regression.py",
    "synthetic": "tools/repository.py",
    "bounds": "tools/schema_checks.py",
    "scanner": "tools/repository.py",
    "state": "tests.test_cannotlah_dev",
    "observations": "tests.test_cannotlah_dev",
    "task-review": "tests.test_cannotlah_dev",
    "task-evidence": "tests.test_cannotlah_dev",
    "scope-results": "tests.test_cannotlah_dev",
    "execution": "tools/verify.py $@",
    "commit-review": "tools/test_workflow.py",
    "commit-message": "tools/test_workflow.py",
    "staged": "tools/test_workflow.py",
    "source": "tools/repository.py",
    "scope": "tools/repository.py",
    "protocol": "tools/repository.py",
    "examples": "tools/schema_checks.py",
    "focused": "tests.test_cannotlah_dev",
    "panel-lines": "tools/line_coverage.py",
    "deploy": "tests.test_web_deploy",
    "bundle": "tools/web_boot_bundle.py verify",
    "archive": "tools/verify.py $@",
    "suite-map": "tools/repository.py",
    "release": "tools/verify.py $@",
    "stop": "tools/verify.py $@",
    "format": "fmt --all -- --check",
    "lint": "clippy --frozen --all-targets -- -D warnings",
    "compile": "--target aarch64-unknown-linux-musl",
    "trace": "-Dwarnings",
    "shell": "sh -n targets/",
    "unit": "test --frozen --all-targets",
    "events": "validate-events < tests/fixtures/events.jsonl",
    "fixtures": "shasum -a 256 -c tests/fixtures/offline-audit/evaluation.sha256",
    "coverage": "tools/line_coverage.py",
    "mutations": "tools/mutations.py",
    "cli-map": "tools/repository.py",
    "panel-map": "tests/firmware/test_runner.py",
    "host-results": "tests.test_cannotlah_dev",
    "board-login": "tests.test_panel_trial",
    "live-board": "tests.test_panel_trial",
    "live-led": "tests.test_panel_trial",
    "shadow-isolation": "tests.test_panel_trial",
    "rpc-guard": "tests.test_panel_trial",
    "upload-cleanup": "tests.test_panel_trial",
    "upload-path": "tests.test_panel_trial",
    "upload-vm": "tests/firmware/run.py",
    "factory-guard": "tools/test_repository.py",
    "factory-device": "tools/test_repository.py",
    "factory-repeat": "tools/test_repository.py",
    "factory-probe": "tools/test_repository.py",
    "factory-rollback": "tools/test_repository.py",
    "factory-header": "tests/firmware/run.py",
    "backlog-virtual": "tests.test_backlog_rules",
    "transfer": "tests.test_panel_trial",
    "installation": "tests.test_panel_trial",
    "comparison": "tests.test_cannotlah_dev",
    "trial": "tests.test_panel_trial",
    "parity": "firmware-test",
    "recovery": "tools/recovery.py",
    "health": "tools/test_gates.py",
    "suppressions": "tools/repository.py",
    "documentation": "tools/repository.py",
    "inventory": "tools/repository.py",
    "classification": "tools/repository.py",
}


def check_inventory(rows, rules, tests, steps, documentation):
    ids = set()
    covered = set()
    automated = set()
    for row in rows:
        key, gate, test = row["id"], row["gate"], row["negative_test"]
        if not key or key in ids or not row["rule"].strip():
            raise ValueError(f"Missing or duplicate rule: {key}")
        ids.add(key)
        if gate == "judgment":
            if test or not row["example"].strip():
                raise ValueError(f"Judgment needs a failure example: {key}")
        elif gate not in rules or not test or test not in tests or row["example"]:
            raise ValueError(f"Missing gate or negative test: {key}")
        else:
            deps, recipe = rules[gate]
            if key not in BINDINGS or BINDINGS[key] not in (" ".join(deps) + "\n" + recipe):
                raise ValueError(f"Missing implementation of {key} in {gate}")
            automated.add(key)
            covered.add(gate)
    if automated != BINDINGS.keys():
        raise ValueError(f"Unregistered checks: {automated ^ BINDINGS.keys()}")
    if "test" not in rules["check"][0]:
        raise ValueError("make check must depend on test")
    required = {goal for step in steps for goal in step[1:]} | {"verify", "release", "test", "firmware-parity", "firmware-vm"}
    if required != covered:
        raise ValueError(f"Unaccounted verification targets: {required ^ covered}")
    if inventory_text(rows) != documentation.strip():
        raise ValueError("Rule table is stale. Synchronize DEVELOPMENT.md with tools/rules.csv")
    print(f"Rule inventory: {len(rows)} rules, {sum(r['gate']=='judgment' for r in rows)} judgment rules")


def check_suite(path, rules, steps):
    module = ".".join(path.with_suffix("").parts)
    for step in steps:
        for goal in step[1:]:
            for line in rules[goal][1].splitlines():
                args = line.split()
                if args[:1] == ["python3"] and "unittest" in args and module in args:
                    return
    raise ValueError(f"Test suite missing from verification: {module}")


def check_maps():
    import verify
    with Path("tools/features.csv").open() as source:
        check_cli(Path("src/main.rs").read_text(), Path("tests/cli.rs").read_text(),
                  list(csv.DictReader(source)))
    with Path("tools/rules.csv").open() as source:
        rows = list(csv.DictReader(source))
    rules = make_rules(Path("Makefile").read_text())
    tests = set()
    for path in ("tools/test_workflow.py", "tools/test_gates.py", "tools/test_repository.py", "tests/firmware/test_runner.py"):
        if path not in rules["gates"][1]:
            raise ValueError(f"Gate test suite missing from make gates: {path}")
        tests.update(re.findall(r"^    def (test_\w+)\(", Path(path).read_text(), re.M))
    for path in Path("tests").glob("test_*.py"):
        check_suite(path, rules, verify.STEPS)
        tests.update(re.findall(r"^    def (test_\w+)\(", path.read_text(), re.M))
    parts = Path("DEVELOPMENT.md").read_text().split("<!-- rules -->")
    if len(parts) != 3:
        raise ValueError("Expected one rule table in DEVELOPMENT.md")
    table = parts[1]
    check_inventory(rows, rules, tests, verify.STEPS, table)


if __name__ == "__main__":
    check_repository()
    check_maps()
