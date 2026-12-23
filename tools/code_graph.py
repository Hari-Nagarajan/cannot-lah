"""Disposable host index of source locations and direct relationships."""
from contextlib import closing
import csv
import hashlib
import json
from pathlib import Path
import posixpath
import re
import sqlite3
import subprocess


DEFINITIONS = {
    ".rs": r"(?:pub(?:\([^)]*\))?\s+)?(?:(?:async|unsafe|const|extern \"C\")\s+)*(?:fn|struct|enum|trait|type|mod)\s+(\w+)",
    ".py": r"(?:async\s+)?(?:def|class)\s+(\w+)",
    ".lua": r"(?:local\s+)?function\s+([\w.:]+)",
    ".sh": r"(\w+)\s*\(\s*\)\s*\{",
}
CALL = re.compile(r"\b((?:\w+::)*[a-zA-Z_]\w*)\s*\(")
IGNORE = {"if", "while", "for", "match", "pub", "fn", "return", "Some", "Ok", "Err"}
TABLES = {"tools/features.csv": ("command", "test"),
          "tools/rules.csv": ("id", "negative_test")}


def facts(path, text):
    """Yield (line, relationship, target, context). Never execute indexed files."""
    if path == "schemas/contracts.json":
        for contract, row in json.loads(text).items():
            line = next(i for i, s in enumerate(text.splitlines(), 1) if json.dumps(contract) in s)
            for key in ("validator", "architecture", "examples", "test"):
                yield line, key, row[key].partition("#")[0], contract
        return
    if path in TABLES:
        key, test = TABLES[path]
        reader = csv.DictReader(text.splitlines())
        for row in reader:
            if row[test]:
                yield reader.line_num, "test", row[test], row[key]
        return
    source = Path(path)
    suffix = Path(source.stem).suffix if source.suffix == ".in" else source.suffix
    definition = re.compile(DEFINITIONS[suffix]) if suffix in DEFINITIONS else None
    for line, raw in enumerate(text.splitlines(), 1):
        code = raw.strip()
        if suffix == ".md":
            for link in re.findall(r"\]\(([^#:) ]+)(?:#[^)]*)?\)", code):
                yield line, "link", posixpath.normpath(str(source.parent / link)), ""
        elif definition and not code.startswith(("//", "#", "--", "/*", "*")):
            match = definition.match(code)
            if match:
                yield line, "definition", re.split(r"[.:]", match[1])[-1], ""
                code = code[match.end():]
            if suffix == ".rs":
                module = re.fullmatch(r"(?:pub )?mod (\w+);", raw.strip())
                if module:
                    yield line, "module", str(source.with_name(module[1] + ".rs")), ""
            if suffix != ".sh":
                for name in sorted(set(CALL.findall(code)) - IGNORE):
                    prefix, _, symbol = name.rpartition("::")
                    yield line, "possible call", symbol, prefix


def sync(db, root):
    db.execute("BEGIN IMMEDIATE")
    names = subprocess.check_output(["git", "ls-files", "-coz", "--exclude-standard"], cwd=root)
    version = hashlib.sha256(Path(__file__).read_bytes())
    db.execute("CREATE TABLE IF NOT EXISTS files(path TEXT PRIMARY KEY, digest BLOB)")
    db.execute("CREATE TABLE IF NOT EXISTS facts(path TEXT, line INTEGER, kind TEXT, name TEXT, context TEXT)")
    db.execute("CREATE INDEX IF NOT EXISTS by_path ON facts(path)")
    db.execute("CREATE INDEX IF NOT EXISTS by_name ON facts(name)")
    old = dict(db.execute("SELECT * FROM files"))
    changed = 0
    for path in sorted(set(names.decode().split("\0")) - {""}):
        file = root / path
        if (file.suffix not in {*DEFINITIONS, ".in", ".md"} and path not in TABLES
                and path != "schemas/contracts.json"):
            continue
        if not file.is_file() or file.is_symlink() or root not in file.resolve().parents:
            continue
        data = file.read_bytes()
        checksum = version.copy()
        checksum.update(data)
        digest = checksum.digest()
        if old.pop(path, None) == digest:
            continue
        db.execute("DELETE FROM facts WHERE path=?", (path,))
        db.execute("INSERT OR REPLACE INTO files VALUES (?,?)", (path, digest))
        db.executemany("INSERT INTO facts VALUES (?,?,?,?,?)",
                       ((path, *row) for row in facts(path, data.decode())))
        changed += 1
    for path in old:
        db.execute("DELETE FROM facts WHERE path=?", (path,))
        db.execute("DELETE FROM files WHERE path=?", (path,))
    return dict(files=db.execute("SELECT count(*) FROM files").fetchone()[0],
                updated=changed, removed=len(old))


def lookup(db, action, term):
    term = term.removeprefix("./")
    if not term:
        raise ValueError("Supply a file path or symbol")
    if action == "find":
        sql = "SELECT * FROM facts WHERE kind='definition' AND instr(name, :term)"
    elif action == "refs":
        sql = "SELECT * FROM facts WHERE name=:term AND kind IN ('possible call','definition','test')"
    elif action == "tests":
        sql = """SELECT d.path,d.line,t.kind,t.name,t.context FROM facts t
                 JOIN facts d ON d.kind='definition' AND d.name=t.name
                 WHERE t.kind='test' AND (t.context=:term OR t.name=:term OR EXISTS (
                     SELECT 1 FROM facts v WHERE v.path=t.path AND v.context=t.context AND v.name=:term))"""
    else:
        sql = """SELECT * FROM facts WHERE name=:term AND kind IN ('module','link','validator','architecture','examples')
                 UNION SELECT c.* FROM facts c JOIN facts d ON d.name=c.name
                 WHERE d.kind='definition' AND d.path=:term AND c.kind='possible call' AND c.path<>:term
                 AND (c.context=:module OR (c.context='' AND
                      (SELECT count(*) FROM facts x WHERE x.kind='definition' AND x.name=d.name)=1))"""
    rows = db.execute(sql + " ORDER BY 1,2,3,4,5", dict(term=term, module=Path(term).stem))
    return [dict(zip(("path", "line", "kind", "name", "context"), row)) for row in rows]


def run(root, store, action, term):
    try:
        with closing(sqlite3.connect(store / "graph-v1.sqlite3")) as db, db:
            result = sync(db, root.resolve())
            if action != "sync":
                result["matches"] = lookup(db, action, term)
            return result
    except (sqlite3.Error, KeyError, TypeError, StopIteration, AttributeError) as error:
        raise ValueError(f"Cannot update code graph: {error}") from error
