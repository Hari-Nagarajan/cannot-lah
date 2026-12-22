"""Exercise project schema constraints and the built command with the same records."""
import json
from pathlib import Path
import re
import subprocess
import sys
import tempfile

import repository

# The repository uses a small, closed set of JSON Schema keywords. Reject new
# constructs until their checks exist. Never resolve a reference over the network.
KEYWORDS = set("""$schema title $defs $ref type const enum pattern required properties
additionalProperties minimum maximum minItems maxItems minLength maxLength items
uniqueItems if then else not anyOf""".split())


def check_keywords(schema):
    extra = schema.keys() - KEYWORDS
    if extra:
        raise ValueError(f"Unsupported schema keywords: {extra}")
    for key in ("properties", "$defs"):
        for child in schema.get(key, {}).values():
            check_keywords(child)
    for key in ("if", "then", "else", "not", "items"):
        if key in schema:
            check_keywords(schema[key])
    for child in schema.get("anyOf", []):
        check_keywords(child)


def accepts(root, value):
    def valid(rule, v):
        if "$ref" in rule:
            ref = rule["$ref"]
            if not ref.startswith("#/$defs/") or not valid(root["$defs"][ref[8:]], v):
                return False
        kind = {str: "string", int: "integer", list: "array", dict: "object", type(None): "null"}.get(type(v))
        types = rule.get("type", [])
        if types and kind not in ([types] if isinstance(types, str) else types):
            return False
        if "const" in rule and (type(v) is not type(rule["const"]) or v != rule["const"]):
            return False
        if "enum" in rule and v not in rule["enum"]:
            return False
        if "not" in rule and valid(rule["not"], v):
            return False
        if "anyOf" in rule and not any(valid(choice, v) for choice in rule["anyOf"]):
            return False
        if "if" in rule and not valid(rule["then" if valid(rule["if"], v) else "else"], v):
            return False
        if kind == "object":
            props = rule.get("properties", {})
            if rule.get("additionalProperties") is False and v.keys() - props.keys():
                return False
            return not set(rule.get("required", [])) - v.keys() and all(
                valid(props[key], v[key]) for key in v.keys() & props.keys())
        if kind == "array":
            return (rule.get("minItems", 0) <= len(v) <= rule.get("maxItems", len(v))
                    and (not rule.get("uniqueItems") or len({json.dumps(x, sort_keys=True) for x in v}) == len(v))
                    and all(valid(rule.get("items", {}), x) for x in v))
        if kind == "integer":
            return rule.get("minimum", v) <= v <= rule.get("maximum", v)
        if kind == "string":
            return (rule.get("minLength", 0) <= len(v) <= rule.get("maxLength", len(v))
                    and re.search(rule.get("pattern", ""), v) is not None)
        return True

    return valid(root, value)


def resolve(root, rule):
    return root["$defs"][rule["$ref"][8:]] if "$ref" in rule else rule


def boundaries(root, rule, sample):
    """Walk populated objects and arrays, changing exactly one field at a time."""
    rule = resolve(root, rule)
    if isinstance(sample, list):
        for i, item in enumerate(sample):
            for changed in boundaries(root, rule["items"], item):
                yield sample[:i] + [changed] + sample[i+1:]
    elif isinstance(sample, dict):
        for key, field in rule.get("properties", {}).items():
            spec = resolve(root, field)
            if key in rule.get("required", []):
                yield {k: v for k, v in sample.items() if k != key}
            values = [None, {}, True]
            if spec.get("pattern") == "^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$":
                values += ["x", "x" * 64, "x" * 65]
            if "enum" in spec or "pattern" in spec:
                values += ["", "!" * 65]
            for limit, delta in (("minimum", -1), ("maximum", 1)):
                if limit in spec:
                    values += [spec[limit], spec[limit] + delta]
            if "maxItems" in spec and sample.get(key):
                values += [[sample[key][0]] * (spec["maxItems"] + 1)]
                if spec.get("uniqueItems"):
                    values += [[sample[key][0]] * 2]
            if "minLength" in spec:
                values.append("x" * (spec["minLength"] - 1))
            if "maxLength" in spec:
                values.append("x" * (spec["maxLength"] + 1))
            if key in sample:
                values.extend(boundaries(root, spec, sample[key]))
            for value in values:
                yield {**sample, key: value}


def check_architecture(link):
    if not re.fullmatch(r"docs/architecture\.md#[a-z0-9-]+", link):
        raise ValueError(f"Expected architecture section: {link}")
    repository.check_link(Path("README.md"), link, {Path("docs/architecture.md")})


def reference(schemas, records):
    mapping = json.loads(Path("schemas/contracts.json").read_text())
    if set(mapping) != set(schemas):
        raise ValueError("Missing or stale schema contract")
    lines = []
    for name, schema in sorted(schemas.items()):
        row = mapping[name]
        check_architecture(row["architecture"])
        if (not Path(row["validator"]).is_file()
                or f'fn {row["test"]}(' not in Path("tests/cli.rs").read_text()
                or schema["properties"]["schema_version"]["const"] != int(name.split("-v")[1])):
            raise ValueError(f"{name}: invalid contract")
        examples = Path(row["examples"]).read_text()
        if name == "event-v3":
            if row["examples"] != "tools/schema_checks.py" or not records[name]:
                raise ValueError("Missing synthetic trace generator")
        elif json.loads(examples.splitlines()[0] if name.startswith("event") else examples) not in records[name]:
            raise ValueError(f"Wrong examples for {name}")
        lines += [f"### {name}", "", f'[Schema](../schemas/{name}.schema.json) · '
                  f'[Architecture](#{row["architecture"].split("#")[1]}) · [Validator](../{row["validator"]}) · '
                  f'[Examples](../{row["examples"]}) · [Test {row["test"]}](../tests/cli.rs)', ""]
        lines += ["<details>", "<summary>Fields and constraints</summary>", ""]
        for label, obj in [("record", schema), *schema.get("$defs", {}).items()]:
            for key, spec in obj.get("properties", {}).items():
                use = "required" if key in obj.get("required", []) else "optional"
                lines.append(f"- `{label}.{key}` ({use}) `{json.dumps(spec, sort_keys=True)}`")
        lines += ["", "</details>", ""]
    return "\n".join(lines)


def update_formats(document, reference_text):
    start, end = "<!-- formats:start -->", "<!-- formats:end -->"
    if document.count(start) != 1 or document.count(end) != 1 or document.index(end) < document.index(start):
        raise ValueError("Expected one format section in docs/architecture.md")
    return document.split(start)[0] + start + "\n\n" + reference_text + "\n" + end + document.split(end)[1]


def check():
    schemas = {}
    for path in sorted(Path("schemas").glob("*.schema.json")):
        schema = json.loads(path.read_text())
        check_keywords(schema)
        schemas[path.name.split(".")[0]] = schema
    records = {}
    for path in Path("tests/fixtures").rglob("*.jsonl"):
        for line in path.read_text().splitlines():
            item = json.loads(line)
            records.setdefault(f'event-v{item["schema_version"]}', []).append(item)
    # Construct synthetic tracepoint inputs in memory. No captured trace is required.
    pilot = dict(schema_version=3, device_id="beryl-lab", session_id="synthetic",
                 event_id="fake", monotonic_ns=1, category="process_lifecycle",
                 process="1:1", subject_process="2:2", source="sched_tracepoint",
                 outcome="completed", coverage="observed", firmware="4.9.0-op24",
                 role_id="cannotlah-lab", resource_class="fork")
    records["event-v3"] = [pilot, dict(pilot, coverage="partial", role_id="unknown")]
    for path in Path("policies/examples").glob("*.json"):
        item = json.loads(path.read_text())
        records.setdefault(f'policy-v{item["schema_version"]}', []).append(item)
    if schemas.keys() != records.keys():
        raise ValueError("Every schema needs examples and every example needs a schema")
    doc = Path("docs/architecture.md")
    text = update_formats(doc.read_text(), reference(schemas, records))
    if sys.argv[1:] == ["--generate"]:
        doc.write_text(text)
    if doc.read_text() != text:
        raise ValueError("Regenerate the format section in docs/architecture.md with tools/schema_checks.py --generate")
    with tempfile.TemporaryDirectory() as folder:
        policy = Path(folder) / "policy.json"
        for name, examples in sorted(records.items()):
            schema = schemas[name]
            sample = examples[0]
            invalid = [dict(sample, extra=True), dict(sample, schema_version=0)]
            invalid.extend({k: v for k, v in sample.items() if k != field} for field in schema["required"])
            if name == "event-v3":
                invalid.append(dict(pilot, coverage="partial"))
            if name.startswith("policy"):
                invalid.extend([dict(sample, roles=[]), dict(sample, firmware="unknown")])
            valid = list(examples)
            for data in boundaries(schema, schema, sample):
                (valid if accepts(schema, data) else invalid).append(data)
            for data, expected in [(x, True) for x in valid] + [(x, False) for x in invalid]:
                if accepts(schema, data) != expected:
                    raise ValueError(f"{name}: unexpected schema decision for fields {sorted(data)}")
                content = json.dumps(data).encode()
                args = ["bin/cannotlah", "validate-events"]
                if name.startswith("policy"):
                    policy.write_bytes(content)
                    args = ["bin/cannotlah", "validate-policy", policy]
                result = subprocess.run(args, input=content, capture_output=True)
                if result.returncode != (0 if expected else 1):
                    raise ValueError(f"{name}: CLI disagrees for generated fields {sorted(data)}")
            print(f"{name}: checked {len(valid)} examples and {len(invalid)} rejections")


if __name__ == "__main__":
    check()
