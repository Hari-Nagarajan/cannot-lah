"""Stage a pinned factory nginx upload guard bundle; never install it."""
import argparse
import hashlib
from pathlib import Path
import shutil
import tempfile

ROOT = Path(__file__).resolve().parents[1]
TARGET = ROOT / "targets/gl-mt3000"
PINNED = {
    "etc/nginx/conf.d/gl.conf": "d1a16e9647791c79e155f6f4010ab38556ea1ee6d90ffb09da1f9dc0033cb615",
    "etc/nginx/gl-conf.d/log_feedback.conf": "cc92dcc67d6cdc0a547ad188d02084bf3a0f3cb5b09b4682c8a08c41b62356fd",
    "usr/share/gl-ngx/oui-upload.lua": "8b5f16c176947a95db5843b21be38df1bc72e6d93b1bbc26399d2c6cbcfeaaf3",
    "usr/share/gl-ngx/oui-log-feedback.lua": "ce5777e689cd1f286f1af1a6fa20aa88b5688899c487006f21c1ae8c61bf80a9",
}
WRAPPERS = ("factory-upload-guard.lua", "factory-upload.lua", "factory-logfeedback.lua")


def verified_source(factory, name):
    path = factory / name
    if path.is_symlink() or not path.is_file():
        raise ValueError(f"missing regular factory source: {name}")
    data = path.read_bytes()
    if hashlib.sha256(data).hexdigest() != PINNED[name]:
        raise ValueError(f"factory source digest changed: {name}")
    return data


def replace_once(data, old, new):
    if data.count(old) != 1:
        raise ValueError("factory upload route is missing or ambiguous")
    return data.replace(old, new)


def render(factory, output):
    if output.exists():
        raise ValueError("output path already exists")
    sources = {name: verified_source(factory, name) for name in PINNED}
    gl = replace_once(
        sources["etc/nginx/conf.d/gl.conf"],
        b"content_by_lua_file /usr/share/gl-ngx/oui-upload.lua;",
        b"content_by_lua_file /usr/lib/lua/factory-upload.lua;",
    )
    feedback = replace_once(
        sources["etc/nginx/gl-conf.d/log_feedback.conf"],
        b"content_by_lua_file /usr/share/gl-ngx/oui-log-feedback.lua;",
        b"content_by_lua_file /usr/lib/lua/factory-logfeedback.lua;",
    )
    files = {
        "etc/nginx/conf.d/gl.conf": gl,
        "etc/nginx/gl-conf.d/log_feedback.conf": feedback,
    }
    for name in WRAPPERS:
        files[f"usr/lib/lua/{name}"] = (TARGET / name).read_bytes()
    output.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="factory-upload-guard.", dir=output.parent) as temp:
        staging = Path(temp)
        for name, data in files.items():
            dest = staging / name
            dest.parent.mkdir(parents=True, exist_ok=True)
            dest.write_bytes(data)
        manifest = "".join(f"{hashlib.sha256(data).hexdigest()}  {name}\n"
                           for name, data in sorted(files.items()))
        (staging / "SHA256SUMS").write_text(manifest)
        shutil.copytree(staging, output)
    return files


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--factory-root", required=True, type=Path)
    parser.add_argument("--output", required=True, type=Path)
    args = parser.parse_args()
    render(args.factory_root, args.output)
    print(f"Staged factory upload guard bundle at {args.output}")
