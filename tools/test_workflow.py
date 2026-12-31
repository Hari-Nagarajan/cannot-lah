"""Regression checks for the offline verification workflow."""
import hashlib
import json
import os
from pathlib import Path
import shlex
import shutil
import subprocess
import tarfile
import tempfile
import unittest

import repository
import schema_checks
import source_checks
import verify


class Workflow(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)

    def fixture(self):
        env = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}
        env.update(GIT_CONFIG_GLOBAL=os.devnull, GIT_CONFIG_NOSYSTEM="1")

        def git(*args, check=True):
            return subprocess.run(["git", "-c", "user.name=Test", "-c", "user.email=test@localhost", *args],
                                  cwd=self.root, env=env, capture_output=True, text=True, check=check)

        git("init", "-q", "--template=")
        for folder in (".githooks", "tools"):
            (self.root / folder).mkdir()
        for name in (".githooks/pre-commit", ".githooks/pre-merge-commit", ".githooks/commit-msg",
                     "tools/commit_policy.py", "tools/commit_check.py", "tools/verify.py",
                     "tools/line_coverage.py"):
            shutil.copy(name, self.root / name)
        git("add", "tools/commit_policy.py")
        git("commit", "-qm", "test: create parent")
        subprocess.run(["python3", "-B", str(Path("tools/install_hooks.py").resolve())],
                       cwd=self.root, env=env, check=True, capture_output=True)
        (self.root / "tools/regression.py").write_text("# fixture")
        return git, env

    def approve_fixture(self, git, decision="approve"):
        parent = git("rev-parse", "HEAD").stdout.strip()
        record = dict(id="abcdef012345", goal="fixture", base=parent, criteria=["test the hook"],
                      runs={"suite/verify": "synthetic"})
        digest = hashlib.sha256()
        for row in git("ls-files", "--stage").stdout.splitlines():
            meta, name = row.split("\t", 1)
            digest.update(name.encode() + b"\0" + bytes([meta.startswith("100755")]))
            digest.update(hashlib.sha256(git("show", ":" + name).stdout.encode()).digest())
        packet = dict(record, source_sha256=digest.hexdigest(), commit=parent, merge_heads=[])
        token = hashlib.sha256(json.dumps(packet, sort_keys=True).encode()).hexdigest()
        record["review"] = dict(review_id=token, decision=decision, reviewer="test fixture",
                                diff_review="fixture only", assessments={"AC-1": "checked"})
        folder = self.root / "target/cannotlah-dev/tasks"
        folder.mkdir(parents=True, exist_ok=True)
        (folder / (record["id"] + ".json")).write_text(json.dumps(record))
        (folder / "approved.json").write_text(json.dumps(dict(id=record["id"], review_id=token)))

    def test_commit_review(self):
        git, env = self.fixture()
        # Isolate the hooks from the expensive build. test_staged exercises the actual driver.
        (self.root / "tools/commit_check.py").write_text("print('verified fixture')")
        (self.root / "tools/scanner.py").write_text("print('scanned fixture')")
        (self.root / "tools/source_checks.py").write_text("# fixture")
        path = self.root / "a file"
        path.write_text("reviewed")
        git("add", ".")
        message = "feat(hooks)!: test review"

        def blocked(reason):
            attempt = git("commit", "-qm", message, check=False)
            self.assertNotEqual(attempt.returncode, 0)
            self.assertIn(reason, attempt.stderr)

        blocked("Missing independent review")
        self.approve_fixture(git, "request_changes")
        blocked("approval missing")
        self.approve_fixture(git)
        path.write_text("changed")
        git("add", path.name)
        blocked("Review does not match")
        path.write_text("reviewed")
        git("add", path.name)
        git("update-index", "--chmod=+x", path.name)
        blocked("Review does not match")
        git("update-index", "--chmod=-x", path.name)
        path.write_text("unrelated unstaged edit")
        invalid = git("commit", "-qm", "missing prefix", check=False)
        self.assertNotEqual(invalid.returncode, 0)
        self.assertIn("Conventional Commit", invalid.stderr)
        self.assertIn("scanned fixture", invalid.stderr + invalid.stdout)
        # A user can change the index while the editor is open.
        editor = self.root / "edit-message"
        editor.write_text("#!/bin/sh\ngit add 'a file'\necho 'fix: subject' > \"$1\"\n")
        editor.chmod(0o755)
        env["GIT_EDITOR"] = str(editor)
        late = git("commit", check=False)
        self.assertNotEqual(late.returncode, 0)
        self.assertIn("Review does not match", late.stderr)
        path.write_text("reviewed")
        git("add", path.name)
        path.write_text("unrelated unstaged edit")
        git("commit", "-qm", message)
        self.assertEqual(git("show", "HEAD:" + path.name).stdout, "reviewed")
        self.assertEqual(path.read_text(), "unrelated unstaged edit")
        blocked("Review does not match")

    def test_conventional_message(self):
        import commit_policy
        for header in ("feat: add support", "fix(cli)!: change arguments", "build!: replace tools",
                       "custom-type(api/v2): update tests\n\nBody\n\nBREAKING CHANGE: example"):
            commit_policy.conventional_message(header)
        for bad in ("", "update tests", "fix(): empty", "fix:missing space", "docs:   ",
                    "fix (cli): bad", "fix: subject\nno blank line", "feat(scope: missing"):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                commit_policy.conventional_message(bad)

    def test_staged(self):
        git, env = self.fixture()
        parent = git("rev-parse", "HEAD").stdout
        path = self.root / "Makefile"
        path.write_text("verify:\n\t@echo tested-index\n\t@exit 1\n")
        git("add", ".")
        path.write_text("verify:\n\t@echo tested-worktree\n")
        (self.root / "tools/commit_check.py").write_text("raise SystemExit(0)")
        env["MAKEFLAGS"] = "n"
        for attempt in range(2):
            self.approve_fixture(git)
            result = git("-c", "user.name=Test", "-c", "user.email=test@localhost",
                         "commit", "-qm", "fixture", check=False)
            self.assertNotEqual(result.returncode, 0)
            if not attempt:
                log = next((self.root / "target/commit-checks").glob("*.log"))
                self.assertIn("tested-index", log.read_text())
            else:
                self.assertIn("verification evidence", result.stderr)
            self.assertIn("tested-worktree", path.read_text())
            git("add", "Makefile")
        self.assertEqual(git("rev-parse", "HEAD").stdout, parent)

    def test_private_files(self):
        for name, data in [("trace.pcap", b""), ("image", b"bad\x00"), ("config", b"PASSWORD=" + b"example123"), ("key.txt", b"-----BEGIN "
                            b"PRIVATE KEY-----"), ("config", b"token=" + b"'example123'"),
                           ("data", b"device_mac=" + b"'example123'"), ("events.jsonl", b"bus_window=1")]:
            with self.subTest(name=name), self.assertRaises(ValueError) as failure:
                source_checks.inspect(Path(name), data)
            self.assertNotIn("example123", str(failure.exception))

    def test_scope(self):
        for path in (Path("targets/other/file.rs"), Path(".github/workflows/extra.yml")):
            with self.assertRaises(ValueError):
                source_checks.check_location(path)

        workflow = source_checks.PAGES_WORKFLOW.read_text()
        source_checks.check_pages(workflow)
        for change in ("contents: read", "branches: [main]", "environment: pages-sync",
                       "cannot-lah/cannot-lah.github.io", "docs/**/*.html"):
            with self.subTest(change=change), self.assertRaises(ValueError):
                source_checks.check_pages(workflow.replace(change, "changed"))

    def test_pages_mirror(self):
        workflow = source_checks.PAGES_WORKFLOW.read_text()
        command = next(line.strip() for line in workflow.splitlines() if line.strip().startswith("rsync "))
        source = self.root / "source/docs"
        site = self.root / "site"
        for folder in (source, site):
            (folder / "nested").mkdir(parents=True)
        (source / "index.html").write_text("new")
        (site / "index.html").write_text("old")
        (source / "nested/view.html").write_text("diagram")
        (source / "draft.md").write_text("skip")
        (source / "link.html").symlink_to("draft.md")
        (site / "nested/old.html").write_text("obsolete")
        (site / "CNAME").write_text("keep")
        for _ in range(2):
            subprocess.run(shlex.split(command), cwd=self.root, check=True, capture_output=True)
            files = {str(p.relative_to(site)): p.read_text() for p in site.rglob("*") if p.is_file()}
            self.assertEqual(files, {"index.html": "new", "nested/view.html": "diagram", "CNAME": "keep"})

    def test_protocol(self):
        for name, other in [("worker_message.rs", "broker_operation"), ("broker_operation.rs", "worker_message")]:
            with self.assertRaises(ValueError):
                source_checks.check_protocol(Path(name), "use crate::" + other)

    def test_schema(self):
        with self.assertRaises(ValueError):
            schema_checks.check_keywords({"items": {"unknown": True}})
        self.assertFalse(schema_checks.accepts({"type": "object", "required": ["role"]}, {}))

    def test_execution(self):
        for listing in ("", "b: test", "a: test\na: test"):
            with self.assertRaises(ValueError):
                verify.check_execution(listing, "test a ... ok")

    def test_suite_map(self):
        with self.assertRaises(ValueError):
            repository.check_suite(Path("tests/test_new.py"), {"gates": ([], "")}, [["make", "gates"]])

    def test_weakened_checks(self):
        import regression
        for name, old, new in [
                ("tools/line_coverage.py", "minimum=76", "minimum=75"),
                ("tools/verify.py", '["make", "coverage"],', ""),
                ("tools/mutations.py", '"test_health"', '"test_other"'),
                ("tools/targets.json", '"web-worker-test": 3', '"web-worker-test": 0'),
                ("tests/firmware/run.py", "matched < 145", "matched < 144"),
                ("tests/cli.rs", "#[test]", "#[ignore]"),
                ("tools/test_repository.py", "    def test_format", "    @unittest.skip('x')\n    def test_format")]:
            text = Path(name).read_text()
            self.assertIn(old, text)
            result = regression.reduced(name, text, text.replace(old, new, 1))
            self.assertIsNotNone(result, name)
        self.assertEqual(regression.reduced("tests/example.rs", "#[test] fn check() { assert!(true); }", ""),
                         "removed or disabled test")
        self.assertEqual(regression.reduced("tools/targets.json", "{}", ""), "removed verification file")
        self.assertEqual(regression.reduced("tools/suppressions.json", "[]", '[{"id": 1}]'), "new suppression")

    def test_permission_change(self):
        git, env = self.fixture()
        policy = self.root / "policies/example.json"
        policy.parent.mkdir()
        policy.write_text('{"allow": false}')
        git("add", "policies")
        self.approve_fixture(git)

        def review():
            tree = git("write-tree").stdout.strip()
            return subprocess.run(["python3", "-B", "tools/commit_policy.py", tree],
                                  cwd=self.root, env=env, capture_output=True, text=True)

        approved = review()
        self.assertEqual(approved.returncode, 0, approved.stderr)
        policy.write_text('{"allow": true}')
        git("add", "policies")
        stale = review()
        self.assertNotEqual(stale.returncode, 0)
        self.assertIn("Review does not match", stale.stderr)

    def test_versioned_schema(self):
        import regression
        self.assertIn("schema", regression.reduced("schemas/example.schema.json", '{"type":"integer"}',
                                                   '{"type":"string"}'))
        self.assertIsNone(regression.reduced("schemas/example.schema.json", '{}', '{  }'))

    def test_regeneration(self):
        import fixtures
        from unittest.mock import patch
        with patch.object(Path, "read_bytes", return_value=b"changed"), self.assertRaises(ValueError):
            fixtures.check(dict(fixtures.generate()))

    def test_boundaries(self):
        start, end = "<!-- formats:start -->", "<!-- formats:end -->"
        doc = f"intro\n{start}\nold\n{end}\nnotes"
        updated = schema_checks.update_formats(doc, "new\n")
        self.assertEqual(updated, f"intro\n{start}\n\nnew\n\n{end}\nnotes")
        self.assertEqual(schema_checks.update_formats(updated, "new\n"), updated)
        for invalid in ("", start, end, end + start, doc + start, doc + end):
            with self.assertRaises(ValueError):
                schema_checks.update_formats(invalid, "new")
        for link in ("README.md#project-scope", "docs/architecture.md", "docs/architecture.md#missing"):
            with self.subTest(link=link), self.assertRaises(ValueError):
                schema_checks.check_architecture(link)
        schema = {"properties": {"id": {"type": "integer", "minimum": 1, "maximum": 8}}, "required": ["id"]}
        inputs = list(schema_checks.boundaries(schema, schema, {"id": 4}))
        for sample in ({}, {"id": None}, {"id": True}, {"id": 0}, {"id": 9}):
            self.assertIn(sample, inputs)
            self.assertFalse(schema_checks.accepts(schema, sample))

    def test_scanner(self):
        import scanner
        with self.assertRaises(ValueError):
            scanner.verified(b"wrong archive")
        for magic in (b"hsqs", b"UBI#", bytes.fromhex("d00dfeed")):
            with self.assertRaises(ValueError):
                scanner.payload(magic + b"synthetic")
        with self.assertRaises(ValueError):
            source_checks.inspect(Path("sample"), b"config " + b"interface 'lan'")
        fake = b"gh" + b"p_" + b"abCDeF123456" * 3
        with self.assertRaises(ValueError):
            scanner.scan(fake)
        path = self.root / "sample.tar"
        with tarfile.open(path, "w") as tar:
            item = self.root / "fixture"
            item.write_bytes(fake)
            tar.add(item, arcname=item.name)
        with self.assertRaises(ValueError):
            scanner.artifacts([path])

    def test_archive(self):
        report = {"passed": True}
        path = self.root / "test.tar.gz"
        files = {"cannotlah-host": b"host", "cannotlah-arm64": b"arm64"}
        hashes = "".join(f"{hashlib.sha256(files[name]).hexdigest()}  {name}\n"
                         for name in sorted(files))
        files.update({"SHA256SUMS": hashes.encode(), "verification.json": json.dumps(report).encode()})

        def pack():
            with tarfile.open(path, "w:gz") as archive:
                for name, data in files.items():
                    item = self.root / name
                    item.write_bytes(data)
                    item.chmod(0o755)
                    archive.add(item, arcname=name)

        pack()
        verify.verify_archive(path, report, hashes)
        files["cannotlah-host"] = b"tampered"
        pack()
        with self.assertRaisesRegex(ValueError, "contents"):
            verify.verify_archive(path, report, hashes)
        files["unexpected"] = b""
        pack()
        with self.assertRaisesRegex(ValueError, "members"):
            verify.verify_archive(path, report, hashes)


if __name__ == "__main__":
    unittest.main()
