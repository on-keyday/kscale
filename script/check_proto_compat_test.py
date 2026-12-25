#!/usr/bin/env python3
"""Tests for script/check_proto_compat.py.

  python3 script/check_proto_compat_test.py

Two levels: parse is called directly, and the check is run as a child process in a
throwaway git repository (one committed .proto, then an edited copy in its working
tree) to test what it prints and with which exit code.
"""
import importlib.util
import os
import subprocess
import sys
import tempfile
import unittest

sys.dont_write_bytecode = True  # importing the check leaves no __pycache__ in the repository

HERE = os.path.dirname(os.path.abspath(__file__))
SCRIPT = os.path.join(HERE, "check_proto_compat.py")

_spec = importlib.util.spec_from_file_location("check_proto_compat", SCRIPT)
check_proto_compat = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(check_proto_compat)

# A test must not be shaped by the developer's git (a commit hook, a signing
# requirement) nor by PROTO_COMPAT_* or GIT_* left in the environment.
ENV = dict(os.environ)
ENV.update(
    GIT_CONFIG_GLOBAL=os.devnull,
    GIT_CONFIG_SYSTEM=os.devnull,
    GIT_AUTHOR_NAME="proto compat test",
    GIT_AUTHOR_EMAIL="proto-compat-test@example.invalid",
    GIT_COMMITTER_NAME="proto compat test",
    GIT_COMMITTER_EMAIL="proto-compat-test@example.invalid",
)
for _var in ("PROTO_COMPAT_BASE", "PROTO_COMPAT_SKIP", "GIT_DIR", "GIT_WORK_TREE",
             "GIT_INDEX_FILE", "GIT_NAMESPACE", "GIT_COMMON_DIR", "GIT_OBJECT_DIRECTORY",
             "GIT_ALTERNATE_OBJECT_DIRECTORIES"):
    ENV.pop(_var, None)

PROTO = """syntax = "proto3";
package test;

message Widget {
  string name = 1;
  int32 count = 2;
  repeated string tags = 3;
  optional uint32 size = 4;
  repeated int32 sizes = 5;
}
"""

SWAP_BASE = """syntax = "proto3";
package test;

message Widget {
  int32 count = 1;
  int32 total = 2;
}
"""

SWAP_NEW = """syntax = "proto3";
package test;

message Widget {
  int32 total = 1;
  int32 count = 2;
}
"""

PROTO_PATH = "proto/sample.proto"


def git(repo, *args):
    return subprocess.run(["git", *args], cwd=repo, check=True, capture_output=True,
                          text=True, env=ENV)


class RepoCase(unittest.TestCase):
    """A check run against a temporary repository whose .proto is edited in its working tree."""

    def repo(self, committed, *, commit=True):
        """-> a temporary repository. proto/sample.proto is `committed` at its HEAD
        (or, with commit=False, nothing is committed at all)."""
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        repo = tmp.name
        os.makedirs(os.path.join(repo, "proto"))
        self.write(repo, committed)
        git(repo, "-c", "init.defaultBranch=main", "init", "-q")
        git(repo, "config", "user.name", "proto compat test")
        git(repo, "config", "user.email", "proto-compat-test@example.invalid")
        if commit:
            git(repo, "add", PROTO_PATH)
            git(repo, "commit", "-q", "-m", "base")
        return repo

    def write(self, repo, text):
        with open(os.path.join(repo, PROTO_PATH), "w") as f:
            f.write(text)

    def check(self, repo, *args, env=None):
        run_env = dict(ENV)
        run_env.update(env or {})
        return subprocess.run([sys.executable, SCRIPT, *args], cwd=repo, capture_output=True,
                              text=True, env=run_env)

    def outcome(self, result):
        return f"exit {result.returncode}\nstdout: {result.stdout}stderr: {result.stderr}"


class TestFieldTypes(RepoCase):
    """A `repeated` field and a singular one are different types: swapping one for the
    other on a used number is an error. `optional` is not part of the type: it changes
    nothing on the wire."""

    def test_singular_becomes_repeated(self):
        repo = self.repo(PROTO)
        self.write(repo, PROTO.replace("  int32 count = 2;", "  repeated int32 count = 2;"))
        result = self.check(repo)
        self.assertEqual(result.returncode, 1, self.outcome(result))
        self.assertIn("ERROR", result.stdout)
        self.assertIn("was int32 count, now repeated int32 count", result.stdout)

    def test_repeated_becomes_singular(self):
        repo = self.repo(PROTO)
        self.write(repo, PROTO.replace("  repeated int32 sizes = 5;", "  int32 sizes = 5;"))
        result = self.check(repo)
        self.assertEqual(result.returncode, 1, self.outcome(result))
        self.assertIn("was repeated int32 sizes, now int32 sizes", result.stdout)

    def test_unchanged_repeated_is_ok(self):
        repo = self.repo(PROTO)
        result = self.check(repo)
        self.assertEqual(result.returncode, 0, self.outcome(result))
        self.assertIn("OK", result.stdout)

    def test_optional_added_or_removed_is_ok(self):
        for old, new in (("  optional uint32 size = 4;", "  uint32 size = 4;"),
                         ("  int32 count = 2;", "  optional int32 count = 2;")):
            with self.subTest(base=old.strip(), now=new.strip()):
                repo = self.repo(PROTO)
                self.write(repo, PROTO.replace(old, new))
                result = self.check(repo)
                self.assertEqual(result.returncode, 0, self.outcome(result))
                self.assertNotIn("ERROR", result.stdout)

    def test_two_fields_swapping_numbers_is_an_error(self):
        """What an inserted field does to a generated .proto: the fields after it keep
        their names and types and take new numbers."""
        repo = self.repo(SWAP_BASE)
        self.write(repo, SWAP_NEW)
        result = self.check(repo)
        self.assertEqual(result.returncode, 1, self.outcome(result))
        self.assertIn("count moved 1 -> 2", result.stdout)

    def test_removed_field_is_a_warning(self):
        repo = self.repo(PROTO)
        self.write(repo, PROTO.replace("  repeated int32 sizes = 5;\n", ""))
        result = self.check(repo)
        self.assertEqual(result.returncode, 0, self.outcome(result))
        self.assertIn("WARN", result.stdout)
        self.assertIn("sizes = 5 removed", result.stdout)

    def test_parse_records_repeated_in_the_type(self):
        fields = check_proto_compat.parse(PROTO)["Widget"]
        self.assertEqual(fields[2], ("count", "int32"))
        self.assertEqual(fields[3], ("tags", "repeated string"))
        self.assertEqual(fields[5], ("sizes", "repeated int32"))

    def test_parse_leaves_optional_out_of_the_type(self):
        self.assertEqual(check_proto_compat.parse(PROTO)["Widget"][4], ("size", "uint32"))


class TestBaseRevision(RepoCase):
    """A base the caller named (--base or PROTO_COMPAT_BASE) has to exist: a typo in it
    is an error, not a check that quietly does nothing. The default HEAD, when there is
    no git history to name, is still skipped."""

    def test_typo_in_base_is_an_error(self):
        repo = self.repo(PROTO)
        result = self.check(repo, "--base", "mian")
        self.assertEqual(result.returncode, 1, self.outcome(result))
        self.assertIn("ERROR", result.stderr)
        self.assertIn("mian", result.stderr)
        self.assertNotIn("skipped", result.stdout + result.stderr)

    def test_typo_in_proto_compat_base_is_an_error(self):
        repo = self.repo(PROTO)
        result = self.check(repo, env={"PROTO_COMPAT_BASE": "mian"})
        self.assertEqual(result.returncode, 1, self.outcome(result))
        self.assertIn("ERROR", result.stderr)
        self.assertIn("mian", result.stderr)

    def test_base_that_is_a_valid_number_of_commits_is_used(self):
        repo = self.repo(PROTO)
        self.write(repo, PROTO.replace("  int32 count = 2;", "  int32 count = 12;"))
        git(repo, "commit", "-q", "-am", "renumbered")
        result = self.check(repo, "--base", "HEAD~1")
        self.assertEqual(result.returncode, 1, self.outcome(result))
        self.assertIn("count renumbered 2 -> 12", result.stdout)

    def test_base_without_a_value_is_an_error(self):
        repo = self.repo(PROTO)
        result = self.check(repo, "--base")
        self.assertEqual(result.returncode, 1, self.outcome(result))
        self.assertIn("ERROR", result.stderr)

    def test_no_base_named_and_no_history_is_skipped(self):
        repo = self.repo(PROTO, commit=False)
        result = self.check(repo, PROTO_PATH)
        self.assertEqual(result.returncode, 0, self.outcome(result))
        self.assertIn("skipped", result.stdout)
        self.assertEqual(result.stderr, "")


if __name__ == "__main__":
    unittest.main()
