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


SERVICE = """syntax = "proto3";
package test;

service Agent {
  rpc Start(Widget) returns (Widget);
%s}
"""


class TestNewRPCs(RepoCase):
    """A new RPC's comment has to say what happens with a peer that lacks it."""

    def new_rpc(self, text):
        repo = self.repo(SERVICE % "")
        self.write(repo, SERVICE % text)
        return self.check(repo)

    def test_comment_that_speaks_of_an_older_peer(self):
        for comment in ("An older agent answers Unimplemented, which is success.",
                        "An agent that predates it keeps the VIP.",
                        "A control plane older than this RPC refuses it.",
                        "An older control plane without it is not asked.",
                        "An older workloadagent refuses it.",
                        "An older l4lb refuses it.",
                        "An l4lb whose balancer object predates it says so.",
                        "On Unimplemented the caller sends the content."):
            with self.subTest(comment=comment):
                result = self.new_rpc(f"  // {comment}\n  rpc Stop(Widget) returns (Widget);\n")
                self.assertEqual(result.returncode, 0, self.outcome(result))

    def test_older_about_something_else(self):
        for comment in ("Removes files older than 1h.", "Sends the older set again.",
                        "Agents older than 10 days are dropped.",
                        "Drops nodes older than one hour.", "Closes older sessions on nodes.",
                        "The node's snapshot predates the backup.", "Stops it."):
            with self.subTest(comment=comment):
                result = self.new_rpc(f"  // {comment}\n  rpc Stop(Widget) returns (Widget);\n")
                self.assertEqual(result.returncode, 1, self.outcome(result))
                self.assertIn("Agent.Stop is new", result.stdout)

    def test_where_the_comment_stands(self):
        for text, ok in (
                ("  /* An older agent\n   * answers Unimplemented. */\n  rpc Stop(Widget) returns (Widget);\n", True),
                ("  // An older\n  // agent refuses it.\n  rpc Stop(Widget) returns (Widget) {}\n", True),
                ("  rpc Stop(Widget) returns (Widget);  // an older agent refuses it\n", True),
                ("  rpc Stop(Widget) returns (Widget) {  // an older agent refuses it\n  }\n", True),
                ("  rpc Stop(Widget) returns (Widget) {}  // an older agent refuses it\n", True),
                ("  rpc Stop(Widget) returns (Widget) { option (o) = { a: 1 }; }  // an older agent refuses it\n", True),
                ("  rpc Stop(Widget) returns (Widget) {\n    // An older agent refuses it.\n  }\n", True),
                ("  rpc Stop(Widget) returns (Widget) {\n  }  // an older agent refuses it\n", True),
                ("  // An older agent refuses it.\n\n  rpc Stop(Widget) returns (Widget);\n", False),
                ("  // An older agent refuses it.\n  rpc Stop(Widget) returns (Widget);\n"
                 "  rpc Halt(Widget) returns (Widget);\n", False)):
            with self.subTest(text=text):
                result = self.new_rpc(text)
                self.assertEqual(result.returncode, 0 if ok else 1, self.outcome(result))

    def test_rpc_in_a_block_comment_is_none(self):
        result = self.new_rpc("  /* rpc Stop(Widget)\n  rpc Halt(Widget) returns (Widget); */\n")
        self.assertEqual(result.returncode, 0, self.outcome(result))

    def test_rpc_over_several_lines(self):
        text = "  rpc Stop(\n      stream Widget  // what to stop\n  ) returns\n      (Widget);\n"
        result = self.new_rpc("  // An older agent refuses it.\n" + text)
        self.assertEqual(result.returncode, 0, self.outcome(result))
        result = self.new_rpc(text)
        self.assertEqual(result.returncode, 1, self.outcome(result))
        self.assertIn("Agent.Stop is new", result.stdout)

    def test_signature_change_over_several_lines(self):
        repo = self.repo(SERVICE % "")
        self.write(repo, SERVICE.replace("Start(Widget)", "Start(\n    stream Widget)") % "")
        result = self.check(repo)
        self.assertEqual(result.returncode, 1, self.outcome(result))
        self.assertIn("Agent.Start was (Widget) returns (Widget), now (stream Widget)", result.stdout)

    def test_rpc_it_cannot_read_is_an_error(self):
        result = self.new_rpc("  rpc Stop(Widget);\n")
        self.assertEqual(result.returncode, 1, self.outcome(result))
        self.assertIn("cannot read 'rpc Stop(Widget)'", result.stderr)


class TestSyntax(unittest.TestCase):
    def test_fields_wherever_the_lines_break(self):
        got = check_proto_compat.parse('''
message A { int32 a = 1; string b = 2 [json_name = "x;}"]; }  // c = 3;
/* message B { int32 a = 1; } */
message C {
  map<string,
      int32> m = 1;
  oneof o { bool p = 2; }
  message D { enum E { X = 0; Y = -1; } }
  string url = 3 [(opt) = { a: 1; }, deprecated = true];  // "
  int32 last = 4;
}''')
        self.assertEqual(got, {
            "A": {1: ("a", "int32"), 2: ("b", "string")},
            "C": {1: ("m", "map<string, int32>"), 2: ("p", "bool"), 3: ("url", "string"), 4: ("last", "int32")},
            "enum C.D.E": {0: ("X", "enum"), -1: ("Y", "enum")},
        })


class TestFiles(RepoCase):
    """Which files are read: also a new one git does not know yet, and one that is gone."""

    def test_untracked_file_is_checked(self):
        repo = self.repo(PROTO)
        with open(os.path.join(repo, "proto", "new.proto"), "w") as f:
            f.write(SERVICE % "")
        result = self.check(repo)
        self.assertEqual(result.returncode, 1, self.outcome(result))
        self.assertIn("proto/new.proto: Agent.Start is new", result.stdout)
        with open(os.path.join(repo, ".gitignore"), "w") as f:
            f.write("new.proto\n")
        result = self.check(repo)
        self.assertEqual(result.returncode, 0, self.outcome(result))

    def test_removed_file_is_a_warning(self):
        for args in ((), (PROTO_PATH,)):
            for staged in (False, True):
                with self.subTest(args=args, staged=staged):
                    repo = self.repo(PROTO + SERVICE.split("package test;")[1] % "")
                    if staged:
                        git(repo, "rm", "-q", PROTO_PATH)
                    else:
                        os.remove(os.path.join(repo, PROTO_PATH))
                    result = self.check(repo, *args)
                    self.assertEqual(result.returncode, 0, self.outcome(result))
                    self.assertIn("WARN  proto/sample.proto: file removed", result.stdout)
                    self.assertIn("Widget: removed", result.stdout)
                    self.assertIn("Agent.Start removed", result.stdout)

    def test_paths_are_from_the_current_directory(self):
        repo = self.repo(PROTO)
        self.write(repo, PROTO.replace("  int32 count = 2;", "  int32 count = 12;"))
        for args in ((), ("sample.proto",), (os.path.join(os.path.realpath(repo), PROTO_PATH),)):
            with self.subTest(args=args):
                result = self.check(os.path.join(os.path.realpath(repo), "proto"), *args)
                self.assertEqual(result.returncode, 1, self.outcome(result))
                self.assertIn("count renumbered 2 -> 12", result.stdout)


class TestArguments(RepoCase):
    def test_mistyped_option_or_file_is_an_error(self):
        for args, said in ((("--bas", "HEAD"), "--bas"), (("--strict",), "--strict"),
                           (("proto/smaple.proto",), "proto/smaple.proto")):
            with self.subTest(args=args):
                result = self.check(self.repo(PROTO), *args)
                self.assertEqual(result.returncode, 1, self.outcome(result))
                self.assertIn("ERROR", result.stdout + result.stderr)
                self.assertIn(said, result.stdout + result.stderr)

    def test_base_after_the_file(self):
        repo = self.repo(PROTO)
        self.write(repo, PROTO.replace("  int32 count = 2;", "  int32 count = 12;"))
        git(repo, "commit", "-q", "-am", "renumbered")
        for args in ((PROTO_PATH, "--base", "HEAD~1"), (PROTO_PATH, "--base=HEAD~1"),
                     ("--base", "HEAD~1", PROTO_PATH)):
            with self.subTest(args=args):
                result = self.check(repo, *args)
                self.assertEqual(result.returncode, 1, self.outcome(result))
                self.assertIn("count renumbered 2 -> 12", result.stdout)


if __name__ == "__main__":
    unittest.main()
