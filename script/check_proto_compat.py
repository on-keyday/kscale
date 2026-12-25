#!/usr/bin/env python3
"""Fail if a .proto change breaks wire compatibility with the committed version.

Protobuf identifies fields on the wire by NUMBER, and a node running an older
build keeps sending the old numbers. The generators derive numbers from
declaration order, so an inserted field silently renumbers everything after it:
85d4fe8 did exactly that to stat.Stats, and a CP on the new numbering misread
every not-yet-upgraded node (notes/bugs/bug_2026_09_25_stats_proto_renumbered.md).

For every .proto git does not ignore, committed or not (or the paths given), this compares each message /
oneof / extend field and each enum value against the same file at a base git
revision (default HEAD) and reports:

  ERROR  an existing field or enum value got a different number
  ERROR  a number now carries a field/value of a different type (reuse). A type includes
         its `repeated` label: int32 and repeated int32 are different fields, and a
         singular one becoming a list is an error. `optional` is not part of a type.
  WARN   a number now carries a differently NAMED field of the same type (a
         rename: wire-compatible, but JSON/CLI names change)
  WARN   a field/value was removed (reserve its number so it is never reused)

New fields are fine. Only the change since the base is seen: a number freed
earlier is protected by its `reserved` line alone. It also compares the RPCs:

  ERROR  an existing RPC takes or returns another message, or changed streaming
  ERROR  a new RPC in a hand-written .proto whose comment does not say what
         happens with a peer that lacks it. The control plane and the agents run
         mixed versions during every rollout (docs/version-skew.md), and an older
         peer answers Unimplemented. The comment has to speak of an older peer
         ("an older agent ...", "a control plane that predates ...") or of
         Unimplemented; "files older than 1h" is not that.
  WARN   an RPC was removed (or renamed): an older peer that calls it now gets
         Unimplemented

A .proto that is gone counts as empty: a WARN for each message, enum and RPC it had.
A message or RPC that moved to another .proto is compared with nothing there: it is
reported as removed here and new there.

Exit 1 on any ERROR, and on arguments it cannot use: an unknown option, or a FILE that is
neither on disk nor in the base.

  script/check_proto_compat.py [--base REV] [FILE.proto ...]
  PROTO_COMPAT_BASE=REV  same as --base
  PROTO_COMPAT_SKIP=1    skip the check (an intentional, coordinated break)

A base named by --base or PROTO_COMPAT_BASE that git cannot read is an error (exit 1):
a mistyped one checked nothing and still exited 0. Only the default HEAD, where there is
no git history to name it, is skipped.

script/check_proto_compat_test.py runs these rules against made-up .proto files.
"""
import argparse
import os
import re
import subprocess
import sys

FIELD = re.compile(r"(optional |repeated )?(map ?<[^>]+>|[\w.]+) (\w+) ?= ?(\d+) ?(?:\[|$)")
ENUM_VALUE = re.compile(r"(\w+) ?= ?(-?\d+) ?(?:\[|$)")
RPC = re.compile(r"rpc (\w+) ?\( ?(stream )?([\w.]+) ?\) ?returns ?\( ?(stream )?([\w.]+) ?\)$")
BLOCK = re.compile(r"(message|enum|oneof|extend|service) ([\w.]+)$")

# What a new RPC's comment has to speak of: a peer that lacks it. Words are all this sees:
# it stops a comment that forgot the question, not one that answers it wrongly.
_PEER = (r"(?:\w*agents?|peers?|control[ -]planes?|cp|l4lbs?|popcaches?|nodes?|clients?|servers?|cli|katui|"
         r"nodewatch|metricsgw|containerd|builds?|binary|binaries)")
SKEW_COMMENT = re.compile(
    r"\bunimplemented\b"
    rf"|\bolder (?!than\b)(?:[\w-]+ )?{_PEER}\b"
    rf"|\b{_PEER} (?:(?:that|which) (?:is|are) )?older than (?:this|that|it|the (?:rpc|method|field|feature)|v?\d+\.\d+)\b"
    rf"|\b{_PEER} (?:that |which |whose [^.;]*)?predates?\b", re.I)

# In this order: a comment sign inside a string is not a comment, and the other way round.
TOKEN = re.compile(r"""
    (?P<string>"(?:\\.|[^"\\\n])*"|'(?:\\.|[^'\\\n])*')
  | (?P<line>//[^\n]*)
  | (?P<block>/\*.*?(?:\*/|\Z))
  | (?P<newline>\n)
  | (?P<other>[^"'/\n{};\[\]]+|.)""", re.X | re.S)


def statements(text):
    """-> [(code, end, comment)]: the statements of a .proto wherever its lines break.
    code has single spaces and no comments; end is what ended it: ";", "{" or "}" (whose
    code is empty). comment is what stands right above the statement (no blank line
    between), inside it (for an rpc: also in its body), or after it on its last line."""
    out = []
    opened = []  # the statements whose block is open, as indexes of out
    last = 0  # the statement that ended last; for a "}", the one that opened the block
    code, above, depth = "", [], 0
    ended_here = False  # a statement ended on this line: a comment now is about it
    line_empty = True
    for m in TOKEN.finditer(text):
        kind, tok = m.lastgroup, m.group()
        if kind == "newline":
            if line_empty and not code.strip():
                above = []
            code += " "
            ended_here, line_empty = False, True
            continue
        if kind != "other" or tok.strip():
            line_empty = False
        if kind in ("line", "block"):
            words = re.sub(r"^\s*\*(?!/)", " ", tok[2:].removesuffix("*/") if kind == "block" else tok[2:], flags=re.M)
            words = " ".join(words.split())
            if ended_here and not code.strip():
                out[last][2] += " " + words
            elif opened and not code.strip() and out[opened[-1]][0].startswith("rpc "):
                out[opened[-1]][2] += " " + words
            else:
                above.append(words)
            code += " "
        elif tok in ("{", "}", ";") and depth == 0:
            out.append([" ".join(code.split()), tok, " ".join(above)])
            last = len(out) - 1
            if tok == "{":
                opened.append(last)
            elif tok == "}" and opened:
                last = opened.pop()
            code, above, ended_here = "", [], True
        else:
            depth += {"[": 1, "]": -1}.get(tok, 0)
            code += tok
    return [tuple(s) for s in out]


def parse(text):
    """-> {container: {number: (name, type)}} for message/oneof/extend fields and
    enum values. A oneof's fields belong to its enclosing message (one number
    space), so they are recorded under the message. A type is written with its
    `repeated` label ("repeated int32") and without `optional`."""
    out = {}
    stack = []  # (kind, name)
    for code, end, _ in statements(text):
        if end == "{":
            m = BLOCK.match(code)
            stack.append((m.group(1), m.group(2)) if m else ("", ""))
            continue
        if end == "}":
            if stack:
                stack.pop()
            continue
        if not stack:
            continue
        kind = stack[-1][0]
        container = ".".join(n for k, n in stack if k != "oneof")
        if kind in ("message", "oneof", "extend"):
            f = FIELD.match(code)
            if f:
                label, typ, name, num = f.group(1), f.group(2), f.group(3), int(f.group(4))
                if label == "repeated ":
                    # `repeated` belongs to the type: a field that held one value and
                    # now holds a list is not the same field, even though the numbers
                    # of a singular int32 and a repeated unpacked int32 look alike.
                    typ = "repeated " + typ
                # `optional` is left out: it changes nothing on the wire.
                out.setdefault(container, {})[num] = (name, typ)
        elif kind == "enum":
            e = ENUM_VALUE.match(code)
            if e:
                out.setdefault("enum " + container, {})[int(e.group(2))] = (e.group(1), "enum")
    return out


def parse_rpcs(text):
    """-> {(service, rpc): (signature, comment)}, the comment as statements has it."""
    out = {}
    service = ""
    for code, _, comment in statements(text):
        m = BLOCK.match(code)
        if m and m.group(1) == "service":
            service = m.group(2)
        r = RPC.match(code)
        if r:
            name, sreq, req, sresp, resp = r.groups()
            sig = f"({'stream ' if sreq else ''}{req}) returns ({'stream ' if sresp else ''}{resp})"
            out[(service, name)] = (sig, comment)
        elif re.match(r"rpc\b(?! ?=)", code) and service:
            sys.exit(f"proto compat: ERROR cannot read {code!r}")
    return out


def compare_rpcs(path, old, new, generated):
    errors, warns = [], []
    for (service, name), (sig, _) in old.items():
        if (service, name) not in new:
            warns.append(f"{path}: {service}.{name} removed: an older peer that calls it gets Unimplemented")
        elif new[(service, name)][0] != sig:
            errors.append(f"{path}: {service}.{name} was {sig}, now {new[(service, name)][0]}")
    for (service, name), (_, comment) in new.items():
        if (service, name) not in old and not generated and not SKEW_COMMENT.search(comment):
            errors.append(f"{path}: {service}.{name} is new: say in its comment what happens with an older "
                          "peer, which answers Unimplemented (docs/version-skew.md)")
    return errors, warns


def base_text(rev, path):
    try:
        # "./": from the current directory, as FILE is.
        return subprocess.run(["git", "show", f"{rev}:./{os.path.relpath(path)}"], check=True,
                              capture_output=True, text=True).stdout
    except subprocess.CalledProcessError:
        return None  # new file (or not in rev): nothing to break


def all_protos(rev):
    """Every .proto below the current directory: on disk, unless git ignores it, or in rev."""
    names = ""
    for cmd in (["git", "ls-files", "-z", "--cached", "--others", "--exclude-standard"],
                ["git", "ls-tree", "-r", "-z", "--name-only", rev]):
        names += subprocess.run(cmd, check=True, capture_output=True, text=True).stdout
    return sorted({n for n in names.split("\0") if n.endswith(".proto")})


class Arguments(argparse.ArgumentParser):
    def error(self, message):  # exit 1, as for every other ERROR
        self.exit(1, f"proto compat: ERROR {message}\n{self.format_usage()}")


def compare(path, old, new):
    errors, warns = [], []
    for container, oldf in old.items():
        newf = new.get(container)
        where = f"{path}: {container}"
        if newf is None:
            warns.append(f"{where}: removed ({len(oldf)} numbers now free — reserve them)")
            continue
        new_by_name = {name: num for num, (name, _) in newf.items()}
        for num, (name, typ) in sorted(oldf.items()):
            if num in newf:
                nname, ntyp = newf[num]
                if ntyp != typ:
                    errors.append(f"{where}: number {num} was {typ} {name}, now {ntyp} {nname} (reused with another type)")
                elif nname != name:
                    if name in new_by_name:
                        errors.append(f"{where}: {name} moved {num} -> {new_by_name[name]} (and {num} is now {nname})")
                    else:
                        warns.append(f"{where}: number {num} renamed {name} -> {nname}")
            elif name in new_by_name:
                errors.append(f"{where}: {name} renumbered {num} -> {new_by_name[name]}")
            else:
                warns.append(f"{where}: {name} = {num} removed (reserve {num})")
    return errors, warns


def main(argv):
    if os.environ.get("PROTO_COMPAT_SKIP") == "1":
        print("proto compat: skipped (PROTO_COMPAT_SKIP=1)")
        return 0
    # No abbreviations: --bas is a typo, not --base.
    parser = Arguments(prog="check_proto_compat.py", allow_abbrev=False,
                       description="Fail if a .proto change breaks wire compatibility with the committed version.")
    parser.add_argument("--base", metavar="REV", help="the revision to compare with (HEAD, HEAD~7, a tag, a commit)")
    parser.add_argument("files", metavar="FILE.proto", nargs="*", help="default: every .proto git does not ignore")
    args = parser.parse_intermixed_args(argv)
    if args.base is not None and not args.base.strip():
        parser.error("--base needs a revision git can read (HEAD, HEAD~7, a tag, a commit)")
    base = args.base or os.environ.get("PROTO_COMPAT_BASE") or ""
    named = bool(base)  # a base the caller asked for: a bad one must not pass quietly
    base = base or "HEAD"
    if subprocess.run(["git", "rev-parse", "--verify", "-q", base], capture_output=True).returncode != 0:
        if named:
            # A mistyped --base or PROTO_COMPAT_BASE once ended in exit 0 and a line about
            # missing history: the check looked like it passed and compared nothing.
            print(f"proto compat: ERROR base {base!r} is not a revision git can read "
                  f"(a typo in --base or PROTO_COMPAT_BASE?). Name one that exists, or "
                  "drop it to compare against HEAD.", file=sys.stderr)
            return 1
        print(f"proto compat: base {base!r} not found (no git history?) — skipped")
        return 0
    paths = args.files or all_protos(base)
    errors, warns = [], []
    for path in paths:
        old, text = base_text(base, path), ""
        if os.path.exists(path):
            with open(path) as f:
                text = f.read()
        elif old is None:
            if args.files:
                errors.append(f"{path}: no such file, here or in {base}")
            continue  # else added to the index and deleted again
        else:
            warns.append(f"{path}: file removed")
        old = old or ""  # new file: only its RPCs' comments are checked
        e, w = compare(path, parse(old), parse(text))
        re_, rw = compare_rpcs(path, parse_rpcs(old), parse_rpcs(text), "Code generated" in text[:200])
        errors += e + re_
        warns += w + rw
    for w in warns:
        print("WARN  " + w)
    for e in errors:
        print("ERROR " + e)
    if errors:
        print(f"proto compat: {len(errors)} error(s) vs {base}. Append new fields with new "
              "numbers instead (for generated stat categories: appended_categories). "
              "PROTO_COMPAT_SKIP=1 only for a deliberate, fleet-wide coordinated break.")
        return 1
    print(f"proto compat: OK vs {base} ({len(paths)} files, {len(warns)} warning(s))")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
