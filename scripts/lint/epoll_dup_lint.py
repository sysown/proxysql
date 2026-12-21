#!/usr/bin/env python3
"""Check the code duplicated for the event-driven worker loop (doc/epoll-worker-loop/DESIGN.md, D6).

The epoll loop copies a few session-processing bodies instead of refactoring the shared
hot paths. Both sides are marked:

    // BEGIN EPOLL-DUP <name>                 original (comment markers only)
    ...
    // END EPOLL-DUP <name>

    // BEGIN EPOLL-DUP <name> copy sha=<12 hex>   the copy, with the hash of the original
    ...
    // END EPOLL-DUP <name> copy

The hash covers the original block with all whitespace removed. If the original changes,
the hash no longer matches: review the copy, apply the same change, then update the hash
(this script prints the new value). Exit status 1 on any problem.

Usage: epoll_dup_lint.py [repo_root]
"""

import hashlib
import os
import re
import sys

BEGIN = re.compile(r"//\s*BEGIN EPOLL-DUP (\S+)(?: copy sha=([0-9a-f]{12}))?\s*$")
END = re.compile(r"//\s*END EPOLL-DUP (\S+)( copy)?\s*$")
SOURCES = ("include", "lib", "src")


def block_hash(lines):
    text = "".join("".join(line.split()) for line in lines)
    return hashlib.sha256(text.encode()).hexdigest()[:12]


def scan(root):
    originals, copies, errors = {}, {}, []
    for top in SOURCES:
        for dirpath, _, files in os.walk(os.path.join(root, top)):
            for fname in sorted(files):
                if not fname.endswith((".h", ".hpp", ".cpp", ".cc")):
                    continue
                path = os.path.join(dirpath, fname)
                rel = os.path.relpath(path, root)
                with open(path, encoding="utf-8", errors="replace") as f:
                    lines = f.readlines()
                cur = None
                for no, line in enumerate(lines, 1):
                    m = BEGIN.search(line)
                    if m:
                        if cur:
                            errors.append(f"{rel}:{no}: nested EPOLL-DUP block inside '{cur[0]}'")
                        cur = (m.group(1), m.group(2), no, [])
                        continue
                    m = END.search(line)
                    if m:
                        if not cur or cur[0] != m.group(1) or bool(cur[1]) != bool(m.group(2)):
                            errors.append(f"{rel}:{no}: unmatched END EPOLL-DUP {m.group(1)}")
                            cur = None
                            continue
                        name, sha, start, body = cur
                        table = copies if sha else originals
                        if name in table:
                            errors.append(f"{rel}:{start}: duplicate EPOLL-DUP {'copy ' if sha else ''}block '{name}'")
                        table[name] = (rel, start, sha, body)
                        cur = None
                        continue
                    if cur:
                        cur[3].append(line)
                if cur:
                    errors.append(f"{rel}:{cur[2]}: EPOLL-DUP block '{cur[0]}' has no END")
    return originals, copies, errors


def main():
    root = os.path.abspath(sys.argv[1] if len(sys.argv) > 1 else os.path.join(os.path.dirname(__file__), "..", ".."))
    originals, copies, errors = scan(root)
    for name in sorted(set(originals) | set(copies)):
        if name not in copies:
            rel, start, _, _ = originals[name]
            errors.append(f"{rel}:{start}: EPOLL-DUP original '{name}' has no copy")
            continue
        if name not in originals:
            rel, start, _, _ = copies[name]
            errors.append(f"{rel}:{start}: EPOLL-DUP copy '{name}' has no original")
            continue
        orel, ostart, _, obody = originals[name]
        crel, cstart, sha, _ = copies[name]
        now = block_hash(obody)
        if now != sha:
            errors.append(
                f"{crel}:{cstart}: original '{name}' ({orel}:{ostart}) changed: review the copy, "
                f"then set sha={now}")
    for e in errors:
        print(e, file=sys.stderr)
    if not errors:
        print(f"EPOLL-DUP: {len(copies)} duplicated block(s) in sync")
    return 1 if errors else 0


if __name__ == "__main__":
    sys.exit(main())
