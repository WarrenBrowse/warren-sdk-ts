#!/usr/bin/env python3
"""Refuses to package a bench build of the helper or of the napi addon.

A bench build (`warren-host-bench`, `--features bench` on either crate) is
pointed at an isolated test fleet's API and keys. It must never reach a user.
Its build script already refuses to run on CI; this is the second gate, at
packaging: a file whose name says bench, or whose bytes hold the marker every
bench build carries in its version line ("BENCH, not for release"), is
refused. The bytes are read, nothing is run, so a binary for another
architecture or OS is checked as well as a native one.

Usage: refuse-bench-helper.py <file>...  (exit 1 on any bench build)
"""

import sys
from pathlib import Path

MARKER = b"BENCH, not for release"


def bench_reason(path):
    """Why `path` is a bench build, or None."""
    if "bench" in path.name.lower():
        return "its name says bench"
    marker_seen = False
    tail = b""
    with path.open("rb") as handle:
        while chunk := handle.read(1 << 20):
            if MARKER in tail + chunk:
                marker_seen = True
                break
            tail = chunk[-(len(MARKER) - 1):]
    if marker_seen:
        return "it carries the bench marker"
    return None


def main(argv):
    if not argv:
        print("usage: refuse-bench-helper.py <file>...", file=sys.stderr)
        return 2
    refused = False
    for name in argv:
        path = Path(name)
        reason = bench_reason(path)
        if reason:
            print(f"::error::{path} is a bench build ({reason}): a bench build is never packaged")
            refused = True
    return 1 if refused else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
