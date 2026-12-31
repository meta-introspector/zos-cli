#!/usr/bin/env python3
"""Print the JSON report found on stdin.

    build/ci/zos bootstrap zos --json | scripts/first-json.py > report.json

`--json` does write its report to stdout, but so does everything the command
does on the way: the source-tarball summary and wrangler's deploy output are
not quiet, and they come first. `json.load` on the whole stream therefore
fails on a run that produced a perfectly good report, which is how a check
failure ended up on the dashboard as "no report" instead of as its reason.

So the report is pulled out of the stream instead of being expected to be the
whole of it. Every `{` is tried in order and the first object that parses
with the report's shape — `ok`, `files`, `errors` — wins; if the shape ever
changes, the first object that parses at all is used rather than reporting
nothing. Exits 1 when stdin carries no JSON, so a caller can tell "no report"
from "a report that says not ok".
"""

from __future__ import annotations

import json
import sys

SHAPE = {"ok", "files", "errors"}


def main() -> int:
    text = sys.stdin.read()
    decoder = json.JSONDecoder()

    fallback = None
    for index, char in enumerate(text):
        if char != "{":
            continue
        try:
            report, _ = decoder.raw_decode(text[index:])
        except ValueError:
            continue
        if not isinstance(report, dict):
            continue
        if SHAPE <= report.keys():
            json.dump(report, sys.stdout, indent=2)
            print()
            return 0
        if fallback is None:
            fallback = report

    if fallback is None:
        return 1
    json.dump(fallback, sys.stdout, indent=2)
    print()
    return 0


if __name__ == "__main__":
    sys.exit(main())
