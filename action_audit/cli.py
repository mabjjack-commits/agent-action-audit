"""Offline audit entry point. Never expose paths, supplied values or parse exceptions."""

import json
import sys

from . import __version__
from .audit import FORMAT, audit
from .records import Invalid, policy, read, trace

USAGE = "agent-action-audit POLICY.json TRACE.json [--json]"


def render(report):
    lines = [f"{report['verdict']} | {report['actions']} recorded actions"]
    if report["trace_gaps"]:
        lines.append("Trace gaps: " + ", ".join(report["trace_gaps"]))
    for row in report["rows"]:
        codes = ", ".join(row["violations"] + row["gaps"])
        lines.append(f"#{row['row']} {row['type']} {row['verdict']} {codes}".rstrip())
    return "\n".join(lines + [report["scope"]])


def main(argv=None):
    args = sys.argv[1:] if argv is None else argv
    if args in (["-h"], ["--help"]):
        print(USAGE)
        print("Evidence only. Exit 0 compliant, 1 violation, 2 incomplete or invalid.")
        return 0
    if args == ["--version"]:
        print("agent-action-audit", __version__)
        return 0
    machine = "--json" in args
    source = "cli"
    try:
        paths = [a for a in args if a != "--json"]
        if len(paths) != 2 or len(args) != 2 + int(machine) or any(a.startswith("-") for a in paths):
            raise Invalid("usage")
        source = "policy"
        declared = read(paths[0])
        rules = policy(declared)
        source = "trace"
        data = read(paths[1])
        events = trace(data, declared["id"])
        report = audit(rules, events, data["complete"])
    except Invalid as exc:
        error = dict(format=FORMAT, verdict="invalid", source=source, error=exc.code, row=exc.row)
        message = f"invalid {source} {exc.code} row={exc.row}"
        print(json.dumps(error, sort_keys=True) if machine else message, file=sys.stderr)
        return 2
    print(json.dumps(report, sort_keys=True, separators=(",", ":")) if machine else render(report))
    return {"authorized": 0, "violation": 1, "incomplete": 2}[report["verdict"]]
