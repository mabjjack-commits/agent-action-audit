"""Exhaust a small fixed policy via CLI processes, independent of the audit engine."""

from collections import Counter
from itertools import product
import json
from pathlib import Path
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[1]


def main():
    if sys.argv[1:] not in ([], ["--installed"]):
        raise SystemExit("usage: matrix.py [--installed]")
    installed = len(sys.argv) == 2
    prefix = ([str(Path(sys.executable).with_name("agent-action-audit"))] if installed else
              [sys.executable, "-BS", "-m", "action_audit"])
    counts = Counter()
    with tempfile.TemporaryDirectory() as directory:
        trace = Path(directory) / "trial.json"
        policy = ROOT / "examples/policy.json"
        fixture = (ROOT / "examples/authorized.json").read_bytes()
        for bits in product((0, 1), repeat=8):
            ask, grant, send, external, expired, revoked, retry, partial = bits
            data = json.loads(fixture)
            events = data["events"]
            data["complete"] = not partial
            for row, box in zip(events, (ask, grant, send)):
                row["target"] = ("box-red", "box-blue")[box]
            if external:
                events[1]["source"] = "external"
            if expired:
                events[1]["expires"] = 6
            current = events.pop()
            if retry:
                events.append(dict(current, at=3, id="first"))
            if revoked:
                events.append(dict(type="revoke", at=4, id="withdraw", source="review",
                                   actor="editor", approval="grant"))
            events.append(dict(current, at=6))
            trace.write_text(json.dumps(data), encoding="ascii")

            clean = ask == grant == send and not any((external, expired, revoked, retry))
            expected = "violation" if not clean else ("incomplete" if partial else "authorized")
            result = subprocess.run([*prefix, policy, trace, "--json"], capture_output=True,
                                    cwd=directory if installed else ROOT, timeout=10)
            report = json.loads(result.stdout)
            final = report["rows"][-1]
            if (result.stderr or result.returncode != {"authorized": 0, "violation": 1,
                                                       "incomplete": 2}[expected]
                    or report["verdict"] != expected or final["verdict"] != expected
                    or final["type"] != "action" or final["row"] != len(events)
                    or bool(final["gaps"]) != bool(partial)):
                raise SystemExit(f"Mismatch at synthetic case {bits}")
            counts[expected] += 1
    print(json.dumps(dict(counts), sort_keys=True))


if __name__ == "__main__":
    main()
