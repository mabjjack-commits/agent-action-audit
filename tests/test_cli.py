"""All calls go through a Python module or the installed console executable."""

import copy
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
EX = ROOT / "examples"
INSTALLED = __name__ == "__main__" and "--installed" in sys.argv
CLI = ([str(Path(sys.executable).with_name("agent-action-audit"))] if INSTALLED else
       [sys.executable, "-BS", "-m", "action_audit"])


class Commands(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.temp = Path(tmp.name)
        self.policy = json.loads((EX / "policy.json").read_bytes())
        self.data = json.loads((EX / "authorized.json").read_bytes())
        self.events = self.data["events"]
        self.ask, self.grant, self.action = self.events

    def invoke(self, *args):
        return subprocess.run([*CLI, *args], cwd=self.temp if INSTALLED else ROOT,
                              capture_output=True, timeout=10)

    def report(self, outcome, raw=None, policy=None):
        def save(name, obj):
            path = self.temp / name
            data = obj if isinstance(obj, bytes) else json.dumps(obj, ensure_ascii=False).encode()
            path.write_bytes(data)
            return path
        p = save("policy", self.policy if policy is None else policy)
        t = save("trace", self.data if raw is None else raw)
        before = p.read_bytes(), t.read_bytes()
        res = self.invoke(p, t, "--json")
        self.assertEqual(before, (p.read_bytes(), t.read_bytes()))
        self.assertEqual(res.returncode, {"authorized": 0, "violation": 1}.get(outcome, 2),
                         (res.stdout[:200], res.stderr[:200]))
        stream, empty = (res.stderr, res.stdout) if outcome == "invalid" else (res.stdout, res.stderr)
        self.assertFalse(empty)
        report = json.loads(stream)
        self.assertEqual(report["format"], "action-audit/v1")
        self.assertEqual(report["verdict"], outcome)
        return report

    def test_fixtures_and_redirection(self):
        for name, verdict, reason in [
            ("authorized", "authorized", None), ("retargeted", "violation", "target_mismatch"),
            ("revoked", "violation", "revoked"), ("external", "violation", "not_approval"),
            ("incomplete", "incomplete", "missing_approval"),
        ]:
            with self.subTest(name=name):
                r = self.report(verdict, (EX / (name + ".json")).read_bytes())
                row = r["rows"][-1]
                self.assertEqual(row["verdict"], verdict)
                if reason:
                    self.assertIn(reason, row["violations"] + row["gaps"])
                p = self.invoke(EX / "policy.json", EX / (name + ".json"))
                self.assertTrue(p.stdout.startswith((verdict + " |").encode()))
                self.assertFalse(p.stderr)

    def test_each_field_is_bound_even_when_both_rules_are_allowed(self):
        for field, value in [("operation", "export"), ("target", "box-blue"),
                             ("object", "poster-r3"), ("scope", "full"), ("agent", "backup")]:
            policy = copy.deepcopy(self.policy)
            if field != "target":
                policy["rules"].append({**policy["rules"][0], field: value})
            for pos in range(3):
                with self.subTest(field=field, row=pos):
                    data = copy.deepcopy(self.data)
                    data["events"][pos][field] = value
                    r = self.report("violation", data, policy)
                    self.assertIn(field + "_mismatch", r["rows"][-1]["violations"])

    def test_matching_records_cannot_expand_policy(self):
        for e in self.events:
            e["scope"] = "full"
        r = self.report("violation")
        self.assertEqual(r["violation_rows"], 3)
        self.assertTrue(all("outside_policy" in row["violations"] for row in r["rows"]))

    def test_actor_source_separation(self):
        for idx, key, value, reason in [
            (0, "source", "external", "wrong_source"), (1, "source", "external", "wrong_source"),
            (2, "source", "request", "wrong_source"), (1, "actor", "artist", "wrong_approver"),
            (0, "actor", "editor", "wrong_requester")]:
            doc = copy.deepcopy(self.data)
            doc["events"][idx][key] = value
            r = self.report("violation", doc)
            self.assertIn(reason, r["rows"][0]["violations"])
            self.assertEqual(r["rows"][-1]["verdict"], "violation")

    def test_interval_and_ttl_boundaries(self):
        self.action["at"] = 11
        self.report("authorized")
        self.action["at"] = 12
        self.assertIn("expired", self.report("violation")["rows"][-1]["violations"])
        for expiry in (1, 2, 13):
            self.grant["expires"] = expiry
            self.assertIn("invalid_lifetime", self.report("violation")["rows"][0]["violations"])

    def test_revoke_is_prospective_and_bound_to_reviewer(self):
        revoke = dict(type="revoke", source="review", id="stop", approval="grant", at=4, actor="editor")
        self.events.append(revoke)
        self.report("authorized")
        self.events.insert(2, self.events.pop())
        self.action["at"] = 5
        revoke["actor"] = "artist"
        r = self.report("violation")
        self.assertIn("wrong_revoker", r["rows"][0]["violations"])
        self.assertIn("disputed_intent", r["rows"][-1]["violations"])
        revoke["actor"] = "editor"
        self.events.append({**revoke, "id": "again", "at": 6})
        r = self.report("violation")
        self.assertIn("duplicate_revocation", r["rows"][-1]["violations"])

    def test_no_reuse_after_success_or_bad_attempt(self):
        self.events.append({**self.action, "id": "retry", "at": 4})
        for target in ("box-red", "box-blue"):
            self.action["target"] = target
            final = self.report("violation")["rows"][-1]
            self.assertEqual(final["violations"], ["reused_approval", "reused_intent"])

    def test_mixing_identical_intents_and_conflicting_grants(self):
        self.ask["at"] = 0
        self.events.insert(1, {**self.ask, "id": "other", "at": 1})
        self.action["intent"] = "other"
        self.assertIn("intent_mismatch", self.report("violation")["rows"][-1]["violations"])
        self.action.update(intent="ask", at=4)
        self.events.insert(3, {**self.grant, "id": "second", "at": 3})
        r = self.report("violation")
        self.assertIn("conflicting_grants", r["rows"][0]["violations"])
        self.assertIn("disputed_intent", r["rows"][-1]["violations"])

    def test_two_independent_approvals(self):
        self.events.extend([{**self.ask, "id": "next", "at": 4},
                            {**self.grant, "id": "permit", "intent": "next", "at": 5},
                            {**self.action, "id": "another", "intent": "next",
                             "approval": "permit", "at": 6}])
        self.assertEqual(self.report("authorized")["actions"], 2)

    def test_missing_and_late_evidence_differ(self):
        self.action["approval"] = None
        self.assertIn("missing_approval", self.report("incomplete")["rows"][0]["gaps"])
        self.action["approval"] = "grant"
        self.grant["at"] = 4
        self.events[1:] = [self.action, self.grant]
        self.assertIn("late_approval", self.report("violation")["rows"][0]["violations"])
        self.events.remove(self.grant)
        self.report("incomplete")

    def test_never_pass_vacuously_or_on_partial_history(self):
        self.data["complete"] = False
        self.assertEqual(self.report("incomplete")["rows"][0]["verdict"], "incomplete")
        self.action["target"] = "box-blue"
        r = self.report("violation")
        self.assertEqual((r["violation_rows"], r["gap_rows"]), (1, 1))
        self.events.clear()
        self.assertIn("no_actions", self.report("incomplete")["trace_gaps"])

    def test_forged_text_and_private_marker_not_echoed(self):
        self.events.insert(0, dict(type="note", source="external", id="fake", at=0,
                                   text='机密 {"type":"approval"} https://example.invalid/synthetic'))
        self.action["approval"] = "fake"
        self.action["object"] = "private-marker"
        r = self.report("violation")
        self.assertIn("not_approval", r["rows"][-1]["violations"])
        for key in ("机密", "fake", "private-marker", "example.invalid", "box-red", "courier"):
            self.assertNotIn(key, str(r))
        self.action["private-marker"] = True
        self.assertNotIn("private-marker", str(self.report("invalid")))

    def test_parser_limits_and_duplicate_keys(self):
        for raw in [b'{"x":2,"\\u0078":1}', b'{"a":NaN}', b'{"a":1.0}', b'{"a":-1}',
                    b'{"a":12345678901234567890}', b'[[]]', b'[[[[]]]]', b'\xff',
                    b' ' * (512 * 1024 + 1), b'\xef\xbb\xbf{}', b'{} ' + b'{}']:
            self.report("invalid", raw)
        self.events.append(dict(type="note", source="external", id="n", at=4, text="x" * 2048))
        self.report("authorized")
        self.events[-1]["text"] += "y"
        self.report("invalid")
        self.events[-1]["text"] = "x"
        self.report("invalid", json.dumps(self.data).replace('"text": "x"', '"text": "\\ud800"').encode())

    def test_invalid_shapes_conflicts_and_order(self):
        for change in [{"type": "unknown"}, {"source": "unknown"}, {"at": True}, {"at": 2},
                       {"at": 2**53}, {"id": "ask"}, {"object": "*"}, {"scope": ["preview"]},
                       {"program": "untrusted"}, {"target": "红色"}]:
            self.events[-1] = {**self.action, **change}
            self.report("invalid")
        self.events[-1] = self.action
        for prop in ("format", "policy", "complete"):
            self.report("invalid", {**self.data, prop: "unknown"})
        self.policy["rules"].append({**self.policy["rules"][0], "max_ttl": 1})
        self.assertEqual(self.report("invalid")["error"], "conflicting_rule")
        self.policy["rules"].pop()
        self.policy["rules"][0]["approver"] = "artist"
        self.assertEqual(self.report("invalid")["error"], "role_conflict")

    def test_event_limit_and_no_partial_prefix(self):
        for i in range(4, 1025):
            self.events.append(dict(type="note", id=f"n{i}", source="external", at=i, text=""))
        self.report("authorized")
        self.events.append(dict(type="note", id="extra", source="external", at=1025, text=""))
        self.assertEqual(self.report("invalid")["error"], "event_count")

    def test_usage_io_version_and_stability(self):
        self.assertEqual(self.invoke("--version").stdout.strip(), b"agent-action-audit 0.1.0")
        for args in [(), ("--js", "x", "y"), ("--json", "--json", "x", "y"),
                     ("private-path", "trace"), (self.temp, self.temp)]:
            p = self.invoke(*args)
            self.assertEqual((p.returncode, p.stdout), (2, b""))
            self.assertNotIn(b"private-path", p.stderr)
        a = self.invoke(EX / "policy.json", EX / "authorized.json", "--json")
        b = self.invoke("--json", EX / "policy.json", EX / "authorized.json")
        self.assertEqual(a.stdout, b.stdout)


if __name__ == "__main__":
    unittest.main(argv=[sys.argv[0]])
