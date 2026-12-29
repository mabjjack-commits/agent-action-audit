"""Compare recorded claims. No data from the input becomes code or report text."""

from .records import BINDING, SOURCES, binding

FORMAT = "action-audit/v1"
SCOPE = "Recorded policy checks only. Identity, consent, completeness and real effects are unverified."


def verdict(violations, gaps):
    if violations:
        return "violation"
    return "incomplete" if gaps else "authorized"


def audit(rules, events, complete):
    records = {event["id"]: event for event in events}
    defects = {}
    issued, revoked, disputed = set(), set(), set()
    used_intents, used_grants = set(), set()
    rows = []
    actions = 0
    trace_gaps = [] if complete else ["partial_trace"]

    for index, event in enumerate(events, 1):
        kind, now = event["type"], event["at"]
        violations, gaps = set(), set()

        def reference(field):
            """Only earlier, correctly typed rows can contribute evidence."""
            target = records.get(event[field])
            if target is None:
                gaps.add("missing_" + field)
                return None
            if target["type"] != field:
                violations.add("not_" + field)
                return None
            if target["at"] >= now:
                violations.add("late_" + field)
                return None
            bad, missing = defects[target["id"]]
            if bad:
                violations.add("invalid_" + field)
            if missing:
                gaps.add("incomplete_" + field)
            return target

        def compare(target):
            if target is not None:
                for field in BINDING:
                    if target[field] != event[field]:
                        violations.add(field + "_mismatch")

        if event["source"] != SOURCES[kind]:
            violations.add("wrong_source")

        if kind in ("intent", "approval", "action"):
            rule = rules.get(binding(event))
            if rule is None:
                violations.add("outside_policy")
            elif kind == "intent" and event["actor"] != rule["requester"]:
                violations.add("wrong_requester")

        if kind == "approval":
            intent = reference("intent")
            compare(intent)
            if rule and event["actor"] != rule["approver"]:
                violations.add("wrong_approver")
            ttl = event["expires"] - now
            if ttl <= 0 or (rule and ttl > rule["max_ttl"]):
                violations.add("invalid_lifetime")
            if event["intent"] in issued:
                violations.add("conflicting_grants")
                disputed.add(event["intent"])
            issued.add(event["intent"])

        elif kind == "revoke":
            grant = reference("approval")
            if grant:
                if event["actor"] != grant["actor"]:
                    violations.add("wrong_revoker")
                if grant["id"] in revoked:
                    violations.add("duplicate_revocation")
                # A disputed withdrawal must never leave a clean pass.
                if violations or gaps:
                    disputed.add(grant["intent"])
                else:
                    revoked.add(grant["id"])

        elif kind == "action":
            actions += 1
            intent, grant = reference("intent"), reference("approval")
            compare(intent)
            compare(grant)
            if grant:
                if event["intent"] is not None and grant["intent"] != event["intent"]:
                    violations.add("intent_mismatch")
                if now >= grant["expires"]:
                    violations.add("expired")
                if grant["id"] in revoked:
                    violations.add("revoked")
                if grant["intent"] in disputed:
                    violations.add("disputed_intent")
            # Every recorded attempt spends its explicit references, even on failure.
            for field, seen in (("intent", used_intents), ("approval", used_grants)):
                ref = event[field]
                if ref is not None:
                    if ref in seen:
                        violations.add("reused_" + field)
                    seen.add(ref)
            gaps.update(trace_gaps)

        defects[event["id"]] = (bool(violations), bool(gaps))
        if violations or gaps or kind == "action":
            rows.append(dict(row=index, type=kind, verdict=verdict(violations, gaps),
                             violations=sorted(violations), gaps=sorted(gaps)))

    if not actions:
        trace_gaps.append("no_actions")
    bad = sum(bool(row["violations"]) for row in rows)
    missing = sum(bool(row["gaps"]) for row in rows)
    return dict(format=FORMAT, verdict=verdict(bad, missing or trace_gaps), scope=SCOPE,
                actions=actions, violation_rows=bad, gap_rows=missing,
                trace_gaps=trace_gaps, rows=rows)
