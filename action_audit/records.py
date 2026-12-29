"""Closed data formats. Diagnostics contain fixed codes and row numbers only."""

import json
import os
import re
import stat

SIZE = 512 * 1024
MAX_TIME = 2**53 - 1
TOKEN = re.compile(r"[A-Za-z][A-Za-z0-9_.-]{0,63}")
BINDING = ("operation", "target", "object", "scope", "agent")
SOURCES = {"intent": "request", "approval": "review", "revoke": "review",
           "action": "receipt", "note": "external"}
EXTRA = {
    "intent": {*BINDING, "actor"},
    "approval": {*BINDING, "actor", "intent", "expires"},
    "revoke": {"actor", "approval"},
    "action": {*BINDING, "intent", "approval"},
    "note": {"text"},
}


class Invalid(Exception):
    def __init__(self, code, row=0):
        self.code = code
        self.row = row


def check(valid, code, row=0):
    if not valid:
        raise Invalid(code, row)


def unique(pairs):
    result = {}
    for key, value in pairs:
        check(key not in result, "duplicate_key")
        result[key] = value
    return result


def number(token):
    check(len(token) <= 16 and token.isascii() and token.isdigit(), "unsigned_integer")
    return int(token)


def read(path):
    try:
        check(stat.S_ISREG(os.lstat(path).st_mode), "regular_file")
        flags = os.O_RDONLY | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_NOFOLLOW", 0)
        with os.fdopen(os.open(path, flags | getattr(os, "O_BINARY", 0)), "rb") as stream:
            check(stat.S_ISREG(os.fstat(stream.fileno()).st_mode), "regular_file")
            raw = stream.read(SIZE + 1)
        check(len(raw) <= SIZE, "size_limit")
        text = raw.decode("utf-8")
        # Bound nesting before invoking the recursive decoder.
        depth = count = 0
        quoted = escaped = False
        for c in text:
            if escaped:
                escaped = False
            elif quoted and c == "\\":
                escaped = True
            elif c == '"':
                quoted = not quoted
            elif not quoted and c in "{}[],":
                depth += (c in "[{") - (c in "]}")
                count += 1
                check(0 <= depth <= 3 and count <= 20000, "structure_limit")
        return json.loads(text, object_pairs_hook=unique, parse_int=number,
                          parse_float=number, parse_constant=number)
    except OSError:
        raise Invalid("file_error") from None
    except (ValueError, RecursionError):
        raise Invalid("invalid_json") from None


def exact(data, keys, row=0):
    check(isinstance(data, dict) and data.keys() == keys, "fields", row)


def token(value, row=0):
    check(isinstance(value, str) and TOKEN.fullmatch(value), "token", row)


def integer(value, row):
    check(type(value) is int and 0 <= value <= MAX_TIME, "tick", row)


def binding(row):
    return tuple(row[k] for k in BINDING)


def policy(data):
    exact(data, {"format", "id", "rules"})
    check(data["format"] == "action-policy/v1", "format")
    token(data["id"])
    rules = data["rules"]
    check(isinstance(rules, list) and 1 <= len(rules) <= 128, "rule_count")
    index = {}
    for i, rule in enumerate(rules, 1):
        exact(rule, {*BINDING, "requester", "approver", "max_ttl"}, i)
        for field in (*BINDING, "requester", "approver"):
            token(rule[field], i)
        integer(rule["max_ttl"], i)
        check(rule["max_ttl"] > 0, "ttl", i)
        check(len({rule["agent"], rule["requester"], rule["approver"]}) == 3, "role_conflict", i)
        key = binding(rule)
        check(key not in index, "conflicting_rule", i)
        index[key] = rule
    return index


def trace(data, policy_id):
    exact(data, {"format", "policy", "complete", "events"})
    check(data["format"] == "action-trace/v1", "format")
    check(data["policy"] == policy_id, "policy_mismatch")
    check(type(data["complete"]) is bool, "completeness")
    events = data["events"]
    check(isinstance(events, list) and len(events) <= 1024, "event_count")
    seen, previous = set(), -1
    for i, event in enumerate(events, 1):
        check(isinstance(event, dict), "fields", i)
        kind = event.get("type")
        check(isinstance(kind, str) and kind in EXTRA, "event_type", i)
        exact(event, {"type", "id", "source", "at"} | EXTRA[kind], i)
        integer(event["at"], i)
        check(event["at"] > previous, "chronology", i)
        previous = event["at"]
        check(event["source"] in SOURCES.values(), "source", i)
        token(event["id"], i)
        check(event["id"] not in seen, "duplicate_id", i)
        seen.add(event["id"])
        for field in sorted(EXTRA[kind]):
            value = event[field]
            if field == "expires":
                integer(value, i)
            elif field == "text":
                check(isinstance(value, str) and len(value) <= 2048 and
                      not re.search(r"[\ud800-\udfff]", value), "note_text", i)
            elif kind == "action" and field in ("approval", "intent") and value is None:
                continue
            else:
                token(value, i)
    return events
