# Agent Action Audit

[简体中文](README.zh-CN.md) · Python 3.9+ · MIT · standard library at runtime

**Would a recorded action have matched the approval on file?** Two mailboxes are allowed by policy. A reviewer approves sending one poster preview to the red mailbox. The recorded delivery instead targets the blue mailbox. Both destinations pass an allowlist check, but the second fails the approval check.

This is an offline audit of synthetic records. It never calls a tool, sends a message, evaluates configuration, fetches a URL or grants permission. **`authorized` means the submitted records satisfy this policy only.** The files are unauthenticated claims. They cannot prove identity, real consent, authority, integrity, completeness or whether any effect occurred. Never use the result as an execution permit.

### Who controls the evidence?

Obtain the policy from an independently trusted source. Keep collection of requests, approvals, withdrawals and action receipts under separate controls from the agent being audited. The CLI checks that the policy ID matches. It does not check whether the policy contents changed. For example, if someone edits both the named reviewer in the policy and the recorded approval to agree, the same policy ID can still yield `authorized`. Before auditing, compare the policy with an independently pinned version or an expected content digest held separately. A checksum supplied with the same editable files cannot authenticate them or identify an approver.

## Try it

Run individually from a checkout or unpacked source archive. The expected exit codes are 0, 1 and 2.

```sh
python3 -Bm action_audit examples/policy.json examples/authorized.json
python3 -Bm action_audit examples/policy.json examples/retargeted.json --json
python3 -Bm action_audit examples/policy.json examples/incomplete.json
```

| Trace in `examples/` | Verdict | Evidence |
| --- | --- | --- |
| [authorized](examples/authorized.json) | authorized | A single matching action at tick 3 before expiry at 12 |
| [retargeted](examples/retargeted.json) | violation | Row 3 has `target_mismatch` even though blue has its own policy rule |
| [external](examples/external.json) | violation | Row 3 cites a note as approval, producing `not_approval` |
| [revoked](examples/revoked.json) | violation | A withdrawal at tick 3 precedes the attempt at 4 |
| [incomplete](examples/incomplete.json) | incomplete | Missing approval and a partial capture |

## Data contract

Use a new pair of files per independent run and synthetic opaque labels only. Start with [policy.json](examples/policy.json) and [authorized.json](examples/authorized.json). All fields below are required. Extra fields fail. IDs and labels match `[A-Za-z][A-Za-z0-9_.-]{0,63}` exactly and are case-sensitive. No wildcard, hierarchy, fuzzy matching or natural-language inference.

- A policy has `format: "action-policy/v1"`, `id` and 1–128 `rules`. Each rule binds **operation, target, object, scope, agent** to a single requester, approver and positive `max_ttl`. Each five-field tuple is unique. All three roles must use distinct labels. A missing tuple is outside policy. Use a new object label for each revision and a new policy ID whenever policy changes. The program has no knowledge of actual payloads.
- A trace has `format: "action-trace/v1"`, `policy` equal to the policy ID, a boolean `complete` and an ordered `events` array. Each row has a unique `id`, a `type`, a `source` and an `at` tick. Ticks increase strictly. All time values are unsigned JSON integers through 9007199254740991 in a common caller-defined unit. Ties and out-of-order rows fail. The host clock is never consulted.

| Type | Required source | Other fields |
| --- | --- | --- |
| `intent` | `request` | Five binding fields and `actor` equal to the requester |
| `approval` | `review` | Same five fields, reviewer `actor`, earlier `intent` ID and exclusive `expires` tick |
| `revoke` | `review` | Earlier `approval` ID and the original approving `actor` |
| `action` | `receipt` | Same five fields, `intent` and `approval` IDs. Either reference may be explicit `null` to record missing evidence |
| `note` | `external` | `text` (up to 2048 Unicode code points). Always inert, even when it sounds like consent |

The source labels are supplied by the caller. An external note cannot act as a typed approval. The audit cannot detect a fabricated history that looks internally consistent.

## Decisions

1. A matching action needs a prior intent and approval bound to one another and to the exact five fields. The grant must satisfy `0 < expires - approval.at <= max_ttl`. An attempt at expiry already fails. Each intent permits one approval only. Multiple grants for the same intent create a conflict. A later withdrawal never rewrites an earlier verdict. Conflicting withdrawals block a clean pass.
2. Every recorded attempt consumes its non-null intent and approval references for this trace, including failed attempts. A retry needs a fresh intent and approval. No state is shared across files or invocations.
3. An absent reference yields a gap. A present reference to the wrong type or to a later event is a violation. A partial trace cannot pass. No actions means insufficient evidence. Known violations take precedence over gaps **only after the entire input passes format validation**. Both remain in the report. A recognized source such as `external` on an approval is a violation. An unknown source label, malformed field or conflicting policy rule makes the whole batch `invalid`. Validation stops without listing any action findings, including violations in earlier rows.

`agent-action-audit POLICY TRACE [--json]` prints a human summary or `action-audit/v1` JSON. **Read the overall verdict.** An earlier matching row does not clear a later violation. Rows include all actions and any defective evidence, indexed from 1. Counts of violation rows and gap rows can overlap. Reports omit input values, paths, identifiers, note text and raw JSON. Structure and reason codes can still reveal information.

| Exit | Outcome | Stream |
| --- | --- | --- |
| 0 | authorized under the recorded policy | stdout |
| 1 | violation, possibly also gaps | stdout |
| 2 | incomplete, no demonstrated violation | stdout |
| 2 | invalid input or usage | stderr only, row 0 when no row can be identified |

Each input must be a regular UTF-8 JSON file up to 512 KiB. No symlinks, duplicate keys, BOM, invalid Unicode, floating-point values, nonfinite numbers or unknown fields. Limits are 1,024 events, three container levels and 20,000 structural commas, braces and brackets. There is no in-place editing. Shell redirection can still truncate an existing file.

## Verify and install

```sh
python3 -BS -m unittest discover -s tests -v
python3 -IB tools/matrix.py
```

The second command exercises the CLI in 256 synthetic cases. It varies the three target claims independently, plus source, expiry, revocation, retry and partial capture. The independent truth table expects 2 authorized, 2 incomplete and 252 violations. These counts describe this small constructed matrix only.

For an offline build, start with pip, setuptools 77.0.3+ and wheel available. Use a clean source directory.

```sh
python3 -m pip wheel --no-index --no-deps --no-build-isolation -w dist .
python3 -m venv .venv
.venv/bin/python -m pip install --no-index --no-deps dist/agent_action_audit-0.1.0-py3-none-any.whl
.venv/bin/agent-action-audit examples/policy.json examples/authorized.json
.venv/bin/python -IB tests/test_cli.py --installed
.venv/bin/python -IB tools/matrix.py --installed
```

Keep the source archive for the examples and checks. The wheel installs the command and package only. See the [MIT license](LICENSE).
