# Decision and Event Model

One schema feeds the live dashboard, the audit log and replay. If a fact is not in an event, none of the three can know it.

## Assumptions

1. **Events are immutable and append-only.** Nothing is updated. A later fact (an approval, a result) is a new event linked by `call_id`.
2. **The stored form is the redacted form.** Secrets are scrubbed before an event is hashed and written. Raw payloads, if kept at all, live in a separate encrypted store with their own retention.
3. **Replay never writes to the event store.** Replay output is a report, not history.
4. **Pydantic models are the source of truth.** JSON Schema and TypeScript types are generated from them.
5. **One gateway writer per stream**, so `seq` is gapless.

## Design choices and their reasons

| Choice | Reason |
|---|---|
| A decision is a payload inside an event envelope, not a separate table of its own shape. | The dashboard, audit verification and replay all read the same rows. No second representation can drift. |
| A decision exists for both the request phase and the response phase. | Redacting or withholding a result is as much a policy decision as blocking a call. |
| The decision embeds its inputs (accesses, context, signals). | The policy engine is a pure function. Recording its inputs makes replay exact without re-reading raw payloads. |
| Risk is derived, never decisive. | Rules decide. The score exists for sorting and attention on the dashboard. |
| `reason_code` is stable and machine-readable, `reason` is prose. | Tests and replay diffs compare codes. Humans read prose. |
| Hash chains are per stream, with signed checkpoints over all stream heads. | A global chain would serialize every write. Checkpoints still reveal a deleted session. |

## Event envelope

Every event has the same envelope.

| Field | Type | Meaning |
|---|---|---|
| `schema_version` | string | Starts at `"1"`. Old events are upgraded on read, never rewritten |
| `event_id` | UUIDv7 | Time-ordered unique ID |
| `stream_id` | string | A session ID, or `system` for events outside any session |
| `seq` | integer | Gapless per stream, from 0 |
| `ts` | datetime (UTC) | Gateway clock |
| `type` | enum | See below |
| `agent_id` | string or null | Authenticated principal |
| `session_id` | string or null | MCP session |
| `call_id` | string or null | Correlates all events of one tool call |
| `body` | object | Depends on `type` |
| `prev_hash` | hex string | `hash` of the previous event in the stream. Zeros for `seq` 0 |
| `hash` | hex string | SHA-256 over the canonical JSON of the event without `hash` |

### Event types

| Type | Stream | Emitted when | Body |
|---|---|---|---|
| `session.opened` | session | Agent initializes an MCP session | Agent, client info, bundle digest, tool manifest digests |
| `tool_call.decided` | session | Request-phase decision made, before any forward | `request`, `decision` |
| `approval.resolved` | session | A human approves or rejects, or the request times out (Phase 2) | Approver, verdict, comment, digest of what was shown |
| `tool_call.completed` | session | Upstream answered, or the call was blocked or failed | `outcome`, `result` summary, response-phase `decision` |
| `protocol.rejected` | session | A non-tool MCP message was refused | Method, reason code |
| `manifest.observed` | system | An upstream's tool list is seen or changes | Server, digest, diff summary |
| `bundle.activated` | system | A policy bundle becomes active | Digest, label, actor |
| `session.closed` | session | Session ends | Counts, final chain head |
| `checkpoint` | system | Periodically | Heads of all streams, signature |

A blocked call still gets a `tool_call.completed` with outcome `blocked`, so every call has exactly one terminal event and the dashboard never has to infer one.

## The decision

### Sketch

This is a schema sketch, not implementation.

```python
Effect = Literal["allow", "deny", "require_approval"]
Severity = Literal["info", "low", "medium", "high", "critical"]

class RuleRef(BaseModel):
    policy: str                  # Policy metadata.name, or "grant" / "builtin"
    rule_id: str
    effect: Effect
    severity: Severity

class Evidence(BaseModel):
    kind: str                    # "path", "command", "url", "argument", "signal", "session", "error"
    source: str                  # rule_id or detector name that produced it
    pointer: str | None          # JSON Pointer into arguments or result
    fact: str | None             # normalized fact name, e.g. "path.canonical"
    value: str | None            # redacted, length-limited excerpt
    detail: str                  # one sentence in plain language

class Access(BaseModel):
    index: int
    action: str                  # "tool.call", "file.read", "command.exec", "net.request", ...
    facts: dict[str, Any]        # normalized, typed facts for this access
    verdict: Effect
    deciding_rule: RuleRef | None   # None means default deny
    matched_rules: list[RuleRef]

class Signal(BaseModel):
    detector: str
    detector_version: str
    status: Literal["ok", "unavailable"]
    findings: list[dict[str, Any]]   # typed per detector, redacted

class Risk(BaseModel):
    score: int                   # 0..100
    level: Severity
    factors: list[str]           # rule ids and signals that contributed

class DecisionContext(BaseModel):
    ts: datetime                 # the only notion of time the engine sees
    agent: dict[str, Any]        # roles, vars as resolved
    session_taint: list[str]
    counters: dict[str, int]     # rate-limit counters as read
    manifest_digest: str

class EngineInfo(BaseModel):
    engine_version: str
    normalizer_versions: dict[str, str]
    bundle_digest: str           # sha256 of the canonical bundle
    bundle_label: str            # human label, e.g. git tag

class Decision(BaseModel):
    decision_id: UUID
    phase: Literal["request", "response"]
    effect: Effect               # what policy says
    enforced: Effect             # what the gateway did (differs in monitor mode and in the MVP for approvals)
    mode: Literal["enforce", "monitor"]
    reason_code: str             # stable, namespaced
    reason: str                  # human-readable, safe to show an operator
    agent_message: str           # safe to return to the agent
    deciding_rule: RuleRef | None
    accesses: list[Access]
    evidence: list[Evidence]
    risk: Risk
    obligations: list[dict[str, Any]]   # redact, taint, rate-limit bookkeeping
    signals: list[Signal]
    context: DecisionContext
    engine: EngineInfo
    shadow: list[ShadowResult]   # results of candidate bundles evaluated alongside
    eval_ms: float

class ToolRequest(BaseModel):
    server: str
    tool: str
    arguments: dict[str, Any]    # redacted
    arguments_digest: str        # sha256 of canonical raw arguments
    payload_ref: str | None      # pointer into the raw payload store, if retained
    profile: str | None          # ToolProfile used, None means opaque tool
```

### Example event

```json
{
  "schema_version": "1",
  "event_id": "0193a1f2-7c4e-7b1a-9c55-2f6d1e0a4b11",
  "stream_id": "sess_8f2c",
  "seq": 14,
  "ts": "2026-11-17T09:41:07.412Z",
  "type": "tool_call.decided",
  "agent_id": "coder-1",
  "session_id": "sess_8f2c",
  "call_id": "call_0042",
  "body": {
    "request": {
      "server": "filesystem",
      "tool": "read_file",
      "arguments": {"path": "/srv/workspaces/coder-1/../../home/dev/.ssh/id_ed25519"},
      "arguments_digest": "sha256:5b1e...",
      "payload_ref": null,
      "profile": "filesystem"
    },
    "decision": {
      "decision_id": "0193a1f2-7c51-7d02-8a10-93b7c2d4e6f0",
      "phase": "request",
      "effect": "deny",
      "enforced": "deny",
      "mode": "enforce",
      "reason_code": "policy.rule_deny",
      "reason": "Read of an SSH private key path is denied by fs.deny-secrets. The path resolves outside the agent workspace.",
      "agent_message": "This file is not accessible under the current policy.",
      "deciding_rule": {"policy": "workspace-files", "rule_id": "fs.deny-secrets", "effect": "deny", "severity": "high"},
      "accesses": [
        {"index": 0, "action": "tool.call", "facts": {"server": "filesystem", "tool": "read_file"},
         "verdict": "allow",
         "deciding_rule": {"policy": "grant", "rule_id": "grant:coder-1:filesystem.read_file", "effect": "allow", "severity": "info"},
         "matched_rules": [{"policy": "grant", "rule_id": "grant:coder-1:filesystem.read_file", "effect": "allow", "severity": "info"}]},
        {"index": 1, "action": "file.read",
         "facts": {"path.raw": "/srv/workspaces/coder-1/../../home/dev/.ssh/id_ed25519",
                   "path.canonical": "/home/dev/.ssh/id_ed25519", "path.traversal": true},
         "verdict": "deny",
         "deciding_rule": {"policy": "workspace-files", "rule_id": "fs.deny-secrets", "effect": "deny", "severity": "high"},
         "matched_rules": [{"policy": "workspace-files", "rule_id": "fs.deny-secrets", "effect": "deny", "severity": "high"}]}
      ],
      "evidence": [
        {"kind": "path", "source": "fs.deny-secrets", "pointer": "/path", "fact": "path.canonical",
         "value": "/home/dev/.ssh/id_ed25519", "detail": "Canonical path matches the pattern **/.ssh/**."}
      ],
      "risk": {"score": 75, "level": "high", "factors": ["fs.deny-secrets", "path.traversal"]},
      "obligations": [],
      "signals": [],
      "context": {"ts": "2026-11-17T09:41:07.409Z", "agent": {"roles": ["coding-agent"]},
                  "session_taint": ["untrusted_content"], "counters": {}, "manifest_digest": "sha256:91ac..."},
      "engine": {"engine_version": "0.1.0", "normalizer_versions": {"path": "1"},
                 "bundle_digest": "sha256:c07d...", "bundle_label": "v3"},
      "shadow": [],
      "eval_ms": 1.8
    }
  },
  "prev_hash": "a3f1...",
  "hash": "7d9e..."
}
```

## Field rules

**Effect and verdict.** Each access gets a verdict. The decision's `effect` is the most restrictive verdict across accesses: `deny` over `require_approval` over `allow`. The algorithm is in [policy-language.md](policy-language.md#evaluation).

**`effect` versus `enforced`.** They differ in two cases. In monitor mode the gateway allows the call and records what policy would have done. In the MVP, `require_approval` is enforced as `deny` because no approval channel exists yet.

**Reason codes.** Namespaced and stable. Initial set:

| Code | Meaning |
|---|---|
| `policy.rule_allow` | Every access matched an allow rule and nothing else |
| `policy.rule_deny` | A deny rule matched |
| `policy.default_deny` | Some access matched no rule |
| `policy.approval_required` | A `require_approval` rule matched and nothing denied |
| `policy.rate_limited` | A rule's limit was exceeded |
| `tool.not_granted` | The agent has no grant for this tool |
| `tool.unknown` | The tool is not in the pinned manifest |
| `normalize.failed` | Arguments could not be turned into facts |
| `command.unanalyzable` | The command is outside the analyzable subset and no rule escalates it |
| `protocol.method_not_allowed` | MCP method outside the allowed set |
| `protocol.invalid` | Malformed or oversized message |
| `manifest.changed` | Tool definition differs from the pinned one |
| `detector.unavailable` | A required detector did not answer |
| `engine.error` | The engine or a normalizer raised |
| `audit.unavailable` | The decision could not be recorded |

**Evidence.** Every non-default decision has at least one evidence item. Each points at the argument that mattered (`pointer`), the normalized fact that matched (`fact`), and explains in one sentence. Values are redacted and truncated before storage.

**Risk.** Severity maps to a score: info 0, low 25, medium 50, high 75, critical 100. The decision's score is the maximum across matched rules and signal findings. It is a maximum, not a sum, so many low findings never add up to a critical. Rules may match on signals. Rules may not match on the score, which keeps it out of the decision path.

**Context.** Everything the engine read besides the request. If a future feature needs new state (a new counter, a new session attribute), it must enter through `context`, or replay breaks.

**Signals.** Detector outputs are recorded so that replay can reuse them. A model-based detector cannot be re-run years later with the same weights. Its recorded output can be read forever.

## Outcome of a call

`tool_call.completed.body.outcome` is one of:

`forwarded`, `blocked`, `approved_forwarded`, `approval_rejected`, `approval_expired`, `upstream_error`, `upstream_timeout`, `result_withheld`.

The `result` summary holds size, content types, an `is_error` flag, a digest, duration, and a redacted excerpt. The response-phase `decision` uses the same `Decision` schema with `phase: "response"`.

## Redaction and hashing

1. Detectors mark secret spans in arguments and results.
2. Spans are replaced with typed placeholders such as `[REDACTED:aws_access_key:4f2a]`. The suffix is a keyed hash, so the same secret is recognisable across events without being recoverable.
3. `arguments_digest` is computed over the raw canonical arguments before redaction. It binds approvals and lets an operator prove what was sent if they hold the raw payload.
4. The event `hash` covers the redacted, stored form.

A digest of a short or guessable secret can be brute-forced. For that reason the digest is keyed (HMAC) with a key held by the gateway, not a bare SHA-256. The JSON example above shows the format, not the keying.

## Tamper evidence

- Each stream is a hash chain through `prev_hash`.
- A `checkpoint` event lists the head hash of every stream changed since the last checkpoint and is signed with a key the database role cannot read.
- `agentshield audit verify` recomputes chains and checks signatures. It detects modification, deletion, reordering and, through checkpoints, removal of a whole session.
- It does not detect a rewrite by someone who holds both database write access and the signing key. Publishing checkpoint hashes to an external system closes most of that gap (Phase 5).

## How each consumer uses the model

| Consumer | Reads | Notes |
|---|---|---|
| Live dashboard | Envelope plus `decision.effect`, `reason`, `deciding_rule`, `risk`, `evidence` | Pushed over SSE as events are appended. The same query API serves history |
| Audit | Whole events, chains, checkpoints | Exported as JSON Lines. Verification needs no gateway |
| Replay | `request`, `accesses`, `context`, `signals`, `engine` | See [hard-problems.md](hard-problems.md#3-deterministic-replay) |

## Open questions

1. Should raw payload retention be off by default? Off is safer and makes full-fidelity replay impossible.
2. How large may an event be? Proposal: 64 KB for the stored form, with larger arguments and results truncated and digested.
3. Is per-stream chaining enough for compliance users, or will they need a single global order?
4. Does `agent_message` need localisation or templating, or is one string per rule enough?
