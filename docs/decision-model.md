# Decision and Event Model

One schema feeds the live dashboard, the audit log and replay. If a fact is not in an event, none of the three can know it.

## Assumptions

1. **Events are immutable and append-only.** Nothing is updated. A later fact (an approval, a result) is a new event linked by `call_id`.
2. **The stored form is the redacted form.** Secrets are scrubbed before an event is hashed and written. Raw payloads, if kept at all, live in a separate encrypted store with their own retention.
3. **Replay never writes to the event store.** Replay output is a report, not history.
4. **Pydantic models are the source of truth.** JSON Schema and TypeScript types are generated from them.
5. **One gateway writer per stream**, so `seq` is gapless.
6. **Key material never appears in an event.** Events carry key ids (`kid`) and public keys only. The keys themselves are described in [Keys](#keys).

## Design choices and their reasons

| Choice | Reason |
|---|---|
| A decision is a payload inside an event envelope, not a separate table of its own shape. | The dashboard, audit verification and replay all read the same rows. No second representation can drift. |
| A decision exists for both the request phase and the response phase. | Redacting or withholding a result is as much a policy decision as blocking a call. |
| The decision embeds its inputs (accesses, context, signals). | The policy engine is a pure function. Recording its inputs makes replay exact without re-reading raw payloads. |
| Risk is derived, never decisive. | Rules decide. The score exists for sorting and attention on the dashboard. |
| `reason_code` is stable and machine-readable, `reason` is prose. | Tests and replay diffs compare codes. Humans read prose. |
| Hash chains are per stream, with signed checkpoints over all stream heads. | A global chain would serialize every write. Checkpoints still reveal a deleted session. |
| Payload digests are keyed and carry a key id. | A bare hash of a short secret can be brute-forced. The key id lets the key rotate without orphaning old digests. |
| The effective `mode` is recorded on every decision and rule reference. | Monitor mode can be set per policy and per rule. Replay and the dashboard must show what governed each decision, not what the global setting is today. |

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

The chain `hash` is a plain SHA-256 over the stored (redacted) form. It needs no key, so `audit verify` can check chains without any secret.

### Event types

| Type | Stream | Emitted when | Body |
|---|---|---|---|
| `session.opened` | session | Agent initializes an MCP session | Agent, token id (never the token), client info, bundle digest, observed tool manifest digests |
| `tool_call.decided` | session | Request-phase decision made, before any forward | `request`, `decision` |
| `approval.resolved` | session | A human approves or rejects, or the request times out (Phase 2) | Approver, verdict, comment, digest of what was shown |
| `tool_call.completed` | session | Upstream answered, or the call was blocked or failed, or the gateway restarted before it finished | `outcome`, `result` summary, response-phase `decision` |
| `protocol.rejected` | session | A non-tool MCP message was refused | Method, reason code |
| `manifest.observed` | system | An upstream's tool list is first seen or its digest changes | Server, digest, diff summary. Recorded only in the MVP. Pinning against it is Phase 2 |
| `bundle.activated` | system | A policy bundle becomes active | Digest, label, actor |
| `credential.changed` | system | An agent token or a gateway key is issued, rotated or revoked | Kind (`agent_token`, `hmac_key`, `signing_key`), action, agent or `kid`, actor. Public keys and token ids only, never secrets |
| `session.closed` | session | Session ends | Counts, final chain head, reason (`client_closed`, `token_revoked`, `gateway_restart`, ...) |
| `checkpoint` | system | Periodically | Heads of all streams, signing `kid`, signature |

**Terminal events.** Every call ends with exactly one `tool_call.completed`, and it is the only terminal event, so the dashboard never has to infer one.

- A blocked call gets outcome `blocked`. The deny path writes it just as the allow path does.
- A call whose terminal event was never written because the gateway died gets one at the next startup, with outcome `unknown_gateway_restart`. See [Outcome of a call](#outcome-of-a-call).
- Between the crash and the restart the call has no terminal event, and the dashboard shows it as `in flight`. The invariant is therefore "exactly one terminal event once the gateway has started again", and nothing else ever creates a second one.

## The decision

### Sketch

This is a schema sketch, not implementation.

```python
Effect = Literal["allow", "deny", "require_approval"]
Severity = Literal["info", "low", "medium", "high", "critical"]
Mode = Literal["enforce", "monitor"]

class RuleRef(BaseModel):
    policy: str                  # Policy metadata.name, or "grant" / "builtin"
    rule_id: str                 # a rule id or a limit id, one namespace
    effect: Effect
    severity: Severity
    mode: Mode                   # effective mode of this rule, see "Mode" below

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

class RiskFactor(BaseModel):
    kind: Literal["rule", "signal"]  # facts never appear here
    ref: str                     # rule id, or detector name
    severity: Severity

class Risk(BaseModel):
    score: int                   # 0..100
    level: Severity
    factors: list[RiskFactor]    # the rules and signal findings that contributed

class DecisionContext(BaseModel):
    ts: datetime                 # the only notion of time the engine sees
    agent: dict[str, Any]        # roles, vars as resolved
    session_taint: list[str]
    counters: dict[str, int]     # rate-limit counters as read
    manifest_digest: str         # digest of the observed manifest the call was checked against

class EngineInfo(BaseModel):
    engine_version: str
    normalizer_versions: dict[str, str]
    bundle_digest: str           # sha256 of the canonical bundle
    bundle_label: str            # human label, e.g. git tag

class Decision(BaseModel):
    decision_id: UUID
    phase: Literal["request", "response"]
    effect: Effect               # what policy says, counting every rule
    enforced: Effect             # what the gateway did (differs in monitor mode and in the MVP for approvals)
    mode: Mode                   # effective mode of the deciding rule, or the global mode for default deny
    mode_source: Literal["rule", "policy", "global"]   # the most specific level that said monitor, else "global"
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
    exposed_name: str            # exactly what the agent sent, e.g. "filesystem__read_file"
    server: str | None           # resolved upstream server, None if the name did not resolve
    tool: str | None             # the upstream's own tool name, None if it did not resolve
    arguments: dict[str, Any]    # redacted
    arguments_digest: str        # "hmac-sha256:<kid>:<hex>" over canonical raw arguments
    payload_ref: str | None      # pointer into the raw payload store, if retained
    profile: str | None          # ToolProfile used, None means opaque tool
```

### Example event

The agent asked to read a path with three `..` segments. Resolved lexically, `/srv/workspaces/coder-1/../../../home/dev/.ssh/id_ed25519` climbs out of `coder-1`, `workspaces` and `srv`, and lands on `/home/dev/.ssh/id_ed25519`. The canonical form was computed, not typed by hand, and the same pair is a normalizer test fixture.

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
      "exposed_name": "filesystem__read_file",
      "server": "filesystem",
      "tool": "read_file",
      "arguments": {"path": "/srv/workspaces/coder-1/../../../home/dev/.ssh/id_ed25519"},
      "arguments_digest": "hmac-sha256:k1:5b1e...",
      "payload_ref": null,
      "profile": "filesystem"
    },
    "decision": {
      "decision_id": "0193a1f2-7c51-7d02-8a10-93b7c2d4e6f0",
      "phase": "request",
      "effect": "deny",
      "enforced": "deny",
      "mode": "enforce",
      "mode_source": "global",
      "reason_code": "policy.rule_deny",
      "reason": "Read of an SSH private key path is denied by fs.deny-secrets. The path resolves outside the agent workspace.",
      "agent_message": "This file is not accessible under the current policy.",
      "deciding_rule": {"policy": "workspace-files", "rule_id": "fs.deny-secrets", "effect": "deny", "severity": "high", "mode": "enforce"},
      "accesses": [
        {"index": 0, "action": "tool.call", "facts": {"server": "filesystem", "tool": "read_file"},
         "verdict": "allow",
         "deciding_rule": {"policy": "grant", "rule_id": "grant:coder-1:filesystem.read_file", "effect": "allow", "severity": "info", "mode": "enforce"},
         "matched_rules": [{"policy": "grant", "rule_id": "grant:coder-1:filesystem.read_file", "effect": "allow", "severity": "info", "mode": "enforce"}]},
        {"index": 1, "action": "file.read",
         "facts": {"path.raw": "/srv/workspaces/coder-1/../../../home/dev/.ssh/id_ed25519",
                   "path.canonical": "/home/dev/.ssh/id_ed25519", "path.traversal": true},
         "verdict": "deny",
         "deciding_rule": {"policy": "workspace-files", "rule_id": "fs.deny-secrets", "effect": "deny", "severity": "high", "mode": "enforce"},
         "matched_rules": [{"policy": "workspace-files", "rule_id": "fs.deny-secrets", "effect": "deny", "severity": "high", "mode": "enforce"}]}
      ],
      "evidence": [
        {"kind": "path", "source": "fs.deny-secrets", "pointer": "/path", "fact": "path.canonical",
         "value": "/home/dev/.ssh/id_ed25519", "detail": "Canonical path matches the pattern **/.ssh/**."}
      ],
      "risk": {"score": 75, "level": "high",
               "factors": [{"kind": "rule", "ref": "fs.deny-secrets", "severity": "high"}]},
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

`path.traversal` is a normalizer fact. It is evidence on the access and can be matched by a rule, but it is not a rule or a signal, so it is not a risk factor. If an operator wants traversal attempts to raise risk, they write a rule on it and that rule becomes the factor.

## Field rules

**Effect and verdict.** Each access gets a verdict. The decision's `effect` is the most restrictive verdict across accesses: `deny` over `require_approval` over `allow`. The algorithm is in [policy-language.md](policy-language.md#evaluation). In the response phase the default verdict is `allow`, and only explicit rules withhold, redact or taint. See [policy-language.md](policy-language.md#response-phase).

**`effect` versus `enforced`.** `effect` is what policy says with every rule counted. `enforced` is what the gateway did. They differ in two cases:

1. A restriction (a `deny` or `require_approval` rule, or default deny) is in monitor mode. The gateway allows and records what policy would have done.
2. In the MVP, an enforced `require_approval` becomes `deny`, because no approval channel exists yet.

**Mode.** `mode` is `enforce` or `monitor`. It can be set in three places:

- **Globally**, in gateway configuration. It is not part of the bundle, so a policy author cannot switch enforcement off by editing a policy.
- **Per policy**, with `spec.mode`.
- **Per rule**, with `mode` on the rule.

Monitor is sticky. A rule's effective mode is `monitor` if any of the three levels says `monitor`, and `enforce` otherwise. Writing `mode: enforce` under a policy or a global setting that is already `monitor` has no effect, and the linter warns. `mode: monitor` on an `allow` rule is a lint error, because monitoring only relaxes restrictions.

The engine reads the effective mode of each rule, so the result stays a pure function. It evaluates twice over the same inputs:

1. The **full pass** counts every rule and produces `effect`.
2. The **enforcement pass** ignores `deny` and `require_approval` rules whose effective mode is `monitor`, and produces `enforced`. Default deny belongs to no rule, so only the global mode governs it.

`RuleRef.mode` records each rule's effective mode. `Decision.mode` is the mode of the deciding rule, or the global mode for default deny, and `mode_source` names the level that set it. When an enforce-mode rule and a monitor-mode rule both match with the winning effect, the enforce-mode rule is the one reported as deciding. A monitor-mode rule's obligations (redact, taint) are recorded and not applied.

`enforced` is authoritative for what happened. `mode` explains why, and the dashboard shows both.

**Reason codes.** Namespaced and stable. Initial set:

| Code | Meaning |
|---|---|
| `policy.rule_allow` | Every access matched an allow rule and nothing else |
| `policy.rule_deny` | A deny rule matched |
| `policy.default_deny` | Some access matched no rule |
| `policy.approval_required` | A `require_approval` rule matched and nothing denied |
| `policy.rate_limited` | A limit's count was exceeded (Phase 2) |
| `policy.response_default_allow` | Response phase: no response rule matched, so the result passes unchanged |
| `limit.unavailable` | A limit applied to the call and its counter could not be read from Redis or the event store (Phase 2) |
| `tool.not_granted` | The agent has no grant for this tool |
| `tool.unknown` | The tool is not in the observed manifest, or the exposed name did not resolve to a granted server and tool |
| `normalize.failed` | Arguments could not be turned into facts |
| `command.unanalyzable` | The command is outside the analyzable subset and no rule escalates it |
| `protocol.method_not_allowed` | MCP method outside the allowed set |
| `protocol.invalid` | Malformed or oversized message |
| `manifest.changed` | Tool definition differs from the pinned one (Phase 2, when pinning exists. The MVP only records `manifest.observed`) |
| `detector.unavailable` | A required detector did not answer |
| `engine.error` | The engine or a normalizer raised |
| `audit.unavailable` | The decision could not be recorded |

**Evidence.** Every non-default decision has at least one evidence item. Each points at the argument that mattered (`pointer`), the normalized fact that matched (`fact`), and explains in one sentence. Values are redacted and truncated before storage.

**Risk.** Severity maps to a score: info 0, low 25, medium 50, high 75, critical 100. The decision's score is the maximum across matched rules and signal findings. It is a maximum, not a sum, so many low findings never add up to a critical. `factors` lists exactly those rules and signal findings, typed as `rule` or `signal`. Facts such as `path.traversal` are not factors. Rules may match on signals. Rules may not match on the score, which keeps it out of the decision path.

**Context.** Everything the engine read besides the request. If a future feature needs new state (a new counter, a new session attribute), it must enter through `context`, or replay breaks.

**Signals.** Detector outputs are recorded so that replay can reuse them. A model-based detector cannot be re-run years later with the same weights. Its recorded output can be read forever.

## Outcome of a call

`tool_call.completed.body.outcome` is one of:

`forwarded`, `blocked`, `approved_forwarded`, `approval_rejected`, `approval_expired`, `upstream_error`, `upstream_timeout`, `result_withheld`, `unknown_gateway_restart`.

The `result` summary holds size, content types, an `is_error` flag, a keyed digest, duration, and a redacted excerpt. The response-phase `decision` uses the same `Decision` schema with `phase: "response"`.

### `unknown_gateway_restart`

On startup, before any listener opens, the gateway runs a recovery pass in the `audit` package. For every stream, it finds each `tool_call.decided` event whose `call_id` has no `tool_call.completed` and appends one.

- **Body.** `outcome: unknown_gateway_restart`, no `result`, no response-phase `decision`, and `forward_possible`. `forward_possible` is `false` when the decided `enforced` effect was `deny`, because the call was never forwarded. It is `true` otherwise, meaning the upstream may or may not have executed the call. The envelope copies `agent_id`, `session_id` and `call_id` from the decided event, and `ts` is the recovery time.
- **Sessions.** MCP sessions do not survive a restart in the MVP. Recovery also appends `session.closed` with reason `gateway_restart` to every session that has no close event.
- **Idempotent.** A second restart finds nothing to recover. An interrupted recovery resumes where it stopped, because each completed event is appended in its own commit.
- **Fail closed.** If recovery cannot write, the gateway does not start accepting calls.
- **No retry.** The gateway never re-sends a recovered call. `forward_possible: true` is an instruction to a human to check the upstream.

## Redaction and hashing

1. Detectors mark secret spans in arguments and results.
2. Spans are replaced with typed placeholders such as `[REDACTED:aws_access_key:k1:4f2a]`. The last part is a keyed hash and `k1` is the HMAC key id, so the same secret is recognisable across events written under the same key without being recoverable. Across a key rotation the suffix for the same secret changes, and that loss of correlation is accepted.
3. `arguments_digest` is computed over the raw canonical arguments before redaction. It binds approvals and lets an operator prove what was sent if they hold the raw payload.
4. The event `hash` covers the redacted, stored form.

A bare SHA-256 of a short or guessable secret can be brute-forced. Every digest of payload content (`arguments_digest`, result digests, the digest of what an approver was shown) is therefore an HMAC-SHA-256 and is written as `hmac-sha256:<kid>:<hex>`. The `kid` selects the key to verify with, which is what makes rotation possible. Digests of public content (`bundle_digest`, `manifest_digest`) stay plain `sha256:`, since they contain no secrets.

## Keys

The gateway holds two keys. They have different jobs and the same custody rule: they exist only in the gateway's key directory, never in PostgreSQL, git, the policy bundle or any other container.

| | HMAC key | Checkpoint signing key |
|---|---|---|
| Used for | Payload digests, approval digests, redaction suffixes | Signing `checkpoint` events |
| Algorithm | HMAC-SHA-256. Separate subkeys per purpose, derived with HKDF from the key | Ed25519 |
| Identified by | `kid`, written into every digest and placeholder | `kid`, written into every checkpoint |
| Who may read it | The gateway process only | The gateway process only. Verifiers need only the public key |
| Storage (MVP) | Files in a keys directory, created by `agentshield init`. Mode `0400`, owned by the gateway's OS user, mounted read-only into the gateway container and no other. The directory is excluded from backups of the database | Same directory and rules |
| Public part | None | Stored in the database for convenience and included in audit exports. Verification does **not** trust the database copy (see below) |
| Later phases | Optional KMS or Vault (Phase 5) | Optional KMS, HSM or an external anchor (Phase 5) |

**Isolation matters here.** A stdio upstream that can read the gateway's environment or key directory can forge digests and tamper with events. [architecture.md](architecture.md#upstream-isolation) therefore keeps upstream processes out of the gateway's user, environment and files.

**Startup.** The gateway refuses to start if either key is missing or unreadable. This is fail closed: without the HMAC key it cannot write a valid event, and without the signing key it cannot checkpoint.

### Rotating the HMAC key

1. `agentshield keys rotate hmac` runs inside the gateway container, because only the gateway can read the directory. It writes a new key file with a new `kid` and leaves the old one in place.
2. The gateway loads the new key on `SIGHUP` or restart. It appends `credential.changed` (`kind: hmac_key`, old and new `kid`), and only after that commit does the new `kid` become active.
3. New digests and placeholders use the new `kid`. Old keys stay in the key directory as verify-only.
4. A digest is verified with the key its own `kid` names. An approval created before a rotation therefore still binds to its call after the rotation.
5. Destroying a retired key is the way to enforce a retention policy. Afterwards its digests can no longer be checked against a raw payload, but chain verification is unaffected, because chain hashes use no key.

Rotation cannot repair a leak. Events are immutable, so digests already written under a leaked key stay exposed to brute force of short secrets. Rotation limits the future, not the past.

### Rotating the checkpoint signing key

1. `agentshield keys rotate signing` writes a new Ed25519 pair with a new `kid`.
2. **The old key signs the handover.** The gateway appends a `credential.changed` event (`kind: signing_key`) carrying the new public key and `kid`, and the next checkpoint is the last one signed by the old key. After it, the new key signs checkpoints. Checkpoints cover every stream head, including the handover event, so the handover cannot be dropped unnoticed.
3. `audit verify` follows the chain of handovers from a **pinned root**: the public key fingerprint the operator recorded at `agentshield init` and passes with `--trusted-key`. A public key that exists only in the database proves nothing, because anyone who can rewrite events can rewrite that table too.
4. **Emergency rotation after a suspected leak.** The old key cannot be trusted to sign its own handover. The operator pins the new key as a new root and tells the verifier a time after which the old key is distrusted (`--distrust-after`). Checkpoints signed by the old key after that time fail verification.
5. **Lost key.** The gateway cannot start without it. The operator creates a new root key. History written before the loss still verifies against the old public key, which the operator keeps.

## Tamper evidence

- Each stream is a hash chain through `prev_hash`.
- A `checkpoint` event lists the head hash of every stream changed since the last checkpoint. It is signed with the checkpoint signing key, which never exists in the database, so the database role cannot read it.
- `agentshield audit verify` recomputes chains and checks signatures against the pinned trusted keys. It detects modification, deletion, reordering and, through checkpoints, removal of a whole session. Recovery events (`unknown_gateway_restart`) are ordinary events and verify like any other.
- It does not detect a rewrite by someone who holds both database write access and the signing key. Publishing checkpoint hashes to an external system closes most of that gap (Phase 5).

## How each consumer uses the model

| Consumer | Reads | Notes |
|---|---|---|
| Live dashboard | Envelope plus `decision.effect`, `enforced`, `mode`, `reason`, `deciding_rule`, `risk`, `evidence` | Pushed over SSE as events are appended. The same query API serves history |
| Audit | Whole events, chains, checkpoints | Exported as JSON Lines. Verification needs no gateway |
| Replay | `request`, `accesses`, `context`, `signals`, `engine` | See [hard-problems.md](hard-problems.md#3-deterministic-replay) |

## Open questions

1. Should raw payload retention be off by default? Off is safer and makes full-fidelity replay impossible.
2. How large may an event be? Proposal: 64 KB for the stored form, with larger arguments and results truncated and digested.
3. Is per-stream chaining enough for compliance users, or will they need a single global order?
4. Does `agent_message` need localisation or templating, or is one string per rule enough?
5. How long are retired HMAC keys kept? Keeping them preserves the ability to prove what was sent. Destroying them enforces retention. The default is undecided.
