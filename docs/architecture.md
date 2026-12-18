# AgentShield Architecture

Status: design draft, no code exists yet. Companion documents: [decision-model.md](decision-model.md), [policy-language.md](policy-language.md), [hard-problems.md](hard-problems.md), [roadmap.md](roadmap.md), [repo-structure.md](repo-structure.md).

## Assumptions

1. **Single organisation per deployment.** Multi-tenancy is deferred (roadmap Phase 5). No tenant ID appears in schemas yet.
2. **An agent is a token-bearing principal.** Each agent gets its own credential. The gateway cannot tell apart sub-agents that share one token. Definitions live in the policy bundle and credentials live in the database. See [Agent identity](#agent-identity).
3. **The gateway process, its host, its database and its keys are trusted.** They are the trusted computing base (TCB). **Upstream MCP servers are not in the TCB, and that includes stdio servers the deployment starts itself.** They run outside the gateway's trust domain and must never inherit its environment, database credentials, HMAC key or signing key. See [Upstream isolation](#upstream-isolation).
4. **The MVP governs MCP tools only.** Resources, prompts, sampling and elicitation are denied by default until each has a policy story.
5. **One gateway instance in the MVP.** Per-session event ordering assumes a single writer. Horizontal scaling is Phase 5.
6. **Linux containers are the reference deployment.** Windows and macOS hosts run the same containers through a VM (Docker Desktop).
7. **PostgreSQL is the only source of truth.** Redis holds only data that can be lost: live-stream fan-out, counters cached from the event log, approval wake-ups.

## Flaws in the brief

These shaped the design, so they come first.

| # | Claim in the brief | Problem | Consequence for the design |
|---|---|---|---|
| 1 | "The gateway must not be bypassable by the agent." | This is a property of the deployment, not of the software. If the agent runtime has its own shell, file or network access, an MCP proxy governs nothing. | Non-bypassability is delivered by a reference deployment plus a verification tool, and the docs say which modes are advisory only. See [hard-problems.md](hard-problems.md#5-gateway-bypass). |
| 2 | "File sandbox" and "dangerous terminal command blocking" as gateway features. | An MCP proxy sees the arguments of a call, not its effect. It cannot resolve a symlink on the upstream's disk or see what a shell actually executes. | Two enforcement tiers (below). Real sandboxing requires AgentShield to own the execution, which is Phase 3. |
| 3 | "Dangerous command blocking." | Blocklists of shell strings are unsound. The shell is a programming language. | Allowlist over a parsed command, with anything unparseable treated as unanalyzable and denied or escalated. |
| 4 | Policy on "tool calls" generally. | Tool arguments are untyped JSON. The gateway does not know that `target` is a path in one tool and a URL in another. | Tool profiles declare the meaning of arguments. Tools without a profile are opaque: grant, deny or escalate the whole tool. |
| 5 | "Prompt injection detection." | The gateway never sees the model's context or the user's prompt, only tool calls and results. Classifiers lose to adaptive attackers. | Detection is a signal. The structural defence is session taint: after untrusted content is read, exfiltration-capable actions tighten. |
| 6 | "Tamper-evident audit logs." | A hash chain stored in the database the gateway writes to is evident only against partial tampering. Someone with database access can rewrite the whole chain. | Signed checkpoints, with external anchoring later. Stated limit: no defence against a malicious admin who holds the signing key. |
| 7 | "Replay against new policies." | Replay is counterfactual evaluation, not re-execution. After the first changed decision the real agent would have behaved differently. | Replay reports the first divergence and marks later differences as conditional. |
| 8 | Audit log before leak protection in the feature order. | An audit log that stores raw arguments and results becomes the best place to steal secrets from. | Basic secret scrubbing of persisted payloads is pulled into the MVP. |
| 9 | "Every decision carries a risk score." | A number invites thresholding on something nobody can defend. | Risk is derived deterministically from rule severities and is never an input to allow or deny. |
| 10 | "Escalated to a human" in the core idea, but not in the MVP list. | MCP calls are synchronous and clients time out. Approval is a protocol problem, not a UI feature. | In the MVP `require_approval` evaluates and is recorded, but is enforced as deny. Approvals ship in Phase 2. |
| 11 | Redis in the stack. | One more dependency in the request path. | Redis is never authoritative. If it is down, the live stream degrades and enforcement continues. Rate-limit counters fall back to the event store (see [Failure behaviour](#failure-behaviour)). |
| 12 | A custom YAML policy language. | Home-grown policy languages accumulate ambiguity. | The language is small, declarative, has no expressions, and evaluation is order-independent. Cedar or CEL remain open options. |

## Two enforcement tiers

This distinction runs through every document.

- **Tier 1, intent enforcement.** The gateway inspects what the agent *asked for*: tool name and arguments, normalized into typed facts. It works with any upstream MCP server. It stops confused or over-eager agents and unsophisticated injected instructions. It does not stop an attacker who can make the effect differ from the stated intent (a symlink, a DNS rebind, a command that hides its behaviour).
- **Tier 2, effect enforcement.** AgentShield runs the tool itself in a sandbox (filesystem and shell executors, egress proxy), so the operating system constrains what actually happens. It works only for tools AgentShield executes or wraps.

The MVP is Tier 1 only. Its honest claim is "visibility and argument-level policy for every tool call", not "sandbox".

## Components

```mermaid
flowchart LR
  subgraph Z1["Untrusted: agent zone"]
    A["Agent runtime (MCP client)"]
  end
  subgraph Z2["Trusted: AgentShield"]
    G["Gateway (data plane)"]
    P["Policy engine (pure library)"]
    C["Control plane API"]
    DB[("PostgreSQL: events, bundles")]
    R[("Redis: fan-out, cache")]
  end
  subgraph Z3["Semi-trusted: tool zone, outside the TCB"]
    U1["Upstream MCP servers (stdio ones in their own service or OS user)"]
    X["Executors and egress proxy (Phase 3)"]
  end
  subgraph Z4["Trusted humans"]
    D["Dashboard (React)"]
  end
  W["External content (untrusted)"]

  A -->|"MCP, agent token"| G
  G --> P
  G -->|"append event before forward"| DB
  G -->|"MCP, brokered credentials"| U1
  G --> X
  G --> R
  U1 --> W
  C --> DB
  C --> R
  D -->|"admin login, loopback or TLS"| C
```

| Component | Responsibility | Notes |
|---|---|---|
| **Gateway (data plane)** | Terminates MCP from agents, authenticates them, filters `tools/list` and maps namespaced tool names to (server, tool), normalizes each call, asks the policy engine, records the decision, forwards or blocks, inspects results. On startup it closes calls a crash left open. | Separate process and port from the control plane. The agent's network can reach only this. |
| **Policy engine** | Pure function: `(bundle, accesses, context, signals) -> Decision`. No I/O, no clock, no randomness. | The same library runs in the gateway, the CLI test runner and replay. Purity is what makes replay possible. |
| **Normalizers** | Turn raw arguments into typed facts: canonical paths, parsed commands, parsed URLs. | Failure to normalize is a deny. Versioned, because their output is recorded. |
| **Detectors** | Produce signals: secrets found, injection heuristics. | Signals are recorded with the decision. A clean scan never grants anything. |
| **Upstream connectors** | Speak MCP to real tool servers over stdio (through a bridge, see [Upstream isolation](#upstream-isolation)) or Streamable HTTP. Record each upstream's tool list as `manifest.observed`. | Agents never hold upstream credentials. For an HTTP upstream the gateway attaches the credential. For a stdio upstream the credential is injected into that upstream's own environment and nowhere else. |
| **Event store** | Append-only event log in PostgreSQL with per-stream hash chains and signed checkpoints. A single audit writer group-commits events. | The single feed for dashboard, audit and replay. |
| **Control plane API** | FastAPI service: event queries, live stream (SSE), bundle management, credential management, approvals, replay jobs. | Never reachable from the agent zone. Admin login, see [Control plane and dashboard authentication](#control-plane-and-dashboard-authentication). |
| **Dashboard** | Live feed of decisions, decision detail, session timeline, later approvals and replay diffs. | Renders attacker-influenced strings, so it is itself an attack surface. |
| **CLI** | `policy lint`, `policy test`, `audit verify`, `replay`, `doctor`. | `doctor` checks a deployment for bypass paths. |
| **Executors, egress proxy** | Sandboxed filesystem and shell MCP servers, outbound HTTP proxy. | Phase 3. They deliver Tier 2. |

### Transports

- **Agent side:** Streamable HTTP. A small stdio shim (`agentshield connect`) serves clients that only launch stdio servers. The shim holds the agent token and nothing else.
- **Upstream side:** stdio and Streamable HTTP. A stdio server never runs with the gateway's identity, environment or files, even in the MVP. See [Upstream isolation](#upstream-isolation).

The exact MCP revision to target and its treatment of long-running calls must be re-checked against the current specification during Phase 0. This document does not rely on any specific revision.

## Upstream isolation

A stdio MCP server is third-party code. If it ran as the gateway does, one malicious or compromised upstream (T3) could read the gateway's environment, connect to PostgreSQL with its credentials, read the HMAC and signing keys, and forge or erase the audit log. That would turn the weakest component into the trusted one. Upstreams therefore sit in the tool zone, outside the TCB, from the first release.

**Minimum rules for every stdio upstream in the MVP:**

1. **No inherited environment.** The upstream's environment is built from an explicit allowlist in that upstream's own configuration. Nothing comes from the gateway's environment. Credentials the upstream needs for its own work (a GitHub token for a GitHub server) are injected into that one upstream and no other.
2. **No inherited file descriptors.** Only stdin, stdout and stderr cross.
3. **A different OS user from the gateway.** Key files are mode `0400` and owned by the gateway's user, so the upstream cannot read them, nor `/proc/<gateway pid>/environ`.
4. **No database credentials, no database path.** PostgreSQL requires password authentication with no `trust` rule for upstream addresses, and Redis requires a password. The upstream's environment contains neither.
5. **One child process per gateway session**, never shared between agents, and killed when the session ends or the gateway stops.

**Two ways to meet them**, set per upstream with `isolation:` in the upstream configuration:

| Mode | How | Notes |
|---|---|---|
| `service` (default in `deploy/compose`, preferred) | The upstream runs in its own compose service. A small `agentshield bridge` process in that service's image exposes the stdio server as Streamable HTTP on `upstream-net`, and starts one child per gateway session. The gateway authenticates to each bridge with a per-upstream secret. | The service is on `upstream-net` only, where PostgreSQL and Redis do not exist. It does not mount the key directory. A workspace volume is mounted only in the services that need one. The bridge imports none of the gateway's code and holds none of its secrets. |
| `user` (the floor) | The upstream runs inside the gateway container under a dedicated OS user per upstream. A minimal launcher holding only `CAP_SETUID` and `CAP_SETGID` starts it with a scrubbed environment and closed descriptors, because the gateway's own user cannot change uid. | Shares the container's network namespace and kernel. A weaker guarantee, so the dashboard and the README label the deployment as weakly isolated. |

If an upstream has neither mode, the gateway refuses to start it. No mode, not even a development one, spawns an upstream with the gateway's own privileges.

**What this does not give.** Both modes share the host kernel. A compromised upstream can still do what its own privileges allow: read the workspace it is given, use the credentials injected into it, make outbound connections. Hardening beyond isolation from the TCB (dropped capabilities, seccomp, read-only root, restricted mounts, an egress proxy) is the Phase 3 upstream wrapper.

**Verification.** An integration test runs a hostile stdio upstream that tries to read the gateway's environment and key directory, to open a connection to PostgreSQL and Redis, and to write to the event store. Every attempt must fail in both modes (in `user` mode the connection attempt may succeed at the network level but must fail authentication). `agentshield doctor` repeats the probes in a real deployment.

An HTTP upstream is remote and never receives the gateway's secrets. The gateway attaches only that upstream's own credential.

## Agent identity

**Definition and credential are separate.** An agent's roles, variables and grants are an `Agent` in the policy bundle, in git, reviewed like code. Its credential lives in PostgreSQL and never in git, in the bundle, or in a configuration file of the agent's repository. The two are joined by the agent's name.

**Token format.** `ash_` + 12 characters of base32 (the token id) + `_` + 43 characters of base64url (the secret, 256 bits from the operating system's CSPRNG). The widths are fixed, so parsing needs no delimiter search. The `ash_` prefix lets secret scanners and the gateway's own secret detector recognise a token, so one pasted into a tool argument is redacted before it is stored. The token id is public and safe to log and to put in events. The secret is not.

**Issuance.** `agentshield agent token create <agent> --label <text> [--expires 90d]` calls the control plane, which generates the token and stores only a hash. The CLI prints the whole token once and it can never be shown again. A lost token is replaced by rotation, not recovered. The agent must exist in the active bundle. Every issuance appends `credential.changed`, with the token id and the actor and without the secret.

**Storage.** The table `agent_tokens` holds `token_id`, `agent`, `secret_sha256`, `label`, `created_at`, `created_by`, `expires_at`, `revoked_at` and `revoked_by`. The hash is plain SHA-256 of the secret. A 256-bit random secret cannot be guessed from its hash, and a slow password hash would cost milliseconds per authentication against a 25 ms budget and add nothing. Lookup is by token id and comparison is constant-time. The control plane's database role writes this table. The gateway's role can only read it.

**Authentication.** The token travels in `Authorization: Bearer`, over TLS, and never in a URL or query string, which get logged. A failure returns 401 with no detail. It writes no event, because a party without a valid token must not be able to add rows to the audit log. It is counted in metrics and rate-limited in the application log.

**Rotation.** `agentshield agent token rotate <agent>` issues a new token and leaves the old one valid for a grace period (default 24 hours) so a deployment can switch. At most two tokens per agent are valid at once. `--revoke-old` ends the grace period at once. Tokens expire after 90 days by default, and the dashboard lists tokens that are about to.

**Revocation.** `agentshield agent token revoke <token_id>` sets `revoked_at`. The gateway learns of it through PostgreSQL `LISTEN`/`NOTIFY`, with a one-second polling fallback, so a revoked token stops working within about a second. Every session bound to that token is closed (`session.closed`, reason `token_revoked`) and its next request is rejected. A call already decided finishes. If an agent is removed from the bundle, its tokens stop working, because the name resolves to no agent, but they stay in the table. A later bundle that reintroduces the name would revive them, so activating a bundle that drops an agent with live tokens warns, and the safe order is to revoke first.

**Session binding.** `initialize` authenticates the token. The gateway then creates a session id, 128 random bits, and binds the session to (agent, token id). `session.opened` records both. The session id is an identifier, never a credential: every later request on the session must also present a token with the same token id. A request that presents another token is refused, and `protocol.rejected` with reason `identity_mismatch` is appended to that session's stream. A leaked or guessed session id is therefore useless on its own.

**Sub-agents.** Agents that share a token share an identity (assumption 2). Separate identities need separate tokens and separate `Agent` entries.

## Control plane and dashboard authentication

The control plane serves the dashboard and the admin API. It decides policy and holds the power to issue credentials, so its authentication is part of the MVP.

- **Listener.** A separate process and listener, on `admin-net`, which no agent container joins. The compose file publishes it to the host on `127.0.0.1` only. Binding to any other address needs an explicit setting **and** a TLS certificate, and the control plane refuses to start otherwise. On loopback, plain HTTP is accepted.
- **Dashboard login.** The MVP has one admin account. SSO and roles are Phase 5. `agentshield init` generates a random admin password and prints it once. It is stored as an Argon2id hash. Login creates a server-side session with a random 256-bit id, stored hashed in PostgreSQL, and sent as a cookie with `HttpOnly`, `SameSite=Strict` and `Secure` (browsers treat localhost as a secure context). Idle timeout is 30 minutes and absolute lifetime is 12 hours. Failed logins back off exponentially per source, with a global cap. `agentshield admin reset-password` runs inside the control plane container, so resetting needs host access.
- **CSRF and DNS rebinding.** A page the admin visits can send requests to a localhost service, and DNS rebinding makes them look same-origin. State-changing requests therefore need a custom header and a matching `Origin`, and **every** request must carry a `Host` header from an allowlist (`localhost`, `127.0.0.1`, the configured hostname). Anything else is rejected before routing. The live stream uses the same cookie.
- **CLI and automation.** Admin API tokens use the prefix `asa_` and the same format, hashing and show-once rules as agent tokens, in a separate table. `agentshield init` creates the first one, and the CLI keeps it in the user's config directory with mode `0600`. The control plane rejects any `ash_` token on its prefix, before a lookup, and the gateway rejects `asa_` the same way, so an agent token cannot reach the admin API by construction, with no permission check involved.
- **Audit.** Admin actions that change security state record the actor in events: `bundle.activated`, `credential.changed`. Logins and failed logins go to the application log and not the event store, to keep brute-force noise out of the audit chain.

## Data flow of one tool call

```mermaid
sequenceDiagram
  participant A as Agent
  participant G as Gateway
  participant P as Policy engine
  participant S as Event store
  participant U as Upstream tool

  A->>G: tools/call (agent token, namespaced tool name)
  G->>G: authenticate, method gate, schema check, resolve name to (server, tool)
  G->>G: normalize arguments into accesses, run detectors
  G->>P: decide(bundle, accesses, context, signals)
  P-->>G: Decision (effect, enforced, rule, evidence, risk, reason)
  G->>S: append tool_call.decided (committed before anything else)
  alt enforced deny (policy deny, default deny, MVP require_approval)
    G->>S: append tool_call.completed (outcome blocked)
    G-->>A: tool error with decision id and safe message
  else enforced allow (includes monitor mode)
    G->>U: tools/call (canonical re-serialized arguments)
    U-->>G: result
    G->>G: response-phase detectors and rules (redact, taint, withhold)
    G->>S: append tool_call.completed (committed before the reply)
    G-->>A: result (possibly redacted)
  end
```

Both branches end in exactly one `tool_call.completed`. If the gateway dies before writing it, the next startup writes one with outcome `unknown_gateway_restart` ([decision-model.md](decision-model.md#unknown_gateway_restart)).

Rules of the pipeline:

1. **Record before forward.** The `tool_call.decided` event is committed durably (`synchronous_commit = on`, WAL flushed) before the upstream sees the call. If the write fails, the call is denied. The terminal event is committed before the result is returned, so the agent never holds a result the log does not know about. If that second write fails, the agent receives `audit.unavailable` instead of the result and the call stays in flight until the next recovery pass. Commits are group-committed without weakening any of this. See [Performance target](#performance-target).
2. **Forward what was evaluated.** The gateway re-serializes arguments to canonical JSON and sends that, so the upstream cannot parse the bytes differently from the gateway (duplicate keys, odd encodings).
3. **Fail closed everywhere.** Unknown MCP method, tool without a grant, normalization failure, invalid bundle, policy engine exception, event store unavailable: each results in deny with a specific reason code.
4. **Default deny at three levels.** MCP methods, tools visible to the agent, and each resource access inside a call.
5. **Both directions are checked.** Results pass through the response phase. Its default is allow, and only explicit response rules redact, withhold or set session taint ([policy-language.md](policy-language.md#response-phase)). Response rules ship in Phase 2. In the MVP the response phase records its default decision and stored payloads are scrubbed, but nothing is redacted or withheld on the way to the agent.

### What the agent learns on a deny

A denied call returns a tool error with the decision ID and a short message written for the agent. Evidence and the full rule text are not returned by default, because a detailed refusal is an oracle for probing the policy. Verbosity is configurable for development.

## Trust boundaries

| Boundary | Crossing | Control |
|---|---|---|
| Agent to gateway | MCP requests | Per-agent token bound to the session ([Agent identity](#agent-identity)), TLS, strict JSON-RPC validation, size and rate limits |
| Gateway to upstream | Forwarded calls, brokered credentials | Canonical re-serialization, tool manifest recording (pinning in Phase 2), per-upstream credentials |
| Upstream process to gateway secrets | A stdio server trying to read the gateway's environment, files or database | Separate service and network, or at least a separate OS user with a scrubbed environment ([Upstream isolation](#upstream-isolation)) |
| Upstream to gateway | Results, tool descriptions | Treated as untrusted data. Scanned, size-limited, never interpreted as instructions to the gateway |
| Agent zone to control plane | Should not exist | Separate listener, network policy, `doctor` verifies it is unreachable |
| Human to control plane | Dashboard, API | Loopback by default, admin login or admin token, Host and Origin checks ([Control plane and dashboard authentication](#control-plane-and-dashboard-authentication)). The UI escapes all event-derived strings and shows normalized facts, not attacker-formatted text |
| Gateway to event store | Appends | The gateway's database role can insert and select events (recovery and counters need to read them) and can never update or delete. Checkpoints signed with a key that never exists in the database ([Keys](decision-model.md#keys)) |

## Threat model

### Actors

| ID | Actor | Example |
|---|---|---|
| T1 | Over-eager or buggy agent | Deletes the wrong directory, runs a migration against production |
| T2 | Agent steered by injected content | A web page tells it to read `~/.ssh` and post the contents |
| T3 | Malicious or compromised upstream MCP server | Changes a tool description after approval, returns crafted results |
| T4 | Insider editing history | An operator removes the record of a bad decision |
| T5 | Network attacker between components | Reads or alters traffic |

### What we defend against

| Threat | Tier 1 (MVP) | With Tier 2 and later phases |
|---|---|---|
| T1 calling tools or touching resources outside its policy | Yes | Yes |
| T2 doing the same through stated arguments | Yes | Yes |
| T2 hiding the effect (symlink, redirect, obfuscated command) | No | Yes, for executed or wrapped tools |
| Secrets written into the audit log | Pattern-based scrubbing | Same, plus response redaction to the agent |
| Secrets in tool results reaching the agent | No | Pattern-based, known to be incomplete |
| T3 changing tool definitions unnoticed | Observed and recorded (`manifest.observed` with a diff). A call to a tool missing from the observed manifest is denied (`tool.unknown`). A changed description is **not** blocked | Pinned by digest, a change blocks the tool until reviewed (`manifest.changed`, Phase 2) |
| T3 compromised stdio upstream reading the gateway's secrets (environment, database credentials, HMAC or signing key) or writing to the event store | Prevented by [Upstream isolation](#upstream-isolation): a separate service and network (preferred), or a separate OS user with a scrubbed environment. In the second mode the kernel and network namespace are shared | Per-upstream container hardening (Phase 3) |
| A web page reaching the dashboard on localhost (CSRF, DNS rebinding) | Loopback bind, login, `Host` allowlist, `Origin` check, `SameSite=Strict` | Same, plus SSO (Phase 5) |
| T4 editing, deleting or reordering events | Detected by `audit verify` | Detected even after full-database rewrite, if checkpoints are anchored externally |
| T5 | TLS between all components | Same |
| Agent reaching the control plane or approving its own request | Separate listener and auth | Verified by `doctor` |

### What we explicitly do not defend against

- **Capabilities the agent has outside the gateway.** A built-in shell, a mounted home directory, direct network access. AgentShield governs only what flows through it.
- **Harm done with allowed actions.** If policy permits sending email, the gateway cannot judge whether a particular email is harmful. Exfiltration over an allowed channel is possible.
- **A compromised gateway host, database superuser, or signing key holder.** A compromised upstream is a different case, and it is defended against above.
- **What happens inside opaque tools.** A tool such as `execute_python(code)` can be granted, denied or escalated as a whole, and nothing finer.
- **Reliable prompt injection detection.** We provide signals and taint-based tightening, not a guarantee.
- **Kernel or container runtime exploits** from inside executors. Containers reduce the attack surface and are not a hard boundary. A stronger isolation tier is an open question.
- **Covert channels** such as timing, or data encoded in permitted requests.
- **Denial of service** beyond basic rate and size limits.
- **Correctness of the agent's work.** AgentShield is not a quality or alignment tool.

## Failure behaviour

| Failure | Behaviour |
|---|---|
| Event store unavailable | Deny all calls. Reason code `audit.unavailable`, logged locally |
| Redis unavailable | Enforcement continues. Live stream falls back to polling the event store. **Rate limits (Phase 2):** counters are recomputed from the event store, which is authoritative. If that read fails or runs past its time budget, calls that match a limit are denied with `limit.unavailable`, and calls that match no limit are unaffected. Failing closed only for limited calls keeps a Redis outage from becoming a gateway outage |
| New bundle fails validation | Rejected. The active bundle stays active. With no valid bundle, deny all |
| Normalizer or engine raises | Deny, `engine.error`, with the exception recorded as evidence |
| Detector times out | Signal recorded as unavailable. Deny if the bundle marks that detector as required |
| Upstream times out or errors | Recorded in `tool_call.completed`, error passed to the agent |
| Gateway crashes between decision and result | The decided event exists without a completed event, and the dashboard shows the call as in flight. On the next start, before any listener opens, recovery appends `tool_call.completed` with outcome `unknown_gateway_restart` for every such call, and `session.closed` (reason `gateway_restart`) for every open session. If recovery cannot write, the gateway does not start accepting calls. Nothing is re-sent |
| A key (HMAC or signing) is missing or unreadable at startup | The gateway does not start |
## Performance target

**Target:** deterministic path overhead of 25 ms at p99 for a typical call, excluding upstream time and **including the durable event writes**: the `decided` commit before the forward and the `completed` commit before the reply, two commits per call. This is a target to validate in Phase 0, not a measurement.

**Where it is measured.** On Docker Desktop (Windows with the WSL2 backend, and macOS), the reference platform with the slowest `fsync`. PostgreSQL runs with `fsync = on` and `synchronous_commit = on`, with its data on a named volume, because a bind mount of a host directory would measure the file-sharing layer and not the database. A number measured with weaker durability settings does not count.

**Commit strategy: group commit with no added delay.** The audit writer is the only writer in the gateway and owns the head (`seq`, `prev_hash`) of every stream. It takes events from every in-flight call.

- When idle, it commits at once.
- While a commit is in flight, arriving events queue and go out in the next transaction.
- A lone call therefore pays one `fsync` per event and no timer ever adds latency. Under load, concurrent calls share a commit.
- A call waits for the commit that contains its own event before it proceeds. Nothing is forwarded on an uncommitted event, so record-before-forward is exactly as strong as with one commit per call.
- If a batch fails to commit, every call in it is denied (`audit.unavailable`) and the stream heads roll back to the last committed event, so `seq` stays gapless.

**Rejected alternatives.** One synchronous commit per call with no batching was rejected because throughput would be capped by one `fsync` at a time, and a Docker Desktop `fsync` can cost tens of milliseconds. Asynchronous commit, where the write returns before the flush, was rejected because it breaks record-before-forward.

If the commit alone exceeds the budget on Docker Desktop, Phase 0 revises the target for that platform and says so in the document. The durability is not weakened to fit the number.

Model-based detectors, if added, run under a separate budget and never on the allow path as a sole gate.
