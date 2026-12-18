# AgentShield Architecture

Status: design draft, no code exists yet. Companion documents: [decision-model.md](decision-model.md), [policy-language.md](policy-language.md), [hard-problems.md](hard-problems.md), [roadmap.md](roadmap.md), [repo-structure.md](repo-structure.md).

## Assumptions

1. **Single organisation per deployment.** Multi-tenancy is deferred (roadmap Phase 5). No tenant ID appears in schemas yet.
2. **An agent is a token-bearing principal.** Each agent gets its own credential. The gateway cannot tell apart sub-agents that share one token.
3. **The gateway host, its database and its signing keys are trusted.** They are the trusted computing base (TCB).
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
| 11 | Redis in the stack. | One more dependency in the request path. | Redis is never authoritative. If it is down, the live stream degrades and enforcement continues. |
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
  subgraph Z3["Semi-trusted: tool zone"]
    U1["Upstream MCP servers"]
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
  D -->|"HTTPS, admin auth"| C
```

| Component | Responsibility | Notes |
|---|---|---|
| **Gateway (data plane)** | Terminates MCP from agents, authenticates them, filters `tools/list`, normalizes each call, asks the policy engine, records the decision, forwards or blocks, inspects results. | Separate process and port from the control plane. The agent's network can reach only this. |
| **Policy engine** | Pure function: `(bundle, accesses, context, signals) -> Decision`. No I/O, no clock, no randomness. | The same library runs in the gateway, the CLI test runner and replay. Purity is what makes replay possible. |
| **Normalizers** | Turn raw arguments into typed facts: canonical paths, parsed commands, parsed URLs. | Failure to normalize is a deny. Versioned, because their output is recorded. |
| **Detectors** | Produce signals: secrets found, injection heuristics. | Signals are recorded with the decision. A clean scan never grants anything. |
| **Upstream connectors** | Speak MCP to real tool servers over stdio or Streamable HTTP. Hold the upstream credentials. | Agents never hold upstream credentials. |
| **Event store** | Append-only event log in PostgreSQL with per-stream hash chains and signed checkpoints. | The single feed for dashboard, audit and replay. |
| **Control plane API** | FastAPI service: event queries, live stream (SSE), bundle management, approvals, replay jobs. | Never reachable from the agent zone. |
| **Dashboard** | Live feed of decisions, decision detail, session timeline, later approvals and replay diffs. | Renders attacker-influenced strings, so it is itself an attack surface. |
| **CLI** | `policy lint`, `policy test`, `audit verify`, `replay`, `doctor`. | `doctor` checks a deployment for bypass paths. |
| **Executors, egress proxy** | Sandboxed filesystem and shell MCP servers, outbound HTTP proxy. | Phase 3. They deliver Tier 2. |

### Transports

- **Agent side:** Streamable HTTP. A small stdio shim (`agentshield connect`) serves clients that only launch stdio servers. The shim holds the agent token and nothing else.
- **Upstream side:** stdio (the gateway spawns the server) and Streamable HTTP.
- A stdio upstream spawned by the gateway runs with the gateway container's privileges in the MVP. That is a known weakness, closed in Phase 3 by running each upstream in its own container.

The exact MCP revision to target and its treatment of long-running calls must be re-checked against the current specification during Phase 0. This document does not rely on any specific revision.

## Data flow of one tool call

```mermaid
sequenceDiagram
  participant A as Agent
  participant G as Gateway
  participant P as Policy engine
  participant S as Event store
  participant U as Upstream tool

  A->>G: tools/call (agent token)
  G->>G: authenticate, method gate, schema check
  G->>G: normalize arguments into accesses, run detectors
  G->>P: decide(bundle, accesses, context, signals)
  P-->>G: Decision (effect, rule, evidence, risk, reason)
  G->>S: append tool_call.decided
  alt deny
    G-->>A: tool error with decision id and safe message
  else allow
    G->>U: tools/call (canonical re-serialized arguments)
    U-->>G: result
    G->>G: response-phase detectors and rules (redact, taint, withhold)
    G->>S: append tool_call.completed
    G-->>A: result (possibly redacted)
  end
```

Rules of the pipeline:

1. **Record before forward.** The `tool_call.decided` event is durably written before the upstream sees the call. If the write fails, the call is denied.
2. **Forward what was evaluated.** The gateway re-serializes arguments to canonical JSON and sends that, so the upstream cannot parse the bytes differently from the gateway (duplicate keys, odd encodings).
3. **Fail closed everywhere.** Unknown MCP method, tool without a grant, normalization failure, invalid bundle, policy engine exception, event store unavailable: each results in deny with a specific reason code.
4. **Default deny at three levels.** MCP methods, tools visible to the agent, and each resource access inside a call.
5. **Both directions are checked.** Results pass through response-phase rules that can redact, withhold, or set session taint.

### What the agent learns on a deny

A denied call returns a tool error with the decision ID and a short message written for the agent. Evidence and the full rule text are not returned by default, because a detailed refusal is an oracle for probing the policy. Verbosity is configurable for development.

## Trust boundaries

| Boundary | Crossing | Control |
|---|---|---|
| Agent to gateway | MCP requests | Per-agent token, TLS, strict JSON-RPC validation, size and rate limits |
| Gateway to upstream | Forwarded calls, brokered credentials | Canonical re-serialization, tool manifest pinning (Phase 2), per-upstream credentials |
| Upstream to gateway | Results, tool descriptions | Treated as untrusted data. Scanned, size-limited, never interpreted as instructions to the gateway |
| Agent zone to control plane | Should not exist | Separate listener, network policy, `doctor` verifies it is unreachable |
| Human to control plane | Dashboard, API | Admin authentication. The UI escapes all event-derived strings and shows normalized facts, not attacker-formatted text |
| Gateway to event store | Appends | Insert-only database role for the gateway. Checkpoints signed with a key the database role cannot read |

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
| T3 changing tool definitions unnoticed | Recorded only | Pinned, change blocks the tool until reviewed |
| T4 editing, deleting or reordering events | Detected by `audit verify` | Detected even after full-database rewrite, if checkpoints are anchored externally |
| T5 | TLS between all components | Same |
| Agent reaching the control plane or approving its own request | Separate listener and auth | Verified by `doctor` |

### What we explicitly do not defend against

- **Capabilities the agent has outside the gateway.** A built-in shell, a mounted home directory, direct network access. AgentShield governs only what flows through it.
- **Harm done with allowed actions.** If policy permits sending email, the gateway cannot judge whether a particular email is harmful. Exfiltration over an allowed channel is possible.
- **A compromised gateway host, database superuser, or signing key holder.**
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
| Redis unavailable | Enforcement continues. Live stream falls back to polling the event store |
| New bundle fails validation | Rejected. The active bundle stays active. With no valid bundle, deny all |
| Normalizer or engine raises | Deny, `engine.error`, with the exception recorded as evidence |
| Detector times out | Signal recorded as unavailable. Deny if the bundle marks that detector as required |
| Upstream times out or errors | Recorded in `tool_call.completed`, error passed to the agent |
| Gateway crashes between decision and result | The decided event exists without a completed event. The session timeline shows the call as outcome unknown |

## Performance target

Deterministic path overhead of 25 ms at p99 for a typical call, excluding upstream time. This is a target to validate in Phase 0, not a measurement. Model-based detectors, if added, run under a separate budget and never on the allow path as a sole gate.
