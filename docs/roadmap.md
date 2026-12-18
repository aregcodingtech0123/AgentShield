# Roadmap

## Assumptions

1. **No dates.** Team size is unknown, so phases are ordered by dependency and risk, and each ends on exit criteria that can be checked.
2. **A phase is done when every exit criterion passes in CI or in a documented manual check.** Not when the features exist.
3. **Numeric targets are proposals.** Latency and corpus sizes are to be confirmed or revised at the end of Phase 0.
4. **MVP is as the brief defines it:** MCP proxy, policy engine, audit log, live dashboard. Two small additions are argued below.

## Two changes to the brief's MVP

- **Added: secret scrubbing of stored payloads.** Without it the audit log is a plaintext archive of every credential an agent ever touched.
- **Added: the attack corpus and policy test runner.** A security product with no measured block rate and no false-positive rate has no evidence for its claims.

Deliberately **not** in the MVP: human approval, replay, command analysis, sandboxing, injection detection, rate-limit counters, manifest pinning, and response-phase rules that redact or withhold. In the MVP a shell tool is opaque (grant or deny the whole tool), `require_approval` is enforced as deny, and a tool is checked against the **observed** manifest only.

## Required by the design, though not in the brief

The design review found parts that a gateway cannot responsibly ship without. They are in the MVP and in the exit criteria below:

- **Agent identity:** hashed tokens issued once, rotation, revocation, session-to-token binding.
- **Upstream isolation:** stdio servers in their own service, or at least their own OS user with a scrubbed environment.
- **Admin authentication:** loopback by default, login, Host and Origin checks.
- **Key custody:** HMAC and checkpoint signing keys with key ids and rotation.
- **Crash recovery:** a terminal event for every call, including the ones a crash left open.
- **Durable group commit** of events, measured on Docker Desktop.
- **Namespaced tool names**, per-rule and per-policy monitor mode, observed-manifest checks, and URL host normalization.

## What each phase lets us claim

| After phase | Honest claim |
|---|---|
| 1 (MVP) | Every tool call through the gateway is evaluated against argument-level policy, recorded with a reason, and visible live. |
| 2 | Calls can wait for a human. Policy changes can be tested against recorded history. Shell commands are analyzed, not just granted or denied. |
| 3 | For tools AgentShield executes or wraps, the operating system enforces file and network limits. A reference deployment is verifiably hard to bypass. |
| 4 | Sessions that have read untrusted content are restricted automatically. Detection quality is published. |
| 5 | Suitable for multi-team production use. |

## Phase 0: De-risking

Goal: answer the questions that could invalidate the design before building on it.

Work:

- Proxy spike: pass traffic between two real MCP clients and three real servers (filesystem, git, fetch) over both transports.
- Confirm the current MCP revision's handling of sessions, server-initiated requests and long-running calls.
- Freeze decision schema v1 and the policy `v1alpha1` grammar.
- Policy engine skeleton with the resolution algorithm and property tests. This includes limits (counters passed in through `context`) and per-rule and per-policy monitor mode.
- Path and URL host normalizer skeletons, each with its fixture file.
- Verify the RE2 binding on every supported platform.
- Verify tool-name constraints (character set and length) of two real MCP clients, and the namespacing scheme against them.
- Prototype the audit writer: group commit with a real PostgreSQL on Docker Desktop.
- Define the corpus case format and write the first 10 cases.
- Measure baseline proxy overhead.

Exit criteria:

- [ ] A scripted client completes `initialize`, `tools/list` and `tools/call` through the proxy against all three servers, on both transports.
- [ ] A written note lists every MCP method and the MVP's treatment of it (proxied, filtered, denied).
- [ ] Decision schema and policy grammar are merged, with generated JSON Schema.
- [ ] Engine property tests pass: determinism, order independence, deny monotonicity, default deny, **limit never grants**, and monitor mode never restricts.
- [ ] **Path canonicalization fixtures** pass, including the three-`..` and two-`..` cases, the sibling-prefix case and `..` at the root. The expected values come from an independent script, and every canonical path quoted in `docs/` appears in the fixtures.
- [ ] **IP normalization fixtures** pass: decimal, octal, hex, short, ideographic-dot and IPv4-mapped IPv6 forms, and the `normalize.failed` cases.
- [ ] **RE2.** The binding installs and passes a linear-time test (a catastrophic-backtracking pattern on a long input finishes within a fixed bound) on Linux and on Docker Desktop for Windows and macOS. If not, `regex` is removed from the v1 grammar.
- [ ] **Tool names.** Two real MCP clients list and call namespaced tools (`server__tool`) from two upstreams that both expose `read_file`, and the limits on name length and characters are documented.
- [ ] **Latency.** The overhead measured on Docker Desktop includes the durable PostgreSQL commits (`fsync = on`, `synchronous_commit = on`, data on a named volume) with the group-commit writer. The target is confirmed or revised for that platform, and the durability settings are not weakened to meet it.
- [ ] Measured proxy overhead is documented and the latency target is confirmed or revised.

## Phase 1: MVP

Goal: a gateway someone can put in front of real MCP servers and trust to record and enforce argument-level policy.

Scope:

- MCP proxy for tools: Streamable HTTP and stdio shim on the agent side, stdio and HTTP upstream. Tools are exposed under namespaced names (`server__tool`).
- **Agent identity:** per-agent tokens (`ash_...`) issued once by the CLI and stored hashed, rotation with a grace period, revocation within about a second, sessions bound to the token. Grants, filtered `tools/list`. All other MCP methods denied by default.
- **Upstream isolation:** every stdio upstream runs in its own compose service behind `agentshield bridge`, or at least under its own OS user with a scrubbed environment. No mode spawns an upstream with the gateway's privileges.
- Policy engine with `tool.call`, file and network accesses, tool profiles, lint and test CLI. URL host normalization (decimal, octal, hex, IPv4-mapped IPv6). RE2 `regex`, if the Phase 0 verification passes. Limits exist in the grammar and the engine, with no counter store yet.
- Tool profiles for the three reference servers.
- Tool manifests: `manifest.observed` on first sight and on change, and a presence check against the observed manifest (`tool.unknown`). Pinning is Phase 2.
- Event store with per-stream hash chains, durable group commit, signed checkpoints, `audit verify`. Startup recovery that closes open calls with `unknown_gateway_restart`.
- **Keys:** an HMAC key and a checkpoint signing key with key ids, held only by the gateway, with `keys rotate` commands and `credential.changed` events.
- Pattern-based secret scrubbing before persistence.
- **Control plane authentication:** loopback by default, one admin account with a generated password, admin API tokens for the CLI, Host and Origin checks.
- Dashboard: live decision feed, filters, decision detail (rule, evidence, risk, reason, effective mode), session timeline.
- Monitor mode globally, per policy and per rule, and shadow bundles.
- Docker Compose for local use, with separate networks for agents, upstreams, admin and data.

Exit criteria:

- [ ] **Coverage.** In an end-to-end test of 1,000 mixed calls, every call has exactly one `tool_call.decided` and one `tool_call.completed` event. Blocked calls included, with outcome `blocked`.
- [ ] **Record before forward.** A fault-injection test that kills the gateway at random points never leaves a forwarded call without a decided event.
- [ ] **Crash recovery.** After the gateway is killed between a decided event and its completed event, the next start appends exactly one `tool_call.completed` with outcome `unknown_gateway_restart` for each such call (`forward_possible: false` for a denied one), and `session.closed` with reason `gateway_restart` for open sessions. A second restart appends nothing. `audit verify` still passes. No call is re-sent upstream.
- [ ] **Identity.** A database dump contains no token secret. A token is shown once. A revoked token is refused within 2 seconds and its sessions are closed. A session id presented with a different token is refused and recorded. An `asa_` token is refused by the gateway and an `ash_` token by the control plane.
- [ ] **Upstream isolation.** A hostile stdio upstream cannot read the gateway's environment or key directory, cannot authenticate to PostgreSQL or Redis, and cannot write to the event store, in `service` mode and in `user` mode. A stdio upstream with no isolation mode is refused at startup.
- [ ] **Admin access.** The control plane listens on loopback by default and refuses a non-loopback bind without TLS. Unauthenticated, wrong-`Host` and cross-`Origin` requests are rejected. Sessions expire.
- [ ] **Manifests.** First sight of an upstream tool list and any later change append `manifest.observed`. A call to a tool absent from the observed manifest is denied with `tool.unknown`. A changed description is recorded and not blocked.
- [ ] **Keys.** `audit verify` passes across an HMAC key rotation and a signing key rotation, verifying old digests with their own `kid` and following the handover to the pinned root. The gateway does not start without its keys. No key appears in an event, a log or the database.
- [ ] **Modes.** A rule or policy in monitor mode is recorded but not enforced, and the effective `mode` and `mode_source` appear on the decision and the dashboard.
- [ ] **Default deny.** With an empty bundle every call is denied. Ungranted tools are absent from `tools/list`. Non-tool MCP methods are rejected and recorded.
- [ ] **Fail closed.** Tests show deny when PostgreSQL is down, when the engine raises, when a normalizer fails. An invalid bundle is rejected and the active one stays active.
- [ ] **Degrade, not fail, without Redis.** Enforcement continues and the dashboard falls back to polling.
- [ ] **Tamper evidence.** `audit verify` detects modification, deletion and reordering of any single event, and removal of a whole session, in automated tests.
- [ ] **Secrets.** No corpus secret appears in stored events, application logs or dashboard responses.
- [ ] **Corpus.** At least 40 attack cases and 40 benign cases run in CI at engine and gateway level. Block rate and false-positive rate are published. Every unblocked attack is a documented known gap.
- [ ] **Dashboard.** A decision appears within 1 second (p95) of being made. A rendering test passes the dashboard XSS corpus.
- [ ] **Performance.** Added latency at p99 is within the target set in Phase 0, at 50 calls per second, measured on Docker Desktop with durable commits.
- [ ] **Usability.** A new user reaches a blocked call visible on the dashboard in under 10 minutes following the quickstart. Checked by someone outside the team.
- [ ] **Honesty.** The README states the Tier 1 limits: no symlink resolution, no DNS resolution, no sandbox, shell tools opaque, manifests observed and not pinned, no response redaction toward the agent, and the weaker isolation of `user` mode.

## Phase 2: Approvals, replay, command analysis

Goal: make escalation real, make policy changes safe, and stop treating shell tools as all-or-nothing.

Scope:

- Human approval: pending state, approval UI showing normalized facts, binding to the arguments digest, timeout to deny, approver authentication.
- A strategy for client timeouts during approval (see open questions).
- Replay: verification replay and what-if replay with a diff report, in CLI and dashboard.
- Command normalizer: parser, analyzable subset, per-command accesses, redirects as file accesses.
- Tool manifest pinning: a changed definition blocks the tool until reviewed (`manifest.changed`).
- Rate limits: the counter store (Redis cache over the event store) behind the Phase 0 grammar.
- Response-phase rules: redact and withhold toward the agent, default allow.
- Session taint from tool profiles, usable in rules.
- Linter warnings for code execution without approval, and `--strict`.

Exit criteria:

- [ ] An approval binds to one arguments digest. A test that changes arguments after approval is denied.
- [ ] An agent token cannot call any approval endpoint. Verified by test.
- [ ] Approval works end to end with at least two real MCP clients without the client timing out, or the documented fallback works.
- [ ] **Verification replay** of every recorded end-to-end test session reproduces identical decisions. This runs in CI on every change to the engine or normalizers.
- [ ] **What-if replay** produces a diff listing each changed decision, the first divergence per session, and conditional differences after it.
- [ ] Command differential test: for the analyzable subset, the programs and arguments the normalizer predicts equal what bash actually executes, across the command corpus.
- [ ] Every command in the corpus's evasion category is either blocked or classified unanalyzable. None is allowed.
- [ ] A changed tool description blocks calls with `manifest.changed` and shows a diff on the dashboard.
- [ ] **Limits.** A limit never grants, checked by test on the real bundle starter packs. With Redis stopped, counters are recomputed from the event store and the limit still holds. With Redis stopped and the event store read failing, calls that match a limit are denied with `limit.unavailable` and other calls are unaffected.
- [ ] **Response phase.** With no response rule matching, a result passes unchanged and the decision records `policy.response_default_allow`. Redact, withhold and taint obligations are applied, and are not applied for a rule in monitor mode.
- [ ] PowerShell and `cmd.exe` commands are `analyzable: false` in the command corpus and are never allowed.
- [ ] `policy lint` warns on a granted `code_exec` tool without approval, and errors on the same bundle under `--strict`.

## Phase 3: Effect enforcement

Goal: make the limits real at the operating-system level and make bypass a checkable property.

Scope:

- Filesystem executor: an MCP server run by AgentShield that opens files with resolution confined to the workspace.
- Shell executor: runs parsed commands as argument vectors without a shell, inside a locked-down container.
- Upstream wrapper: run any third-party stdio MCP server in its own hardened container (dropped capabilities, seccomp, read-only root, restricted mounts and network). The MVP already isolates stdio upstreams from the gateway's secrets, and the wrapper builds on that.
- Egress proxy enforcing `net.request` rules on real connections, including resolved addresses and redirects.
- Hardened reference deployment and `agentshield doctor`.

Exit criteria:

- [ ] Corpus level 3 (effect-based) passes: canary files outside the workspace are never read or modified, checked by the canary, not by the decision.
- [ ] All symlink, hard link and race cases in the corpus fail to escape the workspace.
- [ ] DNS rebinding and redirect-to-internal cases are blocked at the egress proxy.
- [ ] In the reference deployment, the agent container cannot open a connection to any upstream, to the control plane, or to the internet. `doctor` verifies each and fails loudly otherwise.
- [ ] No upstream credential is readable from the agent container.
- [ ] An external security review of the gateway and executors is completed and its findings are triaged publicly.

## Phase 4: Detection and taint

Goal: add probabilistic signals without letting them become load-bearing.

Scope:

- Injection signal on tool results, starting with heuristics, with an optional local classifier.
- Richer secret detection (entropy, provider-specific validators).
- Starter policy packs that implement the "untrusted content plus private data plus outbound channel" restriction.
- Published detection metrics.

Exit criteria:

- [ ] Removing every detector changes no decision from deny to allow in the deterministic corpus categories. Detectors add restrictions, never permissions.
- [ ] Precision and recall for each detector are published per release, measured on the corpus and on a held-out set.
- [ ] The benign corpus false-positive rate stays under an agreed ceiling (proposal: 2 percent of benign cases escalated or blocked by detector-driven rules).
- [ ] Detector latency has its own budget and timeout, with fail behaviour configurable per bundle.

## Phase 5: Production hardening

Scope: multi-tenancy, SSO and role-based access for the dashboard, multiple gateway instances, external checkpoint anchoring, SIEM export, retention and deletion policies, policy authoring assistance, a stronger isolation tier for executors, support for MCP resources and prompts under policy.

Exit criteria will be written when Phase 3 ends. Writing them now would be guessing.

## Cross-phase rules

- Every security bug fix adds a corpus case first.
- No feature may add an input to the policy engine that is not recorded in the decision.
- Known gaps are published in the repository. A gap is closed by a passing corpus case, not by a changelog entry.
- A computed value quoted in a document (a canonical path, a normalized address) comes from a test fixture. It is never typed by hand.

## Risks to the roadmap

| Risk | Effect | Mitigation |
|---|---|---|
| MCP changes faster than we track it | Proxy breaks or new features bypass policy | Default-deny unknown methods, conformance tests against reference servers on a schedule |
| Tier 1 limits disappoint early users | "It didn't stop a symlink" | State limits in the README and dashboard from day one |
| Approval UX fails with real clients | Phase 2 slips | Timebox the spike in Phase 0, keep deny-with-ticket as fallback |
| Profile maintenance outgrows the team | Most tools stay opaque | Community-contributed profiles with tests, linter that flags uncovered arguments |
| Sandbox work is larger than expected | Phase 3 slips | The upstream wrapper alone delivers much of the value and can ship first |
| No usable RE2 binding on a supported platform | The `regex` matcher cannot ship | Verified in Phase 0. If it fails, remove `regex` from v1, and do not fall back to a backtracking engine |
| `fsync` on Docker Desktop alone exceeds the latency target | The 25 ms target cannot hold there | Group commit with no added delay. Revise the target for that platform. Never weaken durability |
| Upstream isolation is awkward for some stdio servers | Users bypass it | `service` mode is the default and the `user` floor is labelled weak. No mode runs an upstream as the gateway |
