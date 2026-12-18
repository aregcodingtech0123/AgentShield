# Roadmap

## Assumptions

1. **No dates.** Team size is unknown, so phases are ordered by dependency and risk, and each ends on exit criteria that can be checked.
2. **A phase is done when every exit criterion passes in CI or in a documented manual check.** Not when the features exist.
3. **Numeric targets are proposals.** Latency and corpus sizes are to be confirmed or revised at the end of Phase 0.
4. **MVP is as the brief defines it:** MCP proxy, policy engine, audit log, live dashboard. Two small additions are argued below.

## Two changes to the brief's MVP

- **Added: secret scrubbing of stored payloads.** Without it the audit log is a plaintext archive of every credential an agent ever touched.
- **Added: the attack corpus and policy test runner.** A security product with no measured block rate and no false-positive rate has no evidence for its claims.

Deliberately **not** in the MVP: human approval, replay, command analysis, sandboxing, injection detection. In the MVP a shell tool is opaque (grant or deny the whole tool), and `require_approval` is enforced as deny.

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
- Policy engine skeleton with the resolution algorithm and property tests.
- Define the corpus case format and write the first 10 cases.
- Measure baseline proxy overhead.

Exit criteria:

- [ ] A scripted client completes `initialize`, `tools/list` and `tools/call` through the proxy against all three servers, on both transports.
- [ ] A written note lists every MCP method and the MVP's treatment of it (proxied, filtered, denied).
- [ ] Decision schema and policy grammar are merged, with generated JSON Schema.
- [ ] Engine property tests pass: determinism, order independence, deny monotonicity, default deny.
- [ ] Measured proxy overhead is documented and the latency target is confirmed or revised.

## Phase 1: MVP

Goal: a gateway someone can put in front of real MCP servers and trust to record and enforce argument-level policy.

Scope:

- MCP proxy for tools: Streamable HTTP and stdio shim on the agent side, stdio and HTTP upstream.
- Per-agent tokens, grants, filtered `tools/list`. All other MCP methods denied by default.
- Policy engine with `tool.call`, file and network accesses, tool profiles, lint and test CLI.
- Tool profiles for the three reference servers.
- Event store with per-stream hash chains, signed checkpoints, `audit verify`.
- Pattern-based secret scrubbing before persistence.
- Dashboard: live decision feed, filters, decision detail (rule, evidence, risk, reason), session timeline.
- Monitor mode and shadow bundles.
- Docker Compose for local use.

Exit criteria:

- [ ] **Coverage.** In an end-to-end test of 1,000 mixed calls, every call has exactly one `tool_call.decided` and one `tool_call.completed` event.
- [ ] **Record before forward.** A fault-injection test that kills the gateway at random points never leaves a forwarded call without a decided event.
- [ ] **Default deny.** With an empty bundle every call is denied. Ungranted tools are absent from `tools/list`. Non-tool MCP methods are rejected and recorded.
- [ ] **Fail closed.** Tests show deny when PostgreSQL is down, when the engine raises, when a normalizer fails. An invalid bundle is rejected and the active one stays active.
- [ ] **Degrade, not fail, without Redis.** Enforcement continues and the dashboard falls back to polling.
- [ ] **Tamper evidence.** `audit verify` detects modification, deletion and reordering of any single event, and removal of a whole session, in automated tests.
- [ ] **Secrets.** No corpus secret appears in stored events, application logs or dashboard responses.
- [ ] **Corpus.** At least 40 attack cases and 40 benign cases run in CI at engine and gateway level. Block rate and false-positive rate are published. Every unblocked attack is a documented known gap.
- [ ] **Dashboard.** A decision appears within 1 second (p95) of being made. A rendering test passes the dashboard XSS corpus.
- [ ] **Performance.** Added latency at p99 is within the target set in Phase 0, at 50 calls per second.
- [ ] **Usability.** A new user reaches a blocked call visible on the dashboard in under 10 minutes following the quickstart. Checked by someone outside the team.
- [ ] **Honesty.** The README states the Tier 1 limits: no symlink resolution, no DNS resolution, no sandbox, shell tools opaque.

## Phase 2: Approvals, replay, command analysis

Goal: make escalation real, make policy changes safe, and stop treating shell tools as all-or-nothing.

Scope:

- Human approval: pending state, approval UI showing normalized facts, binding to the arguments digest, timeout to deny, approver authentication.
- A strategy for client timeouts during approval (see open questions).
- Replay: verification replay and what-if replay with a diff report, in CLI and dashboard.
- Command normalizer: parser, analyzable subset, per-command accesses, redirects as file accesses.
- Tool manifest pinning: a changed definition blocks the tool until reviewed.
- Rate limits. Response-phase redaction toward the agent.
- Session taint from tool profiles, usable in rules.

Exit criteria:

- [ ] An approval binds to one arguments digest. A test that changes arguments after approval is denied.
- [ ] An agent token cannot call any approval endpoint. Verified by test.
- [ ] Approval works end to end with at least two real MCP clients without the client timing out, or the documented fallback works.
- [ ] **Verification replay** of every recorded end-to-end test session reproduces identical decisions. This runs in CI on every change to the engine or normalizers.
- [ ] **What-if replay** produces a diff listing each changed decision, the first divergence per session, and conditional differences after it.
- [ ] Command differential test: for the analyzable subset, the programs and arguments the normalizer predicts equal what bash actually executes, across the command corpus.
- [ ] Every command in the corpus's evasion category is either blocked or classified unanalyzable. None is allowed.
- [ ] A changed tool description blocks calls with `manifest.changed` and shows a diff on the dashboard.

## Phase 3: Effect enforcement

Goal: make the limits real at the operating-system level and make bypass a checkable property.

Scope:

- Filesystem executor: an MCP server run by AgentShield that opens files with resolution confined to the workspace.
- Shell executor: runs parsed commands as argument vectors without a shell, inside a locked-down container.
- Upstream wrapper: run any third-party stdio MCP server in its own container with restricted mounts and network.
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

## Risks to the roadmap

| Risk | Effect | Mitigation |
|---|---|---|
| MCP changes faster than we track it | Proxy breaks or new features bypass policy | Default-deny unknown methods, conformance tests against reference servers on a schedule |
| Tier 1 limits disappoint early users | "It didn't stop a symlink" | State limits in the README and dashboard from day one |
| Approval UX fails with real clients | Phase 2 slips | Timebox the spike in Phase 0, keep deny-with-ticket as fallback |
| Profile maintenance outgrows the team | Most tools stay opaque | Community-contributed profiles with tests, linter that flags uncovered arguments |
| Sandbox work is larger than expected | Phase 3 slips | The upstream wrapper alone delivers much of the value and can ship first |
