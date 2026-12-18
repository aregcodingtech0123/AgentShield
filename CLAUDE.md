# AgentShield

Open-source (Apache 2.0) security gateway between AI agents and their tools. It is an MCP proxy: agents connect only to AgentShield, which evaluates every tool call against policy, records a reasoned decision, and forwards or blocks the call.

## Status and source of truth
- The design lives in docs/ (architecture, decision-model, policy-language, hard-problems, roadmap, repo-structure). Those documents define behavior and repo layout.
- Work one roadmap phase at a time. Do not build features from later phases.
- If code and docs disagree, or a doc is ambiguous or wrong, stop and tell the user. Do not silently pick an answer. If a doc must change, change it in the same commit and say so.

## Design rules (never violate; each one needs a test or a lint)
1. Default deny, fail closed. Any error (unknown method, no grant, normalization failure, engine exception, event store unavailable) becomes a recorded deny with a specific reason_code.
2. The policy engine is a pure function: decide(bundle, accesses, context, signals). No I/O, clock, randomness or network inside it. Every input it used is recorded in the decision.
3. Evaluation is order-independent: deny beats require_approval beats allow. Adding a deny rule can never turn a deny into an allow.
4. An allow must cover every access of a call. One denied access denies the call.
5. Detectors only produce signals. A clean scan grants nothing, and removing all detectors never turns a deny into an allow. The risk score is derived from rule severities and is never an input to a decision.
6. Rate limits (limits:) never grant anything.
7. Record before forward: the decision event is durably written before the upstream sees the call. Events are immutable, append-only and hash-chained. Never update or delete an event.
8. Forward the canonical re-serialized arguments that were evaluated, never the original bytes.
9. Secrets are scrubbed before an event is hashed or stored. Never log tokens, keys, raw arguments or raw results.
10. Policy regexes are RE2 only, never Python's re. Never build commands with shell=True, and never use eval or exec on tool input.
11. Agent tokens and admin tokens are different, and each is rejected by the other side by construction. The control plane is a separate listener and is never reachable from the agent network.
12. Upstream MCP servers never inherit the gateway's environment, database credentials or keys.
13. Redis is never authoritative. Postgres is the source of truth.

## Security coding rules
- Parameterized SQL only. Compare tokens in constant time. Store tokens hashed.
- The dashboard renders every event-derived string as plain text under a strict content security policy.
- Add a dependency only with a stated reason, and pin its version.

## Testing rules
- Invariants are tested explicitly, with property tests where they fit.
- Expected values in fixtures (canonical paths, normalized IPs, hashes) come from an independent script or from hand verification, never from the code under test.
- Every deny path has a test that asserts its reason_code.
- Keep an attack corpus and a benign corpus. Report precision and recall honestly.

## Working rules
- Small commits with conventional messages (feat:, fix:, docs:, test:, chore:). Do not push unless asked.
- Run lint, type check and tests before saying a task is done. Report failures and gaps plainly.
- Ask before adding scope, changing a public schema, or doing anything destructive.
- Reply to the user in Turkish. Write code, comments, docs and commit messages in English.

## Environment
- The developer works on Windows (PowerShell) with Docker Desktop. The runtime target is Linux containers. The project path contains spaces, so quote paths.
- Use LF line endings everywhere. Keep scripts portable, or provide both bash and PowerShell versions.

## Commands
(Phase 0 fills this in: install, lint, type check, test, run.)
