# Hard Problems

The five design problems most likely to make AgentShield fail quietly, meaning it appears to work while not protecting anything.

## Assumptions

1. **The attacker controls content the agent reads** and through it can steer which tools the agent calls and with what arguments.
2. **The attacker knows our source code and default policies.** The project is open source.
3. **The attacker does not control the gateway host.**
4. **The model is not our ally.** We assume an injected agent tries its best to evade policy.
5. **Operators will pick convenience under pressure.** A control that produces constant prompts will be turned off.

## Summary

| Problem | Core difficulty | Approach in one line | Residual risk |
|---|---|---|---|
| Command analysis | The shell is a programming language | Parse, allowlist a small analyzable subset, escalate the rest, execute without a shell | Allowed programs that can run other programs |
| Sandbox escapes | The gateway cannot confine what it does not execute | Own the execution: executors and wrapped upstreams in containers | Kernel and runtime exploits, misdeclared mounts |
| Deterministic replay | Decisions depend on state, time and detectors | Pure engine, all inputs recorded in the decision | Counterfactual divergence, lost raw payloads |
| Injection detection | No detector is reliable against an adaptive attacker | Signals only, plus deterministic session taint | Over-tainting, exfiltration over allowed channels |
| Gateway bypass | Non-bypassability is a deployment property | Credential brokering, network isolation, a verifier | Agents with native capabilities |

---

## 1. Command analysis

### Why it is hard

- A blocklist cannot work. `rm -rf /` can be written as `r''m`, `$(echo cm0= | base64 -d)`, `find / -delete`, `perl -e`, or a script written in one call and run in the next.
- Harmless-looking programs run other programs: `find -exec`, `xargs`, `git -c core.sshCommand=...`, `tar --checkpoint-action`, `awk` with `system()`, `npm test`, `make`, any interpreter.
- **Parser differential.** If the gateway parses the string one way and the real shell another, the attacker lives in the difference. The gateway does not even know which shell the upstream uses.
- Behaviour depends on environment variables, working directory, aliases and files the gateway cannot see.

### Approach

1. **Parse with a real grammar** into a syntax tree. Candidates are tree-sitter-bash and bashlex. The choice is made in Phase 2 using the differential test below.
2. **Define an analyzable subset:** lists and pipelines of simple commands whose words are literals. Outside the subset: command and process substitution, variable expansion in command position, `eval`, `source`, functions, here-documents into interpreters, backgrounding, anything the parser rejects. These become `analyzable: false`.
3. **Emit accesses, not a verdict.** Each simple command is a `command.exec` access. Each redirect is a `file.read` or `file.write` access. The normal policy algorithm then applies: allow must cover all of them.
4. **Allowlist programs and flags.** Policies name permitted programs, subcommands and flags. The linter forbids allowing unanalyzable commands.
5. **Program models** for a small maintained set (git, ls, cat, grep, find and similar) that mark which flags lead to execution or writes. A program without a model is matched only by exact allowlisted flags.
6. **Remove the differential by owning execution.** The Phase 3 shell executor receives the parsed argument vectors and runs them directly, with no shell. What was analyzed is exactly what runs. For third-party shell tools this guarantee is unavailable, and the default starter policy escalates them.
7. **Treat analysis as intent and the sandbox as the boundary.** Analysis reduces prompts and catches obvious abuse. Containment (problem 2) is what holds when analysis is wrong.

### Verification

A differential test runs each corpus command in an instrumented container, records what processes bash actually starts, and compares with the normalizer's prediction. Any mismatch on a command classified analyzable is a release blocker.

### Open questions

- **Decided: Windows shells are opaque.** PowerShell and `cmd.exe` have different grammars, the project has no differential test against them, and a parser that is wrong in a security-relevant way is worse than none. In v1 both are always `analyzable: false`, so they can be escalated or denied and never allowlisted. A profile that does not declare its shell gets the same treatment. Revisit only with a real parser and a differential suite per shell.
- How many program models can the project maintain? Proposal: at most 30, with tests, and everything else by exact flags.
- **Decided: interpreters are never allowlisted, and need approval or a sandbox.** This answers the two-step attack (write `build.sh`, then run an allowed `bash build.sh`). `python`, `node`, `ruby`, `perl`, `php`, `bash` and `sh` cannot be made safe by flag lists, because the code they run comes from a file the agent wrote earlier. A rule may `require_approval` for them. From Phase 3 they can be allowed inside the shell executor's sandbox. Until command analysis exists (Phase 2), an interpreter is reachable only through a granted opaque shell tool, which the linter warns about (see the gateway bypass questions). The cost is real: every interpreter run in an unsandboxed deployment is an approval prompt. Whether users accept that is for the usability work to measure.
- **Follows from the decision above:** commands such as `npm test` and `make` execute project-defined code and are treated as the same class, a project-code runner. Approval is the answer before Phase 3, as `sh.tests` in [policy-language.md](policy-language.md#shell-commands) does.

---

## 2. Sandbox escapes

### Why it is hard

- **The gateway is not in the execution path.** It sees `{"path": "notes/link"}`, not that `link` points to `/etc/shadow` on the upstream's disk.
- Path checks race against the filesystem (check, then swap, then open).
- The workspace itself is a persistence vector. Writing `.git/hooks/pre-commit`, a CI workflow, `package.json` scripts, the agent's own MCP configuration, or AgentShield's policy files turns a permitted write into later execution with someone else's privileges.
- Containers share the host kernel. A container is hardening, not a hard boundary.
- Sensitive material leaks into sandboxes through mounts, environment variables, the Docker socket and cloud metadata endpoints.

### Approach

1. **State the Tier 1 limit.** Lexical path policy at the gateway stops honest mistakes and naive attacks. It is not a sandbox, and the documentation says so.
2. **Filesystem executor (Phase 3).** An MCP server AgentShield runs. It opens paths with kernel-enforced confinement beneath the workspace root (`openat2` with `RESOLVE_BENEATH` on Linux) so symlinks and `..` cannot leave, and the check and the open are one operation.
3. **Shell executor.** A container per session: non-root user, user namespace, read-only root filesystem, all capabilities dropped, default seccomp profile, no Docker socket, only the workspace mounted, no network or network only through the egress proxy, CPU, memory and process limits.
4. **Upstream wrapper.** `agentshield` can run any third-party stdio MCP server inside such a container. This gives most servers a real boundary without rewriting them and can ship before the executors. The MVP already keeps stdio upstreams out of the gateway's trust domain (a separate service or OS user and a scrubbed environment). The wrapper adds the hardening: dropped capabilities, seccomp, a read-only root, restricted mounts and network.
5. **Protected paths.** Starter policies deny writes to hooks, CI configuration, agent configuration and policy directories even inside the workspace.
6. **Egress proxy.** Network rules are enforced on the real connection: resolved address, every redirect hop, TLS server name.

### Open questions

- Is a stronger tier (gVisor, Firecracker or similar) needed by default, or as an option? It costs startup time and complicates Windows and macOS use.
- On Docker Desktop the sandbox runs inside a VM. Bind-mount semantics and performance differ. What do we guarantee there?
- Workspace content that executes later outside the sandbox (a developer runs the modified build script) is beyond any sandbox. Should the dashboard highlight writes to executable or configuration files as a review queue?
- Hard links and bind mounts inside the workspace that point outside it: detect at session start, or forbid by constructing the workspace ourselves?

---

## 3. Deterministic replay

### Why it is hard

- Decisions depend on things that are not in the request: session taint, rate counters, time, tool manifest, detector output, human approvals.
- Normalizers and the engine change between versions. Replaying an old event with a new parser may give new facts.
- Stored events are redacted. A secret detector re-run on redacted text finds nothing.
- Replay is counterfactual. If the new policy denies call 5, the real agent would not have made calls 6 to 40 as recorded.

### Approach

1. **Pure engine.** `decide(bundle, accesses, context, signals)` reads nothing else. An import-rule check in CI keeps I/O, clocks and randomness out of the engine package.
2. **Record all inputs** in the decision: accesses with facts, context (time, taint, counters, manifest digest), signals, engine and normalizer versions, bundle digest.
3. **Two kinds of replay, named separately.**
   - *Verification replay:* same bundle, same engine version, recorded inputs. The result must be identical. This is a CI invariant and a drift detector.
   - *What-if replay:* a new bundle against recorded inputs. The result is a diff.
4. **Two fidelity levels.**
   - *Facts replay* re-evaluates rules over recorded facts and signals. Always available. It cannot show the effect of a changed normalizer or detector.
   - *Full replay* re-runs normalizers and detectors over raw payloads. Available only where raw payloads were retained.
5. **Derived state is recomputed, not copied.** Under a new policy, taint and counters would have evolved differently. What-if replay recomputes them from the replayed stream. The recorded values are used only for verification replay.
6. **Honest divergence reporting.** For each session the report gives the first changed decision. Later differences are labelled conditional, because the recorded calls might never have happened.
7. **Approvals.** A new `require_approval` in what-if replay is reported as "would escalate". Replay never invents a human answer.
8. **Schema evolution.** Old events are upgraded on read by versioned converters. Stored events are never rewritten, which would break their hashes.

### Open questions

- Raw payload retention: default off protects privacy and removes full replay. Is an encrypted store with a short retention window an acceptable default?
- Must old engine versions stay runnable to verify old sessions? Proposal: verification replay is guaranteed only within a major version, and release notes list any decision-changing fix.
- How should the diff rank changes? "Newly allowed" matters more than "newly denied" for security review, and the opposite for rollout safety.
- Can replay results be trusted as a rollout gate when divergence makes most of a session conditional? Shadow evaluation on live traffic may be the stronger signal.

---

## 4. Injection detection limits

### Why it is hard

- Instructions and data share one channel in a language model. There is no syntactic marker to detect.
- Classifiers are evaluated on known attacks and beaten by new ones. Published detectors are routinely bypassed by adaptive attackers.
- The gateway sees tool results but not the model's context, so it cannot know whether a result influenced a later call.
- A model-based judge reads attacker text and is itself injectable.
- False positives on ordinary text (documentation about prompts, security articles, this file) erode trust quickly.

### Approach

1. **Detection is a signal, never a gate that opens anything.** A clean result grants nothing. A finding can raise risk, taint the session, or trigger approval. A tested invariant: deleting all detectors never turns a deny into an allow.
2. **Deterministic taint is the main defence.** Tool profiles mark results as untrusted (web fetches, email, issue trackers, shared documents). Once a session has ingested untrusted content, policies can require approval for tools labelled `exfil_capable` or for access to sensitive data. This expresses the well-known dangerous combination of private data, untrusted content and an outbound channel, without needing to recognise the attack text.
3. **Tool definitions are an injection vector too.** In the MVP the gateway records each upstream's manifest (`manifest.observed`, with a diff) and denies calls to tools missing from it. A changed description is recorded and not blocked. From Phase 2 manifests are pinned by digest, and a changed description blocks the tool and shows a diff (`manifest.changed`).
4. **Results are never instructions to the gateway.** No gateway behaviour is driven by parsing free text in tool output.
5. **Start with cheap heuristics, measure, then decide on models.** Any classifier runs locally by default. Sending tool payloads to a third-party service is opt-in.
6. **Publish the numbers.** Precision and recall per release, on the corpus and a held-out set, including the benign set.

### What we will not claim

"Prompt injection protection." The claim is: injected instructions cannot make the agent exceed its policy, and sessions exposed to untrusted content are restricted further.

### Open questions

- Session-wide taint is coarse. Options are time-based decay, an explicit human "clear taint" action, or separate sub-sessions per task. Each weakens the guarantee in a different way.
- Exfiltration through an allowed channel (a permitted API whose request body carries the data) is not stopped by taint unless that tool is labelled. Who maintains labels for third-party tools?
- Should the gateway mark untrusted results for the model (delimiters, warnings)? It may help and it changes tool output, which breaks proxy transparency and replay comparison.
- Is an LLM judge ever worth its latency, cost and injectability, even as a signal?

---

## 5. Gateway bypass

### Why it is hard

The brief says the gateway must not be bypassable. No proxy can promise that alone. The bypass classes:

| Class | Example |
|---|---|
| Native capabilities | The agent runtime has its own shell, file or web tools that never touch MCP |
| Direct reachability | The agent can connect to the upstream MCP server, or holds its API key in an environment variable |
| Capability laundering | An allowed shell or code-execution tool is used to make arbitrary network calls or edit files freely |
| Self-modification | An allowed write changes the agent's MCP configuration or AgentShield's policy files |
| Control-plane access | The agent reaches the admin API and approves its own request or uploads a policy |
| Operator deception | Tool-supplied text renders in the dashboard as markup, or an approval prompt is crafted to look harmless (homoglyphs, bidirectional text, a long argument with the payload out of view) |
| Parser differential | Duplicate JSON keys or unusual encodings are read one way by the gateway and another by the upstream |
| Unpoliced protocol features | MCP resources, prompts, sampling or elicitation carry what `tools/call` would not |
| Fail-open paths | An exception, timeout or oversized message skips evaluation |
| Identity confusion | One agent uses another's token or session |

### Approach

1. **Credential brokering.** Upstream credentials exist only in the gateway or, for a stdio server that needs one in its own environment, in that one upstream. They are never in the agent zone. The agent holds one token, valid only at the gateway. In the other direction, upstreams never receive the gateway's secrets (environment, database credentials, HMAC and signing keys), see [architecture.md](architecture.md#upstream-isolation).
2. **Network isolation as the reference deployment.** The agent container can reach the gateway's data-plane port and nothing else. Upstreams accept connections only from the gateway.
3. **Separate planes.** The control plane is a different process and listener, with different authentication, unreachable from the agent network. Agent tokens are rejected there by construction, not by a permission check.
4. **`agentshield doctor`.** Run from inside the agent's environment, it attempts each bypass class that can be probed (open a socket to upstreams, to the control plane, to the internet; read known credential locations; list native tools if the runtime exposes them) and reports what succeeded.
5. **Canonical forwarding.** The gateway rejects ambiguous JSON and forwards its own canonical serialization.
6. **Default deny for the protocol.** Only listed MCP methods pass. New specification features are denied until given a policy.
7. **Dashboard as an attack surface.** All event-derived strings are rendered as text under a strict content security policy. Approval screens show normalized facts first, reveal invisible and bidirectional characters, and never truncate the part that policy matched.
8. **Single exit for errors.** One code path converts any failure into a recorded deny. Fault-injection tests exercise it.
9. **Protected paths.** Starter policies deny writes to agent and AgentShield configuration.
10. **Say which mode you are in.** Three deployment modes are documented and shown on the dashboard:

| Mode | Example | Guarantee |
|---|---|---|
| Advisory | A desktop agent with native tools, AgentShield added as one MCP server | Visibility and policy for proxied tools only. Bypass is trivial |
| Enforced MCP | The agent has no native tools and no upstream credentials | Policy on all tool use, subject to Tier 1 limits |
| Contained | Enforced MCP plus network isolation plus executors | The reference deployment. Bypass requires an exploit |

### Open questions

- Can `doctor` meaningfully inspect closed agent runtimes, or only test the network and filesystem around them?
- **Decided: the linter warns in the MVP and errors under `--strict`.** Capability laundering through an allowed opaque tool is a policy mistake that tooling can flag but not prove. A hard refusal would block a first bundle from loading at all. The warning fires for a grant of a tool whose profile carries the `code_exec` label when no `require_approval` rule covers it, and, once command analysis exists, for an allow rule on an interpreter or project-code runner. `--strict` turns every warning into an error, and production bundles are expected to run with it in CI. An opaque tool nobody labelled `code_exec` is invisible to the check, so the label belongs to the profile review.
- Multi-agent systems: when agent A asks agent B to act, whose policy applies? No identity delegation model exists yet.
- Should agent tokens be bound to a network identity or client certificate to make theft less useful?
- How does approval avoid becoming a rubber stamp? Rate of approvals per approver and time-to-approve could be shown, and neither prevents fatigue.
