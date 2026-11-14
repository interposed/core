# ACS crosswalk: what we already have vs what ACS asks for

Status: PLAN / inventory. Drafted 2026-11-13. This is P0 of `docs/CORE-COMBO-PLAN.md`.

> Update, later the same day: the Instrument baseline's first slice is BUILT and proven.
> The hook wire row ([N] below) is now acs-go (`../acs-go`) + `guardian/` in this repo:
> toolCallRequest evaluated through the composed decision core, fail-closed, aauth
> identity verified on the transport, Claude Code host shim, and the two-layer demo run
> live on kernels 6.12 and 7.0. The `modify`/`defer` rows, envelope signature
> verification, and the Trace/Inspect/Provenance profiles remain open as written.

Purpose: before building any ACS code, map the OWASP Agent Control Standard (ACS v0.1.x)
pillars and conformance profiles onto what the interposed stack has already built, so we
claim conformance for what exists, re-express (rename) what is a naming exercise, and
scope only the genuine gaps.

## Verification legend (ground rule: never state a capability from a plan)

- **[V]** Verified in code this session, in the repo named.
- **[R]** Reported built in stack memory; cite the repo and verify before claiming it.
- **[D]** Drafted or a direction only; not built.
- **[N]** New ACS-specific work; nothing maps to it yet.

On-disk reality after the rename: engine at `/sec/engine` (module
`github.com/interposed/engine`, renamed 2026-11-14), combo at `/sec/core` (module
`github.com/interposed/interposed`, branded "core"), which now imports the engine.

## Headline

ACS is three pillars (Instrument, Trace, Inspect) with Instrument as the mandatory
baseline (ACS-Core) and Trace / Inspect / Provenance / crypto-signatures / strengthened
audit as declared conformance profiles. The net of the crosswalk below:

- **Trace** is largely a conformance-and-rename exercise over audit work that already
  exists (OCSF sink, OTLP shipping, signed lifecycle, hash chain). Lowest new build.
- **Identity, ASK/consent, deterministic policy, fail-closed** we already have and in
  stronger form than the ACS reference implementation (which admits it is unauthenticated
  and fail-open). These become our pitch, not our gap.
- **Instrument wire (acs-go), modify disposition, Inspect/AgBOM, Provenance, full
  Intent/IBAC session state** are the genuine new build.
- The **kernel BPF-LSM fail-closed floor** is something ACS has no equivalent for at all.
  It is not a row we fill; it is the thing we exceed the standard with.

## Pillar 1 - Instrument (ACS-Core, mandatory)

| ACS requirement | interposed asset | State | Gap / work |
|---|---|---|---|
| Hook wire (JSON-RPC envelope, 19 hook methods, handshake + profile declaration) | none; decisions happen at the kernel + seam today, not over an ACS wire | [N] | Build acs-go Guardian server + envelope codec against published v0.1.x schemas |
| Disposition `allow` | policy `allow` primitive, enforcer | [V] enforcer/policy | maps directly |
| Disposition `deny` | policy `deny` primitive, enforcer | [V] enforcer/policy | maps directly |
| Disposition `observe` / `allow + audit` | policy `observe` primitive | [V] enforcer/policy | ACS has no `observe`; it is our `allow` with a Trace event |
| Disposition `ask` | `ApprovalGate` seam, human-gate coregate | [V] enforcer/seam, core/stack.go | ASK flow exists; bind it to the hook's ask disposition |
| Disposition `defer` | pre-authorized TTL approvals / staged writes | [R] core-egress-layer-build | verify the preauth path, map "decide later under a standing grant" |
| Disposition `modify` (SHOULD) | nothing rewrites arguments today | [N] | new: policy-driven argument rewrite; substitute `deny` where a host cannot apply |
| Guardian deterministic layer (OPA/Rego, Cedar), runs first | our YAML policy engine, allow/deny/observe | [V] enforcer/policy | same role, different policy language; decide whether to also speak Rego/Cedar |
| Guardian agent/LLM layer (optional, on delegation) | escalate-to-decision-maker / orchestrator brain | [R]/[D] orchestrator-brain, allow-deny-escalate | optional in ACS; we already intend delegation |
| Authenticated envelope (HMAC-SHA256 baseline; their issue #70) | aauth-go signature + `Subject.SignedToken` / `Principal.Verified` | [V] core/adapters, enforcer/seam | bind aauth signature to the envelope; this closes their open gap by default |
| Failure posture fail-closed (their default is fail-open, issues #32/#37) | `AutoDeny` default gate; enforcer fail-closed by construction | [V] enforcer/compose, seam/defaults | our only setting; their opt-in. Differentiator, not gap |

## Pillar 2 - Trace (conformance profile)

| ACS requirement | interposed asset | State | Gap / work |
|---|---|---|---|
| OCSF security events | `defaults.NewOCSFSink`, OCSF audit sink | [V] enforcer/seam/defaults, core/stack.go | re-express records to ACS OCSF mapping |
| OpenTelemetry spans per hook | OTLP audit sinks | [R] interpose/pkg/config (audit_sinks_otlp seen) | verify; emit ACS-shaped spans |
| Verdict recorded as a span event on the parent step span | audit event model (actor + events) | [R] audit-initiative-actor-and-events | restructure so decision + gated action share a parent span |
| Session lifecycle (session / turn / step, append-only ContextEntry) | signed session start/paused/end, SessionCatalog | [R] session-audit-attribution | map session model to ACS session/turn/step vocabulary |
| Strengthened audit chain (hash-chained, tamper-evident) | signed hash chain to SIEM; boot-seal gap noted | [R] audit-shipping-daemon-direct (boot-seal GAP) | close boot-seal; conform chain to ACS |
| SIEM delivery | collector tier split (solo relay / team direct) | [R] collector-tier-split | delivery exists; conformance only |

Trace is the cheapest pillar: most of it is built and the work is schema conformance.

## Pillar 3 - Inspect (AgBOM, conformance profile)

| ACS requirement | interposed asset | State | Gap / work |
|---|---|---|---|
| AgBOM document (CycloneDX / SPDX / SWID extension) | supply-chain enforcement artifact (pin trusted Go/npm + build-time behaviour) | [D] supply-chain-enforcement-artifact (drafted) | build the CycloneDX/SPDX emitter |
| Declared components: tools | named signed profiles (what a run may do) | [V] enforcer/profiles, enforcer/policy/profiles_test.go | derive tool inventory from the profile |
| Declared components: MCP servers / A2A peers | interpose-mcp server exists; MCP tools live this session | [R] interpose-mcp | inventory connected MCP/A2A at runtime |
| Declared components: memory stores | sealed agent memory (AEAD + rqlite) | [R]/[V] interpose/pkg/memory (rqlite seen) | list memory stores as AgBOM components |
| Declared components: models / knowledge sources | models/harness/inference registry | [R] models-harness-inference-rework | inventory model + knowledge sources |
| Dynamic mutation reporting (updates as agent gains tools) | none that emits AgBOM deltas | [N] | new: emit component-mutation events |

Inspect is the strongest greenfield; the inputs exist but the AgBOM emitter is new.

## Identity (upstream of authorization; ACS leaves the scheme pluggable)

| ACS requirement | interposed asset | State | Gap / work |
|---|---|---|---|
| Pluggable identity descriptor with type discriminator | `IdentityResolver` seam, `Principal` | [V] enforcer/seam | make the resolver flavour-adaptable (aauth or ACS descriptor) |
| Verified-credential "stronger rung" for high-impact actions | aauth-go resolver; `Principal.Verified` only on checked signature | [V] core/adapters, enforcer/seam | advertise aauth at handshake; gate high-impact on `Verified` |
| Three distinct identities (governed agent / deciding Guardian / policy author) | actor attribution; signed roster carries policy author | [R] audit actor, roster-resign | keep the three unconflated in the audit record |
| Delegation chain (5-10 hops) | aauth parent-agent claim | [R] aauth-go-integration, aarm-interop | aauth is a reference answer to their open Identity workstream |
| ACS descriptor types (posix_uid, oauth_subject, cert_subject) | not emitted today | [N] | thin adapter for deployments without aauth |

## Intent / IBAC (part of ACS-Core's security claim)

| ACS requirement | interposed asset | State | Gap / work |
|---|---|---|---|
| ASK flow: approver action grows `Intent.parsed` | human-gate consent ceremony | [V] core/stack.go (coregate) | the hardware gate is the ASK PEP |
| Approver surface | unified approvals inbox | [R] approvals-and-consolidated-policy | wire inbox to the ASK disposition |
| `SessionContext` held only on the Guardian | session catalog / per-session state | [R] session-ux-resume | hold ACS SessionContext Guardian-side |
| `Intent.parsed` immutable to runtime LLM and untrusted data | intent plane / policy bedrock | [D] intent-plane-direction | new: the immutable parsed-intent store + scope_mode |

## Provenance (conformance profile; load-bearing for AARM)

| ACS requirement | interposed asset | State | Gap / work |
|---|---|---|---|
| Field-level `Provenance` (provenance_id, origin, source_id, derived_from) | ed25519 provenance signing | [V] enforcer/policy/sign.go | different granularity; new field-level object |
| Populated by deterministic code at channel boundaries, never the LLM | kernel egress / file-write gates are the source of truth, not the agent | [R] core-egress-layer-build, ws2-dns-egress | same trust discipline; emit provenance at those boundaries |
| AARM-style enforcement | AARM interop thread | [R] aarm-night-aauth-interop | pair the Provenance profile with the AARM work |

## What we exceed the standard with (no ACS row)

| interposed asset | State | Why it matters |
|---|---|---|
| Kernel BPF-LSM fail-closed syscall floor beneath the cooperative hooks | [V] enforcer (bpf/loader/runner/compose) | ACS hooks only see what the agent reports; the kernel gate catches what it does regardless. ACS and AOS both ask for exactly this "hard control" and their reference stack has none |
| Resource limits (rlimit + cgroup v2, OOM-killing memory ceiling, CLONE_NEWCGROUP escape block) | [V] enforcer/runner (built this session) | runtime containment ACS does not specify |

## Net assessment

- **Conformance-rename (cheap, mostly built):** Trace pillar, OCSF/OTLP, session
  lifecycle, SIEM delivery, the deterministic policy layer, fail-closed posture, ASK flow,
  aauth identity, `Principal.Verified` rung.
- **Genuine new build:** acs-go hook wire + handshake, `modify` disposition, AgBOM emitter
  and dynamic mutation events, field-level Provenance, immutable `Intent.parsed` store,
  ACS descriptor-type adapter.
- **Verify-before-claiming:** every [R] row (the platform items) against its named repo.
  Do this before any conformance statement leaves the building.
- **Lead with the floor:** the one thing not on any ACS row - the kernel enforcer - is the
  headline, because it is the hard control the standard asks for and its own reference
  implementation admits it lacks.

## Immediate next step

Turn every [R] into [V] or [D] by checking the named repo, then scope P1 (acs-go
Guardian, ACS-Core + authenticated wire + fail-closed) against the confirmed gaps only.
