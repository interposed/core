# The new core: enforcer + aauth + humangate + ACS

Status: PLAN (nothing in this document is built yet unless it says "BUILT"). Drafted 2026-11-13.

This is a positioning-and-architecture plan, not a capability claim. Where it says a
thing exists today, that is verifiable in this repo or a sibling; everything else is
proposed work.

## 1. Two tracks, one engine

There are two products here, and they must not be collapsed into one.

**Track A - the enforcer, standalone and importable.** The BPF-LSM engine stays a
clean, dependency-light Go package that anyone can `go get` and build different things
on, with no obligation to pull in identity, consent, or any standard. This already
exists as a contract: `compose.Core(...)` is documented in code as "the standalone open
enforcer", the `enforcer` package depends only on the four `seam` interfaces, and
`seam.Core` (the tier) wires the engine with a policy source and an audit sink and
nothing else. Track A is its own pursuit: we keep it buildable in isolation, and we may
later split it to its own module path so an external consumer never transitively
compiles aauth, humangate, or ACS code they did not ask for.

**Track B - the core, which is the combo.** The open-source "core" we put a name and a
legend on is the enforcer composed with agent identity (aauth), human consent
(humangate), and now the OWASP Agent Control Standard (ACS) as the cooperative control
and observability surface. This is what shows people how the three fit together. It is
not "all platform shenanigans"; it is the integration itself.

The engine is shared. Track B is Track A plus wiring, never a fork of it.

### 1.1 Naming - resolved, and done on disk

Decided 2026-11-13. The combo is **core**; the engine is **enforcer**. The owner has
already performed the directory rename:

- `/sec/engine` = the engine (Track A), module `github.com/interposed/engine`
  (renamed from `enforcer`/`interposed/core` 2026-11-14; D5 resolved - the lib
  enforces, guards, and observes, so it is not named after one posture).
- `/sec/core` = the combo (Track B), module `github.com/interposed/core`, package
  `interposed`, branded "core". Its `stack.go` already composes `compose.Core(enforcer,
  file policy, OCSF sink, aauth identity, human gate)`. The combo **imports** the engine
  (`replace github.com/interposed/engine => ../engine`).

So "core = the combo" and "engine = the engine" is settled. Everything still runs as
the `interposed` binary, so the CLI did not churn. The one residual is the engine's
module path (D5): the dir is `enforcer` but the Go module is still named `core`, which we
can rename later; it does not block anything today.

Note on the `compose` tiers: inside the engine, `compose.TierCore` still means "enforcer
alone". That tier label now clashes with the product name "core" (which is the combo).
Rename the tier label `core` -> `enforcer` in `compose` so the vocabulary is consistent
end to end. Low-risk, engine-local.

## 2. What ACS actually is (grounded, including its gaps)

ACS (Agent Control Standard) is an OWASP GenAI Security Project standard, Apache-2.0 for
code and CC-BY-SA-4.0 for docs, currently at v0.1.x and moving. Sources:
agentcontrolstandard.org, github.com/GenAI-Security-Project/agent-control-standard, and
the sibling Agent Observability Standard at aos.owasp.org. Read before trusting this
summary; the spec is changing under us.

**It is a wire specification.** An Observed Agent sends a hook over an authenticated
JSON-RPC channel before it acts; a separate Guardian Agent returns a disposition, with
an audit trail that reconstructs after the fact. Three co-equal pillars:

- **Instrument** - real-time control hooks at every decision point (input, output, tool
  call, tool selection, plan-to-execution transition, memory store, code execution,
  sub-agent invocation). The Guardian returns one of five dispositions:
  **allow, deny, modify, ask, defer** (`modify` is SHOULD-support; a Guardian may
  substitute `deny`, or `allow` plus an audit event, for clients that cannot apply it).
  The v0.1 spec names 19 hook methods.
- **Trace** - every hook is recordable as an OpenTelemetry span and an OCSF event; the
  verdict is a span event on the parent step span, so the decision and the action it
  gates share a parent.
- **Inspect** - a dynamic Agent Bill of Materials (AgBOM) extending CycloneDX/SPDX/SWID:
  the agent declares its models, MCP servers, A2A peers, tools, knowledge sources, and
  memory stores, and reports mutations in real time.

**ACS-Core** is the Instrument baseline. Trace, Inspect, field-level **Provenance**,
cryptographic signatures, and strengthened audit chains are **conformance profiles**
declared in the handshake. A deterministic-only Guardian (OPA/Rego or Cedar, no LLM
layer) is fully conformant.

**The Guardian has two internal layers:** a deterministic policy layer (always runs
first) and an optional agent/LLM layer (invoked only when the deterministic chain
delegates).

**Identity is deliberately a slot, not a scheme.** ACS "invents no identity format."
Descriptors carry a type discriminator (`posix_uid`, `oauth_subject`, `cert_subject`,
...) and ACS stays agnostic to the rest; no auth mechanism is mandated, and the
deployment declares the one it uses at handshake. The spec states the lever we care
about directly: "an asserted identity is weaker than one bound by a verified credential,
so policy gating high-impact actions should require the stronger rung." Its Identity
workstream explicitly tracks the hard runtime problems as open (five-to-ten-hop
delegation chains, intent surviving mid-task reframing).

**Intent / IBAC.** The Guardian holds per-session `SessionContext` including an
`Intent` (raw, parsed, parser_provenance, scope_mode). Once established, `Intent.parsed`
is immutable to the runtime LLM and to untrusted data, and grows only through approver
action via the **ASK** flow. That ASK flow is the pivot of ACS's security claim.

**Where the reference implementation honestly admits it stops** (this is the
opportunity, so quote it back accurately, do not overclaim conformance for them or us):

- The reference Guardian's wire is **not authenticated**. ACS-Core requires a baseline
  HMAC-SHA256 signature on every envelope; the reference implements none (their issue
  #70). Anything that can reach the port can read and cause decisions.
- The default **failure posture is fail-open** ("proceed"); a Guardian that crashes or
  is unreachable stops governing silently unless `ACS_ON_DECISION_FAILURE=deny` is set
  (their issues #32, #37).
- Only **2 of the 19 hooks** are evaluated live (`steps/toolCallRequest`,
  `steps/toolCallResult`).
- It is TypeScript/bun, running Microsoft's Agent Governance Toolkit behind the wire,
  with host shims for Claude Code and OpenCode.

## 3. Why this is a gift, not a detour

ACS and its sibling AOS spend their entire pitch asking for "hard controls, not soft
guardrails," runtime intervention, fail-closed behavior, authenticated identity on the
wire, and a kernel-grade enforcement floor - and then admit their reference stack is a
cooperative, fail-open, unauthenticated hook layer. We have already built the half they
are missing, at the layer they cannot reach from userspace:

| ACS asks for | We already have (repo / sibling) |
|---|---|
| Authenticated wire identity, "stronger rung" for high-impact | aauth-go (verified agent credential, parent-agent chain); `seam.Subject.SignedToken` + `Principal.Verified` already carry it |
| The ASK flow / human approver growing Intent | humangate (nono-biogate, shipped v0.1.0) as the `seam.ApprovalGate` |
| Fail-closed enforcement | the enforcer is fail-closed by construction; `AutoDeny` is the default gate |
| A floor that holds even when the agent does not cooperate | kernel BPF-LSM syscall gating - ACS hooks only see what the agent chooses to report |
| Trace (OTel spans + OCSF events) | OCSF audit sink today; OTLP -> SIEM shipping in the platform audit work |
| Inspect (AgBOM) | supply-chain enforcement artifact + signed named profiles (partial) |
| Field-level Provenance (load-bearing for AARM) | our egress/file-write data-flow work; AARM interop is already a tracked thread |

The honest framing: **ACS is the cooperative, portable, application-layer control plane;
the interposed enforcer is the non-cooperative, kernel-layer enforcement floor beneath
it.** A cooperative hook tells the Guardian what the agent admits it is about to do; the
kernel gate catches what the agent does regardless. Defense in depth, two layers, one
decision core. That sentence is the legend.

## 4. The integration architecture

The decisive insight from reading the code: the combo already exists as a
`compose.Composition` over a shared decision core (policy source, audit sink, identity
resolver, approval gate). ACS does not replace any of that. **ACS is a new front door
onto the same Composition** - a second way decisions arrive and leave, parallel to the
kernel enforcer path.

```
                 Observed Agent (coding agent, pi, sub-agent, CUA)
                        |  ACS hook over authenticated JSON-RPC
                        v
     +------------------------------------------------------+
     |  acs-go Guardian  (NEW: Go implementation of the ACS  |
     |                    wire contract + handshake/profiles) |
     |    envelope auth  -> aauth signature (closes their #70) |
     |    identity       -> IdentityResolver (aauth = strong rung) |
     +-------------------------------+----------------------+
                                     |  maps hook -> decision request
                                     v
     +------------------------------------------------------+
     |   shared decision core (compose.Composition)          |
     |   deterministic policy  ->  allow / deny / modify      |
     |   route-to-ask          ->  humangate ApprovalGate     |
     |   route-to-defer        ->  preauth TTL / staged        |
     |   every decision        ->  AuditSink (OCSF/OTel)       |
     +-------------------------------+----------------------+
                                     ^
                                     |  same core, different front door
     +-------------------------------+----------------------+
     |   kernel enforcer (BPF-LSM)  - fail-closed syscall floor |
     |   catches what the cooperative hook layer never saw      |
     +------------------------------------------------------+
```

So acs-go is a Guardian server that speaks the ACS wire and routes each hook through the
same `compose.Composition` the kernel path uses. The two layers agree on identity (the
same `Principal`), on policy (the same source), and on audit (the same sink).

### 4.1 Disposition mapping

ACS's five dispositions map cleanly onto the primitives we already have (allow / deny /
escalate), plus two we should add explicitly:

- **allow** -> allow.
- **deny** -> deny.
- **modify** -> policy-driven argument rewrite (ACS's own "unbounded query -> bounded"
  example). SHOULD-support; where a host cannot apply a modify we substitute deny, per
  spec.
- **ask** -> the humangate consent ceremony. This is also, in ACS terms, the approver
  action that grows `Intent.parsed`. Our hardware gate becomes the ASK flow's PEP.
- **defer** -> our pre-authorized TTL approvals / staged-write path (already a tracked
  capability). Defer is "not now, decide later under a standing grant," which is exactly
  what preauth TTL expresses.

### 4.2 Identity: aauth and ACS as adaptable flavours

ACS wants a descriptor with a trust rung; aauth is a concrete, verified, delegation-aware
credential. These compose instead of competing. Proposal:

- The `IdentityResolver` seam already turns a `Subject` (kernel facts + optional signed
  token) into a `Principal`. Make the resolver **flavour-adaptable**: it accepts and
  emits either an **aauth** credential (the strong, verified rung, with the parent-agent
  chain) or a plain **ACS descriptor** (`posix_uid`, `oauth_subject`, `cert_subject`) for
  deployments that have not adopted aauth.
- On the ACS handshake we advertise aauth as our identity scheme; `Principal.Verified`
  is true only for a checked aauth signature, and policy gating high-impact actions
  requires `Verified` - which is precisely the "stronger rung" ACS tells deployments to
  demand.
- This gives us a clean story to the ACS maintainers: aauth is a reference answer to
  their open Identity workstream (the five-to-ten-hop delegation chain is aauth's
  parent-agent chain; verified-credential binding is aauth's signature).

### 4.3 Provenance (new work, but high-leverage)

Field-level Provenance is new for us. It is populated by deterministic framework code at
channel boundaries, never by the LLM - which is the same trust discipline our egress and
file-write gates already enforce (the kernel, not the agent, is the source of truth).
Provenance is load-bearing for AARM-style enforcement, and AARM interop is already a
thread we are pursuing. Adopting the ACS-Provenance profile lines our data-flow work up
with a standard and with the AARM conversation at once.

## 5. "Partial use of ACS": what we adopt, and when

We do not implement all 19 hooks or all three pillars at once. Partial, profile-by-
profile, is both ACS-conformant (profiles are declared at handshake) and the right
sequencing for us.

**Adopt first (maps onto what we already have):**
- ACS-Core Instrument baseline, but only the hooks we can enforce for real today: tool
  call request/result, code execution, and sub-agent invocation - the ones the enforcer
  and the combo already decide.
- The authenticated-wire requirement, satisfied by aauth from day one (their gap, our
  default).
- Fail-closed posture as our default (their opt-in, our only setting).

**Adopt next (crosswalk existing platform work):**
- Trace profile: our OCSF sink and OTLP->SIEM shipping re-expressed as ACS spans/events.
  Much of this is built; the work is conformance, not greenfield.
- Inspect / AgBOM: grow it out of supply-chain enforcement + signed profiles.

**Adopt deliberately later:**
- Provenance profile (new; pair with AARM).
- Intent/IBAC session state beyond what the humangate ASK flow already gives us.
- The remaining hooks, input/output filtering, A2A wrapping (ACS itself reserves A2A for
  v0.2).

This is where the owner's note lands - "lots of things we've done on platform side, we
could make use of this." A large part of ACS Trace and Inspect is a renaming-and-
conformance exercise over audit, signing, supply-chain, and profile work that already
exists. We should crosswalk the platform inventory against the ACS profiles before
building anything new, so we claim conformance for what we have and scope only the genuine
gaps (acs-go wire, Provenance, AgBOM dynamics).

## 6. acs-go

A new Go package (sibling, or `github.com/interposed/engine/acs`) implementing the ACS wire
contract: envelope encode/decode against the published v0.1.x schemas, the handshake with
profile declaration, the Guardian server loop, and host shims. It is deliberately a Go
peer to their TypeScript reference, which is a real contribution to the standard (they
have Python and TS, no Go Guardian), and it lets `interposed` speak ACS natively without
shelling out to bun.

acs-go does **not** contain policy, identity, or consent logic. It is the wire and the
mapping; it calls into the shared `compose.Composition`. That keeps the enforcer (Track A)
free of any ACS dependency, and keeps acs-go thin enough to track a moving spec.

## 7. What is open core vs platform

- **Open core (the combo):** enforcer, aauth identity resolver, humangate approval gate,
  acs-go Guardian with ACS-Core + fail-closed + authenticated wire, the OCSF/OTel audit
  sink, a basic AgBOM. The demo that shows all of it in one run.
- **Platform (the "shenanigans"):** signed roster policy source, SIEM integration at
  scale, org roles/grants/entitlements, fleet, durable cross-machine memory, multi-user
  hardware escalation, the control plane. The four seams stay the boundary; the platform
  swaps implementations behind them.

## 8. Phasing

- **P0 - name and crosswalk. DONE 2026-11-13.** D1 resolved (dirs renamed, combo imports
  engine, `compose` states renamed enforcer/core); crosswalk in `ACS-CROSSWALK.md`.
- **P1 - acs-go Guardian, ACS-Core. FIRST SLICE BUILT AND PROVEN 2026-11-13.**
  acs-go (standalone repo `../acs-go`, module `github.com/interposed/acs-go`): wire types
  grounded in the published v0.1.0 schemas, fail-closed Guardian (decider error, malformed
  payload, missing decider, unknown method all refuse), handshake advertising ACS-Core +
  aauth. In this repo: `guardian/` backs the Decider with the composed decision core
  (capability -> DecideExec/DecideURL/DecideEgress/DecideFileWrite, quarantine -> consent
  gate, observe posture, OCSF audit), `interposed guardian` + `interposed acs-hook`
  (Claude Code shim, fail-closed where the reference fails open, silent on unmapped
  tools). Verified aauth identity end-to-end in tests (minted token -> Verified principal
  at the gate; wrong audience and no credential stay unverified). The two-layer demo ran
  live on BOTH kernels (6.12 vulut, 7.0 hel1-2): hook deny of `rm -rf /` at the guardian,
  and with the hook skipped, the kernel floor blocked the delete under the same policy
  file. Remaining P1: envelope signature verification (JCS + HMAC / ACS-Crypto), `modify`
  and `defer`, the rest of the hook set.
- **P2 - Trace + Inspect conformance.** Re-express audit as ACS spans/events; first AgBOM.
- **P3 - Provenance + Intent + AARM.** The field-level provenance profile, paired with
  the AARM interop thread.

Each phase lands with the test that proves it, on both kernels, per the repo's standing
rules.

## 9. The legend (the demo that sells it)

One `interposed run`: a named, aauth-verified agent asks to do something quarantined; the
ACS hook crosses an authenticated wire to our Go Guardian; policy routes it to ASK; a
human approves on the hardware gate; the action proceeds; and when a second agent tries
to reach the same action *without* sending the hook, the kernel enforcer denies it anyway.
One run that shows identity, cooperative control, human consent, and non-cooperative
enforcement - the whole combo, and the one thing no cooperative-only standard can show.

## 10. Open decisions for the owner

- **D1. Naming. RESOLVED 2026-11-13, amended 2026-11-14.** Combo = "core" (`/sec/core`,
  module `github.com/interposed/core`), engine = "engine" (`/sec/engine`, module
  `github.com/interposed/engine`; was "enforcer", renamed so the lib is not named after
  one posture now that guard exists). Dirs renamed; combo imports the engine.
- **D2. acs-go location. RESOLVED 2026-11-13.** Own repo at `/sec/acs-go`, module
  `github.com/interposed/acs-go` (remote `interposed/acs-go`), imported by the combo via a
  replace directive exactly like aauth-go. Kept backend-neutral and stdlib-only on purpose:
  if the ACS maintainers want a Go reference Guardian, it can be re-homed under their org
  later, the way aauth-go relates to AAuth.
- **D3. How much of ACS to claim now.** Recommend declaring only ACS-Core + the
  authenticated-wire and fail-closed strengthenings at first, and being as honest about
  our unimplemented hooks as their README is about theirs.
- **D4. Identity posture to the maintainers.** Offer aauth as a reference answer to their
  open Identity workstream, or keep aauth as our deployment's declared scheme only. The
  author already reached out, so this is a live relationship decision, not just technical.
- **D5. Engine module path.** RESOLVED 2026-11-14: repo, dir, and module are all
  `engine` (`github.com/interposed/engine`); the mechanical sweep landed across the
  engine, the combo, and human-gate's coregate. The combo's module then took the
  vacated name: `github.com/interposed/interposed` -> `github.com/interposed/core`,
  matching its repo (`interposed/core`).
