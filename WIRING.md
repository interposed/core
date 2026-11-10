# Wiring the three pieces

How `adapters` finishes connecting aauth-go and human-gate to core's seams. The
adapters already implement the seam interfaces (so the composition builds and
type-checks); what remains is replacing the marked bodies with the real calls.
Each is local and typed — no interface changes.

## Identity: aauth-go → `seam.IdentityResolver`

`adapters.AAuthIdentity.Resolve` today returns an unverified pid principal. To
finish:

1. Add `github.com/aauth-dev/aauth-go` to `go.mod` (replace → `../aauth-go`).
2. When `Subject.SignedToken` is present, verify it with aauth-go and map its
   `AuthClaims` onto the `Principal`: subject → `ID`, the `cnf.jwk` thumbprint →
   an attr, `parent_agent` → `Parent`, and set `Verified = true` only on a valid
   signature. Fail closed (stay unverified) on a bad one.
3. This is the fix for the gap the aauth-usage audit found: today the kernel
   path maps pid→principal by `/proc` parentage and never consults aauth. The
   resolver is where identity becomes AAuth instead of a pid shortcut. The
   resolver should also be consulted on the kernel event path, not only the
   cooperative HTTP door.

## Consent: human-gate → `seam.ApprovalGate`

`adapters.HumanGate.Decide` today fails closed (denies, since no gate is set).
To finish:

1. Add `github.com/interposed/human-gate` to `go.mod` (replace → the local
   checkout). **Watch the build:** the `humangate` package may pull a FIDO2 /
   libfido2 backend that needs CGO; if so, import only the pure `Approver`
   interface + `Request` type and keep the libfido2 backend behind its build tag
   / the separate bridge process, so this daemon builds without libfido2 on the
   dev machine. The human-gate repo now carries a `coregate` adapter for exactly
   this (a `humangate.Approver` → `seam.ApprovalGate` shim).
2. Hold a `humangate.Approver` in `HumanGate`; in `Decide`, build a
   `humangate.Request` from the `ApprovalRequest` (principal, kind, target,
   reason) and call `RequireApproval`. Map approval → `DecisionAllow`, refusal or
   timeout → `DecisionDeny`.
3. The zero value stays fail-closed, so a daemon with no gate configured never
   silently allows an "ask".

## Enforcer: core (BPF-LSM) via the loader

`Assemble` takes an `enforcer.Enforcer`; `AssembleDefault` passes the no-op.
The Linux build passes the kernel enforcer from core's loader (cilium/ebpf),
which loads the verified BPF objects, attaches the LSM links + tracepoints, and
shares the maps. That loader is the "attach eBPF easily" piece and is the next
build step.

## Order

1. Loader in core (attach the already-verifier-passing BPF). Enforce/observe is
   already in core (the `enforcement_mode` map + policy posture).
2. Identity wiring (aauth-go) — above.
3. Consent wiring (human-gate) — above.
4. Build the platform (org, grants, fleet, vault) on top, in this repo.
5. Archive the legacy daemon once parity is reached here.
