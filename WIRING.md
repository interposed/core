# Wiring the pieces

How `adapters` connects aauth-go and human-gate to the engine's seams, and how
`interposed run` gets a kernel enforcer. Identity, consent and the Linux
enforcer are wired; what remains is listed at the end.

## Identity: aauth-go to `seam.IdentityResolver`

`adapters.AAuthIdentity.Resolve` verifies a presented AAuth token and maps it to
a `Principal`.

- `go.mod` requires `github.com/aauth-dev/aauth-go`, replaced with the
  interposed fork at `v0.3.1-interposed.1`, which adds `AuthClaims.ParentAgent` (see the note
  in the README).
- When `Subject.SignedToken` is present and a trust anchor (`Verify.Resolver`)
  is configured, it calls `aauth.VerifyAuthToken`. On success it maps the
  `AuthClaims`: the subject becomes `ID`, and the `cnf` thumbprint, `ps`,
  `scope` and `tenant` become attributes, with `Verified = true`. No token, no
  anchor, or a bad signature all fail closed (unverified). The mapping and the
  fail-closed paths are unit-tested in `adapters/`.
- The resolver is consulted only where a caller passes a `Subject` with a
  token. A watched exec or connect on the kernel event path does not carry an
  agent identity yet.

## Consent: human-gate to `seam.ApprovalGate`

The composition uses human-gate's `coregate.Gate` directly, since it implements
`seam.ApprovalGate`.

- `go.mod` requires `github.com/interposed/human-gate`. Importing `coregate`
  and `humangate` is pure Go: libfido2 is isolated in human-gate's separate
  FIDO bridge process, so this module builds with cgo off.
- `coregate.Gate{Approver: ...}` builds a `humangate.Request` from the
  `ApprovalRequest` and calls the approver. An approval is `DecisionAllow`; a
  refusal, a timeout or an error is `DecisionDeny`. The zero value, with no
  approver, is fail-closed. `interposed run` wires `humangate.NewTTYApprover()`
  by default; the FIDO2 approver plugs in through the same seam.

## Enforcer: the engine's BPF-LSM loader

`interposed run` builds the kernel enforcer from the engine's loader
(cilium/ebpf), which loads the BPF objects, attaches the LSM links and
tracepoints and shares the maps, then drives the engine's `runner` with the
consent gate above. Proven on Linux 6.12 and 7.0: an allowed program runs, a
denied one is blocked, and an unknown one is held or resolved by consent.

## Remaining

1. Agent identity on the kernel event path: resolve the watched actor through
   aauth and carry the `Principal` into the decision and consent context.
2. Escalation, authority and routing: allow, deny or escalate by an authorized
   actor, and delegation to another enrolled decision-maker, built on aauth-go's
   delegation surface.
