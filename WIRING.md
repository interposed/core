# Wiring the three pieces

How `adapters` connects aauth-go and human-gate to core's seams. The identity
and consent wiring and the Linux enforcer are **done** (below); what remains is
the per-agent identity on the kernel event path and the platform on top.

## Identity: aauth-go → `seam.IdentityResolver` — DONE

`adapters.AAuthIdentity.Resolve` verifies a presented AAuth token and maps it to
a `Principal`.

- `go.mod` requires `github.com/aauth-dev/aauth-go` (replace → `../aauth-go`).
- When `Subject.SignedToken` is present and a trust anchor (`Verify.Resolver`) is
  configured, it calls `aauth.VerifyAuthToken`; on success it maps the
  `AuthClaims` (subject → `ID`, the `cnf` thumbprint, `ps`, `scope`, `tenant` →
  attrs, `Verified = true`). No token, no anchor, or a bad signature all fail
  closed (unverified). Mapping + fail-closed paths are unit-tested in `adapters/`.
- **Remaining:** the resolver is consulted only where a caller passes a `Subject`
  with a token. Threading a verified principal onto the **kernel event path**
  (so a watched exec/connect carries an agent identity) is the next step and is
  deliberately not wired into the run loop yet — the owner is keeping per-agent
  identity out of the enforce loop for now. `parent_agent` → `Parent` chaining
  comes from the agent-token path, not `AuthClaims`; left for that step.

## Consent: human-gate → `seam.ApprovalGate` — DONE

The composition uses human-gate's `coregate.Gate` directly (it implements
`seam.ApprovalGate`), so there is no stub adapter to finish.

- `go.mod` requires `github.com/interposed/human-gate` (replace → the local
  checkout) plus the transitive `keys-pub/go-libfido2` replace. Confirmed:
  importing `coregate`/`humangate` is pure Go — libfido2 is isolated in the
  `cmd/humangate-fido-bridge` process, so this daemon builds CGO-off.
- `coregate.Gate{Approver: ...}` builds a `humangate.Request` from the
  `ApprovalRequest` and calls the approver; approval → `DecisionAllow`,
  refusal/timeout/error → `DecisionDeny`. The zero value (no approver) is
  fail-closed. `interposed run` wires `humangate.NewTTYApprover()` by default;
  the FIDO2 / route approver plugs in via the same seam.

## Enforcer: core (BPF-LSM) via the loader — DONE

`interposed run` builds the kernel enforcer from core's loader (cilium/ebpf),
which loads the verified BPF objects, attaches the LSM links + tracepoints, and
shares the maps, then drives core's `runner` with the consent gate above. Proven
on Linux 6.12 (allow runs, deny blocks, unknown held or consent-resolved).

## Remaining

1. Per-agent identity on the kernel event path (resolve the watched actor via
   aauth and carry the `Principal` into the decision/consent context).
2. The escalation / authority / routing plane (allow/deny/escalate by an
   authorized actor, policy mutation on authority, delegation to another enrolled
   decision-maker). Build on aauth-go's delegation surface.
3. The platform (org, grants, fleet, vault) on top, in this repo.
4. Archive the legacy daemon once parity is reached here.
