# interposed

The composed daemon: the open **core** enforcer, **aauth-go** identity, and the
**human-gate** consent ceremony, wired together through core's four seams. This
is the well-tested repo that becomes the shipping daemon; the legacy daemon is
archived once everything is migrated here.

```
core (enforcer)  +  aauth-go (identity)  +  human-gate (consent)  =  interposed
```

- **core** stays the open, standalone enforcer. It knows nothing about identity,
  consent, orgs, or UI. It is published on its own.
- **interposed** (this repo) is where the pieces compose into a product and
  where the platform (org, grants, fleet, vault) is built on top.

## Status

Composing for real, and enforcing on Linux. `interposed status` assembles the
trio and prints the wired pieces on any platform:

```
$ interposed status --policy ../core/profiles/agent-strict.yaml
interposed composition:
  audit:    OCSF audit sink
  consent:  human-gate (consent)
  identity: aauth-go (identity)
  policy:   file policy source
  tier:     trio
```

- **Identity** is the real aauth-go resolver (`adapters.AAuthIdentity`): a
  presented AAuth token is verified under a configured trust anchor and mapped to
  a `Principal`; no token, no anchor, or a bad signature all fail closed
  (unverified). Tested in `adapters/`.
- **Consent** is human-gate's `coregate.Gate` over an `Approver`: an unknown
  binary is routed to the gate, an approval lets it run, a refusal/timeout denies.
  The zero value (no approver) is fail-closed.
- **`interposed run`** swaps core's BPF-LSM enforcer in for the no-op (via core's
  loader) and enforces a policy on a process tree, routing an unknown binary to
  the human-gate consent ceremony. Proven on Linux 6.12: allowed binaries run,
  denied are blocked, an unknown is held or consent-resolved (approve → the
  retry runs; deny → stays blocked).

What is **not** here yet (deliberately): threading a verified principal onto the
kernel event path (per-agent identity in the run loop), and the escalation /
authority / routing plane. See [`WIRING.md`](WIRING.md).

## CLI

Pure commands, no interactive TUI:

```
interposed version
interposed status --policy <file.yaml>              show the assembled composition
interposed run    <file.yaml> -- <command> [args]   enforce the trio (Linux, root)
interposed run    --pid <pid> <file.yaml>           enforce the trio on a running tree
interposed run    --no-consent <file.yaml> -- <cmd> hold unknown binaries fail-closed
```

## Build

```
GOWORK=off go build ./...
GOWORK=off go test ./...
```
