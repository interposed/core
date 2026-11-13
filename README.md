# interposed core

The composed daemon, branded **core**: the open **enforcer** engine, **aauth-go**
identity, the **human-gate** consent ceremony, and the **acs-go** guardian for
the OWASP Agent Control Standard, wired together through the enforcer's four
seams. This is the well-tested repo that becomes the shipping daemon; the legacy
daemon is archived once everything is migrated here.

```
enforcer (engine) + aauth-go (identity) + human-gate (consent) + acs-go (ACS wire) = core
```

- **enforcer** stays the open, standalone engine (module `github.com/interposed/core`,
  checked out at `../enforcer`). It knows nothing about identity, consent, orgs,
  or UI. It is importable and published on its own.
- **acs-go** is the standalone Go implementation of the ACS wire (`../acs-go`),
  backend-neutral, imported here like aauth-go.
- **interposed core** (this repo) is where the pieces compose into a product and
  where the platform (org, grants, fleet, vault) is built on top.

## Status

Composing for real, and enforcing on Linux. `interposed status` assembles the
core combo and prints the wired pieces on any platform:

```
$ interposed status --policy ../enforcer/profiles/agent-strict.yaml
interposed composition:
  audit:    OCSF audit sink
  consent:  human-gate (consent)
  identity: aauth-go (identity)
  policy:   file policy source
  state:    core
```

- **Identity** is the real aauth-go resolver (`adapters.AAuthIdentity`): a
  presented AAuth token is verified under a configured trust anchor and mapped to
  a `Principal`; no token, no anchor, or a bad signature all fail closed
  (unverified). Tested in `adapters/`, and end-to-end in `guardian/` (a minted
  token on the ACS transport yields a Verified principal at the consent gate).
- **Consent** is human-gate's `coregate.Gate` over an `Approver`: an unknown
  binary is routed to the gate, an approval lets it run, a refusal/timeout denies.
  The zero value (no approver) is fail-closed.
- **`interposed run`** swaps the BPF-LSM enforcer in for the no-op (via the
  engine's loader) and enforces a policy on a process tree, routing an unknown
  binary to the human-gate consent ceremony. Proven on Linux 6.12 and 7.0.
- **`interposed guardian`** serves the OWASP ACS wire (acs-go) over the same
  decision core: a cooperative agent's tool call is decided by the same policy,
  identity, and audit the kernel path uses, fail-closed on every path the
  reference implementation fails open on. The whole published Instrument hook
  catalog is served: the tool-call gate decides, and the observational hooks
  (agent trigger, user message, agent response, memory store and retrieval,
  knowledge retrieval, tool results) land in the same OCSF audit stream with
  the same resolved-principal attribution, carrying step metadata rather than
  message content. **`interposed acs-hook`** is the Claude Code shim:
  PreToolUse is the fail-closed gate, and UserPromptSubmit / PostToolUse flow
  as observational hooks (telemetry loss never blocks the session; an explicit
  guardian deny on a prompt does). The two-layer story is proven on both kernels:
  the hook denies a destructive command at the guardian, and with the hook
  skipped entirely, the kernel floor blocks the damage under the same policy
  file (`rm: cannot remove ... Operation not permitted`).

What is **not** here yet (deliberately): gating (rather than auditing) the
memory and message hooks, `protocols/MCP` and the A2A hooks (no published ACS
payload schema in v0.1.0), the ACS `modify` and `defer`
dispositions, the ACS-Crypto signature profile (asymmetric + post-quantum
algorithms; the JCS + HMAC-SHA256 baseline IS implemented and tested), the
Trace / Inspect / Provenance conformance profiles, threading a verified
principal onto the kernel event path, and the escalation / authority / routing
plane. See
[`WIRING.md`](WIRING.md) and [`docs/CORE-COMBO-PLAN.md`](docs/CORE-COMBO-PLAN.md).

## CLI

Pure commands, no interactive TUI:

```
interposed version
interposed status --policy <file.yaml>              show the assembled composition
interposed run    <file.yaml> -- <command> [args]   enforce the core (Linux, root)
interposed run    --pid <pid> <file.yaml>           enforce the core on a running tree
interposed run    --no-consent <file.yaml> -- <cmd> hold unknown binaries fail-closed
interposed guardian --policy <file.yaml>            serve the OWASP ACS guardian (fail-closed)
interposed acs-hook                                 Claude Code PreToolUse shim -> guardian
```

## Build

```
GOWORK=off go build ./...
GOWORK=off go test ./...
```
