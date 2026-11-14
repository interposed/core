# interposed core

The composed daemon, branded **core**: the open **enforcer** engine, **aauth-go**
identity, the **human-gate** consent ceremony, and the **acs-go** guardian for
the OWASP Agent Control Standard, wired together through the enforcer's four
seams. This is the well-tested repo that becomes the shipping daemon; the legacy
daemon is archived once everything is migrated here.

```
engine + aauth-go (identity) + human-gate (consent) + acs-go (ACS wire) = core
```

- **engine** stays the open, standalone engine (module `github.com/interposed/engine`,
  checked out at `../engine`; renamed from `enforcer` 2026-11-14). It knows nothing about identity, consent, orgs,
  or UI. It is importable and published on its own.
- **acs-go** is the standalone Go implementation of the ACS wire (`../acs-go`),
  backend-neutral, imported here like aauth-go.
- **interposed core** (this repo) is where the pieces compose into a product and
  where the platform (org, grants, fleet, vault) is built on top.

## Status

Composing for real, and enforcing on Linux. `interposed status` assembles the
core combo and prints the wired pieces on any platform:

```
$ interposed status --policy ../engine/profiles/agent-strict.yaml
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
  A `posture: guard` policy drops the ceremony leg entirely: denies block
  exactly as in enforce, but an unknown binary is a silent deny - no hold, no
  consent, no human in the loop (the posture for unattended agent runs; a
  profile can set it per agent under a machine-level enforce file).
  At parity with the engine's own run command: `--policy-key` refuses to start
  on a policy without a valid detached ed25519 signature, `--profile` selects
  a named sub-policy (an unknown name falls back to the base policy, never to
  allow), and `--limits-config` applies the machine-level resource ceiling
  that per-run policy limits can tighten but never raise.
- **`interposed guardian`** serves the OWASP ACS wire (acs-go) over the same
  decision core: a cooperative agent's tool call is decided by the same policy,
  identity, and audit the kernel path uses, fail-closed on every path the
  reference implementation fails open on. The whole published Instrument hook
  catalog is served: the tool-call gate decides, and the observational hooks
  (agent trigger, user message, agent response, memory store and retrieval,
  knowledge retrieval, tool results) land in the same OCSF audit stream with
  the same resolved-principal attribution, carrying step metadata rather than
  message content. The lifecycle hooks (session, turn, compact, subagent,
  skill) are audited the same way - outcomes, digests, cascade depths and
  chain hashes, never a summary's text or a skill's body.
  **`interposed acs-hook`** is the Claude Code shim:
  PreToolUse is the fail-closed gate; UserPromptSubmit / PostToolUse and now
  SessionStart / SessionEnd flow as observational hooks (telemetry loss never
  blocks the session; an explicit guardian deny on a prompt does; the host's
  end reasons map conservatively onto the ACS enum). PreCompact is
  deliberately unmapped: the ACS payload requires the folded step ids, which
  the host does not provide, and fabricating them would poison the lineage. The two-layer story is proven on both kernels:
  the hook denies a destructive command at the guardian, and with the hook
  skipped entirely, the kernel floor blocks the damage under the same policy
  file (`rm: cannot remove ... Operation not permitted`).
  The guardian's policy is **pinned at startup**: a live rewrite of the policy
  file never changes verdicts (it is detected and warned about; restart to
  apply), and `--policy-pubkey` refuses to start on a policy without a valid
  detached ed25519 signature. Envelope signatures verify HMAC-SHA256 and, via
  `--sig-pubkey-id`/`--sig-pubkey-file`, the asymmetric ACS-Crypto algorithms
  acs-go implements (ECDSA-P256, RSA-PSS-SHA256, and the ML-DSA parameter
  sets). Under a guard-posture policy the guardian never answers `ask`: a
  would-be hold is a plain deny. `--defer-holds` answers a hold with the ACS
  `defer` disposition instead of a blocking ceremony (resolution
  human_approval within the ask window, deny on timeout) for hosts that
  cannot block while an approval lands out-of-band. `--trace-ocsf` streams
  the normative ACS-Trace OCSF events (step classes and Detection Finding
  decisions, via acs-go's mapping tables) beside the engine audit. The AgBOM
  hooks (`agbom/snapshot`, `agbom/changed`) are schema-validated by the wire
  and recorded in the same audit stream - component counts and types, never
  definitions; gating the component graph awaits a component policy
  vocabulary, like the memory-store hooks. MCP and A2A traffic normalizes
  onto the same decision core: an MCP tools/call is decided exactly like a
  generic tool call, every other MCP surface (resources/read, prompts/get,
  notifications - no policy vocabulary yet) rides the hold path (consent
  under enforce, silent deny under guard, defer under defer-holds), and an
  A2A message is gated as network reach - the counterpart agent's URL
  through the same egress rules the kernel floor enforces.

What is **not** here yet (deliberately): gating (rather than auditing) the
memory and message hooks (needs a policy vocabulary for memory stores first),
`protocols/MCP` and the A2A hooks (no published ACS payload schema in v0.1.0),
a decision core that *produces* `modify` and `defer` verdicts (the wire
renders both per the published schemas; this decider speaks
allow/deny/ask, plus the defer `--defer-holds` produces), the two SLH-DSA
ACS-Crypto algorithms (no FIPS 205 in the Go standard library yet; ML-DSA and
the hybrids are implemented in acs-go and verified here), component-graph
gating and MCP-surface vocabulary (the wires are in and held fail-closed; the
policy vocabulary for components and MCP resources is an owner decision, like
the memory-store hooks), threading a verified principal onto the kernel event
path, and the escalation / authority / routing plane. See
[`WIRING.md`](WIRING.md) and [`docs/CORE-COMBO-PLAN.md`](docs/CORE-COMBO-PLAN.md).

## CLI

Pure commands, no interactive TUI:

```
interposed version
interposed status --policy <file.yaml>              show the assembled composition
interposed run    <file.yaml> -- <command> [args]   enforce the core (Linux, root)
interposed run    --pid <pid> <file.yaml>           enforce the core on a running tree
interposed run    --no-consent <file.yaml> -- <cmd> hold unknown binaries fail-closed
interposed run    --policy-key <pub.pem> ...        require a signed policy to start
interposed guardian --policy <file.yaml>            serve the OWASP ACS guardian (fail-closed)
interposed guardian --policy-pubkey <pub.pem> ...   require a signed policy to start
interposed acs-hook                                 Claude Code PreToolUse shim -> guardian
```

## Build

```
GOWORK=off go build ./...
GOWORK=off go test ./...
```
