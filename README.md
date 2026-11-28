# core

**engine wired into a running system.** core takes the open
[engine](https://github.com/interposed/engine), which decides in the Linux
kernel, and gives every decision a verified name, a human to ask, and a signed
policy to read.

```
engine  +  aauth-go (identity)  +  human-gate (consent)  +  acs-go (ACS wire)  =  core
```

It builds one binary, `interposed`, and four small packages you can import.

## What it does

- **Enforces a policy on a process tree.** `interposed run` loads the engine's
  BPF-LSM programs and holds a command, and everything it starts, to a policy
  file: files, network and exec. Proven on Linux 6.12 and 7.0.
- **Names the agent.** A presented [AAuth](https://github.com/aauth-dev/aauth-go)
  token is verified against a trust anchor you configure and becomes a
  `Principal`. No token, no anchor, or a bad signature all mean *unverified*.
  Nothing is trusted by default.
- **Asks a person.** A program the policy does not know is held and routed to
  [human-gate](https://github.com/interposed/human-gate): an approval lets it
  run, a refusal or a timeout denies it. With no approver configured, the answer
  is deny.
- **Speaks the OWASP Agent Control Standard.** `interposed guardian` serves the
  ACS wire through [acs-go](https://github.com/interposed/acs-go), so a
  cooperative agent's tool call is decided by the same policy, identity and
  audit trail as the kernel path.
- **Records every decision** as an OCSF event, with the resolved principal.

Everything fails closed: an error, a malformed request, or a missing piece is a
deny, never a silent allow.

## Requirements

- Go 1.27 or later.
- `interposed status`, `guardian` and `acs-hook` run on Linux and macOS.
- `interposed run` needs Linux with BPF-LSM enabled (`lsm=...,bpf` on the kernel
  command line), root, and the engine's compiled kernel programs (see below).

## Build

```sh
git clone https://github.com/interposed/core
cd core
go build -o interposed ./cmd/interposed
go test ./...
```

That binary can do everything except enforce in the kernel.

### Building with the kernel programs

The engine's BPF objects are compiled on Linux and are not in git, so a plain
build has none inside it. `interposed run` says so and stops. To get an
enforcing binary, build the objects in a checkout of engine and use that
checkout through a Go workspace:

```sh
git clone https://github.com/interposed/engine
git clone https://github.com/interposed/core
make -C engine bpf            # needs clang, libbpf headers and bpftool
cd core
go work init . ../engine
go build -o interposed ./cmd/interposed
```

## Quick start

See what is wired together, on any platform:

```sh
$ ./interposed status --policy ../engine/profiles/agent-strict.yaml
interposed composition:
  audit:    OCSF audit sink
  consent:  human-gate (consent)
  identity: aauth-go (identity)
  policy:   file policy source
  state:    core
```

Hold a command to a policy, on Linux as root:

```sh
sudo ./interposed run ../engine/profiles/agent-strict.yaml -- your-agent --its-flags
```

Serve the ACS guardian over the same policy:

```sh
./interposed guardian --policy ../engine/profiles/agent-strict.yaml
```

## Commands

```
interposed version
interposed status   --policy <file.yaml>              show the assembled composition
interposed run      <file.yaml> -- <command> [args]   enforce on a new process tree (Linux, root)
interposed run      --pid <pid> <file.yaml>           enforce on a running tree
interposed run      --no-consent <file.yaml> -- <cmd> hold unknown programs, never ask
interposed run      --policy-key <pub.pem> ...        refuse an unsigned policy
interposed guardian --policy <file.yaml>              serve the OWASP ACS guardian
interposed guardian --policy-pubkey <pub.pem> ...     refuse an unsigned policy
interposed acs-hook                                   Claude Code hook shim, talks to the guardian
```

Exit status is non-zero on any error.

## The pieces

| Piece | Repository | Role here |
|---|---|---|
| engine | [interposed/engine](https://github.com/interposed/engine) | The enforcer: kernel verdicts, the policy model, the audit record, and the four seams the rest plug into. Knows nothing about identity or consent. |
| aauth-go | [aauth-dev/aauth-go](https://github.com/aauth-dev/aauth-go) | Agent identity. `adapters` verifies a token or a signed request and returns a `Principal`. |
| human-gate | [interposed/human-gate](https://github.com/interposed/human-gate) | The consent ceremony, including hardware-key approval. |
| acs-go | [interposed/acs-go](https://github.com/interposed/acs-go) | The Agent Control Standard wire: envelopes, hooks, signatures. |

Packages in this module:

- the root package (`interposed`): `Stack`, which assembles the pieces, and the
  file policy source.
- `adapters`: the identity resolver over aauth-go and the consent gate over
  human-gate.
- `guardian`: the ACS decider backed by the same policy, identity and audit.
- `cmd/interposed`: the binary.

[WIRING.md](WIRING.md) describes how each piece connects to the engine's seams.

## More on `run`

- A policy with `posture: guard` drops the consent step: a deny blocks exactly
  as it does under enforce, and an unknown program is a silent deny, with no
  hold and no person in the loop. This is the posture for unattended runs.
- `--policy-key` refuses to start on a policy without a valid detached ed25519
  signature.
- `--profile` selects a named sub-policy. An unknown name falls back to the
  base policy, never to allow.
- `--limits-config` applies a machine-level resource ceiling that a per-run
  policy can tighten but never raise.

## More on `guardian`

- The whole published ACS Instrument hook catalog is served. The tool-call gate
  decides. The observational hooks (agent trigger, user message, agent response,
  memory store and retrieval, knowledge retrieval, tool results) and the
  lifecycle hooks (session, turn, compact, subagent, skill) are written to the
  same audit stream with the same principal, carrying step metadata and never
  message content.
- The policy is pinned at startup. Rewriting the policy file while the guardian
  runs does not change verdicts; the change is detected and warned about, and
  takes effect on restart.
- Envelope signatures verify HMAC-SHA256 and, with `--sig-pubkey-id` and
  `--sig-pubkey-file`, ECDSA-P256, RSA-PSS-SHA256 and the ML-DSA parameter sets.
- Under a guard-posture policy the guardian never answers `ask`: a would-be
  hold is a plain deny. `--defer-holds` answers a hold with the ACS `defer`
  disposition, for hosts that cannot block while an approval arrives.
- `--trace-ocsf` streams the ACS-Trace OCSF events beside the engine audit.
- MCP and A2A traffic is decided by the same core. An MCP `tools/call` is
  decided like any tool call, and an A2A message is gated as network reach
  through the same egress rules the kernel enforces.
- `interposed acs-hook` is the Claude Code shim. `PreToolUse` is the
  fail-closed gate; the prompt, tool-result and session hooks are observational.

Two layers, one policy file: the hook denies a destructive command at the
guardian, and with the hook skipped entirely the kernel still blocks the damage.

## Not here yet

Stated plainly, so nobody has to find out the hard way:

- **Memory and message hooks are audited, not gated.** Gating them needs a
  policy vocabulary for memory stores, which does not exist yet.
- **Component and MCP-resource policy.** The AgBOM hooks and the MCP surfaces
  other than `tools/call` are validated and held fail-closed, but there is no
  policy vocabulary to allow them selectively.
- **`modify` verdicts.** The wire can carry them; this decider answers allow,
  deny or ask, plus `defer` under `--defer-holds`.
- **SLH-DSA signatures.** The Go standard library has no FIPS 205 yet.
- **Agent identity on the kernel event path.** A watched exec or connect does
  not yet carry the verified principal; identity is resolved where a caller
  presents a token.
- **Escalation, authority and routing** between people.

## A note on aauth-go

`go.mod` replaces `github.com/aauth-dev/aauth-go` with the
[interposed fork](https://github.com/interposed/aauth-go) at tag `v0.3.1-interposed.1`, which
adds `AuthClaims.ParentAgent` on top of upstream v0.3.0. Go does not
apply a dependency's `replace` to the module that imports it, so if you import
`core/adapters` from your own module, copy that `replace` line into your
`go.mod` until the change is released upstream.

## Licence

Apache License 2.0, see [LICENSE](LICENSE). Attribution for the Agent Control
Standard material that reaches this module through acs-go is in
[NOTICE](NOTICE).
