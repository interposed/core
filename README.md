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

A green, building skeleton. `interposed status` assembles the trio composition
with the no-op enforcer so the wiring is inspectable on any platform:

```
$ interposed status --policy ../core/profiles/agent-strict.yaml
interposed composition:
  audit:    OCSF audit sink
  consent:  human-gate (consent)
  identity: aauth-go (identity)
  policy:   file policy source
  tier:     trio
```

The identity and consent adapters satisfy core's seams today and carry marked
wiring points for the real aauth-go verification and human-gate ceremony calls.
See [`WIRING.md`](WIRING.md). The Linux kernel enforcer is swapped in for the
no-op via the loader (next step).

## CLI

Pure commands, no interactive TUI:

```
interposed version
interposed status --policy <file.yaml>
```

## Build

```
GOWORK=off go build ./...
GOWORK=off go test ./...
```
