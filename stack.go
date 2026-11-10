// Package interposed assembles the three pieces into one running daemon: the
// core enforcer, aauth-go identity, and the human gate for consent. It is the
// well-tested repo that will become the shipping daemon; the legacy daemon is
// archived once everything is migrated here.
package interposed

import (
	"github.com/interposed/core/compose"
	"github.com/interposed/core/enforcer"
	"github.com/interposed/core/seam"
	"github.com/interposed/core/seam/defaults"
	"github.com/interposed/interposed/adapters"
)

// Assemble wires the full trio: the enforcer, a file policy source, an OCSF
// audit sink, the aauth identity resolver, and the human-gate approval gate.
// It takes the policy file path and the enforcer to run (the kernel enforcer on
// Linux, or a no-op elsewhere / for tests).
func Assemble(policyPath string, e enforcer.Enforcer) *compose.Composition {
	return compose.Trio(
		e,
		defaults.FilePolicySource{Path: policyPath},
		defaults.NewOCSFSink(nil),
		adapters.AAuthIdentity{},
		adapters.HumanGate{},
	)
}

// AssembleDefault uses the no-op enforcer, for inspection and tests on any
// platform. The Linux build swaps in the kernel enforcer (loader, next step).
func AssembleDefault(policyPath string) *compose.Composition {
	return Assemble(policyPath, enforcer.NewNoop())
}

// Seams names the wired implementations, for `interposed status`.
func Seams(c *compose.Composition) map[string]string {
	name := func(v any) string {
		switch v.(type) {
		case adapters.AAuthIdentity:
			return "aauth-go (identity)"
		case adapters.HumanGate:
			return "human-gate (consent)"
		case defaults.FilePolicySource:
			return "file policy source"
		case *defaults.OCSFSink:
			return "OCSF audit sink"
		}
		return "default"
	}
	_ = seam.Anonymous // keep seam imported for the adapter contract
	return map[string]string{
		"tier":     string(c.Tier()),
		"policy":   name(c.Policy),
		"audit":    name(c.Audit),
		"identity": name(c.Identity),
		"consent":  name(c.Approval),
	}
}
