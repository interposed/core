// Package interposed assembles the three pieces into one running daemon: the
// core enforcer, aauth-go identity, and the human gate for consent. It is the
// well-tested repo that will become the shipping daemon; the legacy daemon is
// archived once everything is migrated here.
package interposed

import (
	"github.com/interposed/engine/compose"
	"github.com/interposed/engine/enforcer"
	"github.com/interposed/engine/seam"
	"github.com/interposed/engine/seam/defaults"
	"github.com/interposed/human-gate/coregate"
	"github.com/interposed/interposed/adapters"
)

// Assemble wires the full core combo: the enforcer, a file policy source, an OCSF
// audit sink, an identity resolver, and an approval gate. The caller supplies
// the enforcer (the kernel enforcer on Linux, or a no-op elsewhere / for
// tests), the identity resolver (the real aauth resolver, configured with its
// trust anchor), and the consent gate (human-gate's coregate shim over an
// approver). Both the identity and consent seams are fail-closed in their zero
// value, so a half-configured daemon denies rather than fabricates trust.
func Assemble(policyPath string, e enforcer.Enforcer, id seam.IdentityResolver, gate seam.ApprovalGate) *compose.Composition {
	return AssembleWith(defaults.FilePolicySource{Path: policyPath}, e, id, gate)
}

// AssembleWith is Assemble over an explicit policy source, for callers that
// need different load semantics: the guardian pins its policy at startup
// (PinPolicy), the platform brings a signed roster.
func AssembleWith(src seam.PolicySource, e enforcer.Enforcer, id seam.IdentityResolver, gate seam.ApprovalGate) *compose.Composition {
	return compose.Core(
		e,
		src,
		defaults.NewOCSFSink(nil),
		id,
		gate,
	)
}

// AssembleDefault wires the core combo for inspection and tests on any platform: the
// no-op enforcer, the real aauth resolver with no trust anchor (so it resolves
// every actor to an honest unverified principal), and the coregate consent gate
// with no approver (so every "ask" is fail-closed denied). It composes the real
// adapter types -- the wiring is genuine, only the trust anchor and the approver
// are left unset.
func AssembleDefault(policyPath string) *compose.Composition {
	return Assemble(policyPath, enforcer.NewNoop(), adapters.AAuthIdentity{}, coregate.Gate{})
}

// Seams names the wired implementations, for `interposed status`.
func Seams(c *compose.Composition) map[string]string {
	name := func(v any) string {
		switch v.(type) {
		case adapters.AAuthIdentity:
			return "aauth-go (identity)"
		case coregate.Gate:
			return "human-gate (consent)"
		case defaults.AnonymousIdentity:
			return "anonymous (no identity)"
		case defaults.AutoDeny:
			return "fail-closed (no consent)"
		case defaults.FilePolicySource:
			return "file policy source"
		case *PinnedPolicySource:
			return "pinned policy (loaded once at startup)"
		case *defaults.OCSFSink:
			return "OCSF audit sink"
		}
		return "default"
	}
	return map[string]string{
		"state":    string(c.State()),
		"policy":   name(c.Policy),
		"audit":    name(c.Audit),
		"identity": name(c.Identity),
		"consent":  name(c.Approval),
	}
}
