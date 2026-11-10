// Package adapters holds the implementations of core's seams that make the
// interposed daemon the three pieces together: the enforcer (core), identity
// (aauth-go), and consent (human-gate). Tonight these are the integration
// points, wired to build green; the real aauth and human-gate calls are marked
// and are the next step (see ../WIRING.md). They already satisfy the seam
// interfaces, so swapping the body for the real call is local and typed.
package adapters

import (
	"context"

	"github.com/interposed/core/enforcer"
	"github.com/interposed/core/seam"
)

// AAuthIdentity is the IdentityResolver backed by aauth-go. It resolves a
// Subject (pid + binary + optional AAuth-signed token) to a Principal, setting
// Verified only when a signature is checked.
//
// WIRING: when a SignedToken is present, verify it with aauth-go and map its
// AuthClaims (subject, cnf.jwk thumbprint, parent_agent) onto the Principal.
// Until then it resolves to an unverified pid principal, which is the honest
// default (never claim Verified without a checked signature).
type AAuthIdentity struct{}

func (AAuthIdentity) Resolve(_ context.Context, s seam.Subject) (seam.Principal, error) {
	if len(s.SignedToken) == 0 {
		return seam.Anonymous(s.PID), nil
	}
	// TODO(wiring): aauth.VerifyAuthToken(s.SignedToken, opts) -> AuthClaims;
	// map claims.Subject -> ID, claims thumbprint -> Attrs, parent -> Parent,
	// Verified = true. Fail closed (unverified) on a bad signature.
	return seam.Principal{
		ID:       "pid:" + itoa(s.PID),
		Kind:     "agent",
		Verified: false, // flips to true once aauth verification is wired
	}, nil
}

// HumanGate is the ApprovalGate backed by human-gate. A mutating action routed
// to "ask" is decided by a consent ceremony that knows who is asking.
//
// WIRING: hold a human-gate Approver; in Decide, build its Request from the
// ApprovalRequest (principal, kind, target, reason) and call RequireApproval.
// Map an approval to DecisionAllow, a refusal/timeout to DecisionDeny. The
// zero value (no approver) is fail-closed: it denies, so a daemon with no gate
// wired never silently allows an "ask".
type HumanGate struct {
	// Approver humangate.Approver  // set once human-gate is imported (WIRING.md)
	hasGate bool
}

func (g HumanGate) Decide(_ context.Context, _ seam.ApprovalRequest) (enforcer.Decision, error) {
	if !g.hasGate {
		return enforcer.DecisionDeny, nil // fail-closed: no human present
	}
	// TODO(wiring): g.Approver.RequireApproval(ctx, humangate.Request{...}) ->
	// allow/deny.
	return enforcer.DecisionDeny, nil
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	neg := n < 0
	if neg {
		n = -n
	}
	var b [20]byte
	i := len(b)
	for n > 0 {
		i--
		b[i] = byte('0' + n%10)
		n /= 10
	}
	if neg {
		i--
		b[i] = '-'
	}
	return string(b[i:])
}

// compile-time assertions that the adapters satisfy the seams.
var (
	_ seam.IdentityResolver = AAuthIdentity{}
	_ seam.ApprovalGate     = HumanGate{}
)
