package adapters

import (
	"context"

	aauth "github.com/aauth-dev/aauth-go"
	"github.com/interposed/engine/seam"
)

// AuthTokenIdentity is the IdentityResolver for an AAuth auth token
// (aa-auth+jwt) issued by a Person Server or Access Server. It resolves a
// Subject (pid + binary + optional token) to a Principal, and sets Verified
// only when the token's signature checks out under the configured trust anchor.
//
// Configuration:
//   - Resource is the resource URL this verifier represents (the token audience).
//   - Verify carries the key resolver (aauth.StaticResolver for pinned keys on
//     an air-gapped box, or a discovery resolver) plus clock/skew options.
//
// It fails closed on every uncertain path: no token, no configured resolver, or
// an invalid signature all yield an UNVERIFIED principal, never a fabricated
// Verified.
type AuthTokenIdentity struct {
	Resource string
	Verify   aauth.AuthTokenVerifyOptions
}

func (a AuthTokenIdentity) Resolve(ctx context.Context, s seam.Subject) (seam.Principal, error) {
	// No credential presented, or no trust anchor configured: the honest
	// unverified default. We never claim Verified without a checked signature.
	if len(s.SignedToken) == 0 || a.Verify.Resolver == nil {
		return seam.Anonymous(s.PID), nil
	}
	claims, err := aauth.VerifyAuthToken(ctx, string(s.SignedToken), a.Resource, a.Verify)
	if err != nil {
		// A presented-but-invalid token is fail-closed: unverified, with the
		// reason recorded for audit. It is never treated as a verified actor.
		p := seam.Anonymous(s.PID)
		p.Attrs = map[string]string{AttrAuthError: err.Error()}
		return p, nil
	}
	return principalFromClaims(claims, s.PID), nil
}

// principalFromClaims maps verified AAuth claims onto a Principal. Kept separate
// and pure so the mapping is unit-tested without crypto. Subject -> ID; the
// confirmation-key thumbprint, PS, scope, and tenant become attrs; Verified is
// true because only a verified *AuthClaims reaches here.
func principalFromClaims(c *aauth.AuthClaims, pid int) seam.Principal {
	attrs := map[string]string{}
	if c.PS != "" {
		attrs["ps"] = c.PS
	}
	if c.Scope != "" {
		attrs["scope"] = c.Scope
	}
	if c.Tenant != "" {
		attrs["tenant"] = c.Tenant
	}
	if jkt := confirmationThumbprint(c); jkt != "" {
		attrs[AttrJKT] = jkt
	}
	id := c.Subject
	if id == "" {
		id = seam.Anonymous(pid).ID
	}
	return seam.Principal{
		ID: id,
		// Parent carries the verified parent_agent claim (the supervising agent
		// that spawned this one), so the decider composes a dynamically spawned
		// subagent under its supervisor's chain (enforcement-model INV-3). It comes
		// from the signed token, so it is a trustworthy authority link.
		Parent:   c.ParentAgent,
		Kind:     "agent",
		Verified: true,
		Attrs:    attrs,
	}
}

// confirmationThumbprint returns the agent key's RFC 7638 thumbprint from the
// cnf claim: the jkt directly if present, else computed from the embedded JWK.
func confirmationThumbprint(c *aauth.AuthClaims) string {
	if c.Cnf.JKT != "" {
		return c.Cnf.JKT
	}
	if c.Cnf.JWK != nil {
		return c.Cnf.JWK.Thumbprint()
	}
	return ""
}

var _ seam.IdentityResolver = AuthTokenIdentity{}
