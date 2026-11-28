package adapters

import (
	"context"
	"errors"
	"net/http"

	aauth "github.com/aauth-dev/aauth-go"
	"github.com/interposed/engine/seam"
)

// Attribute keys this package sets on a Principal. Verification owns them: a
// Label can never overwrite one.
const (
	AttrPresented = "presented"  // "true" when the caller offered a signed identity
	AttrJKT       = "jkt"        // RFC 7638 thumbprint of the agent's proof-of-possession key
	AttrIss       = "iss"        // the agent token's issuer
	AttrAnchor    = "anchor"     // the trust anchor that decided the key
	AttrAuthError = "auth_error" // why a presented identity did not verify
)

// AnchorSelfSigned names the default anchor: the key the agent token carries
// is trusted, and possession is proven by the HTTP message signature. Its
// principal IDs are chosen by the key holder, so nothing may widen policy on a
// self-signed principal alone.
const AnchorSelfSigned = "self-signed"

// reserved lists the attrs a Label may not set. "verified" is not an attr this
// package writes, but a label must not be able to plant it for a log reader.
var reserved = map[string]bool{
	AttrPresented: true, AttrJKT: true, AttrIss: true, AttrAnchor: true, AttrAuthError: true,
	"verified": true,
}

// RequestVerifier is an IdentityResolver that can also return the verified
// agent claims for an AAuth-signed HTTP request. A caller that binds a minted
// credential to the agent's key (a Person Server issuing an auth token) uses
// VerifyRequest so the key it binds to is the one this verdict checked.
type RequestVerifier interface {
	seam.IdentityResolver
	VerifyRequest(ctx context.Context, r *http.Request, pid int) (seam.Principal, *aauth.AgentClaims)
}

// AgentRequestIdentity resolves an AAuth-signed HTTP request (an agent token in
// Signature-Key plus an RFC 9421 message signature made with the token's key)
// to a Principal. The request travels in Subject.Binding; Subject.SignedToken,
// when set, must be the token that request carries.
//
// It is Verified only when both the agent token and the message signature check
// out under Anchor. Every other path (no signature, no binding, a bad
// signature, a key the anchor refuses) yields an unverified principal, with
// AttrPresented and AttrAuthError telling "nothing offered" from "offered and
// refused".
type AgentRequestIdentity struct {
	// Anchor resolves the agent token's signing key. It is consulted on every
	// call and nothing is cached here, so a revocation the anchor sees applies
	// to the next request. Nil means aauth.SelfSignedResolver.
	Anchor aauth.KeyResolver
	// AnchorName is recorded as AttrAnchor when Anchor is set ("roster", say).
	// Empty reads as "custom". Ignored when Anchor is nil.
	AnchorName string
	// Label adds descriptive attrs (an enrolled name, an owner) to a verified
	// principal. It runs only after verification succeeded, receives the
	// verified claims, and cannot set Verified or any reserved attr.
	Label func(ctx context.Context, claims *aauth.AgentClaims) map[string]string
	// Opts tunes token and message-signature verification. Opts.Resolver is
	// ignored: Anchor is the trust anchor.
	Opts aauth.VerifyAgentTokenOptions
}

var (
	errNoBinding     = errors.New("core/adapters: a token was presented without the signed request it is bound to")
	errTokenMismatch = errors.New("core/adapters: the presented token is not the one the request was signed with")
	errNoCnf         = errors.New("core/adapters: verified token carries no cnf.jwk")
)

// Resolve implements seam.IdentityResolver. It never returns an error:
// verification failures are an unverified principal with AttrAuthError.
func (a AgentRequestIdentity) Resolve(ctx context.Context, s seam.Subject) (seam.Principal, error) {
	p, _ := a.resolve(ctx, s)
	return p, nil
}

// VerifyRequest resolves r and returns the verified claims beside the
// principal; the claims are nil unless the principal is Verified.
func (a AgentRequestIdentity) VerifyRequest(ctx context.Context, r *http.Request, pid int) (seam.Principal, *aauth.AgentClaims) {
	return a.resolve(ctx, seam.Subject{PID: pid, Binding: r})
}

func (a AgentRequestIdentity) anchor() (aauth.KeyResolver, string) {
	if a.Anchor == nil {
		return aauth.SelfSignedResolver{}, AnchorSelfSigned
	}
	if a.AnchorName == "" {
		return a.Anchor, "custom"
	}
	return a.Anchor, a.AnchorName
}

func (a AgentRequestIdentity) resolve(ctx context.Context, s seam.Subject) (seam.Principal, *aauth.AgentClaims) {
	req, _ := s.Binding.(*http.Request)
	if len(s.SignedToken) == 0 && (req == nil || req.Header.Get(aauth.HeaderSignatureKey) == "") {
		return seam.Anonymous(s.PID), nil
	}
	resolver, anchorName := a.anchor()
	refuse := func(err error) (seam.Principal, *aauth.AgentClaims) {
		p := seam.Anonymous(s.PID)
		p.Attrs = map[string]string{AttrPresented: "true", AttrAnchor: anchorName, AttrAuthError: err.Error()}
		return p, nil
	}
	if req == nil {
		return refuse(errNoBinding)
	}
	if len(s.SignedToken) > 0 {
		tok, err := aauth.ParseSignatureKey(req)
		if err != nil {
			return refuse(err)
		}
		if tok != string(s.SignedToken) {
			return refuse(errTokenMismatch)
		}
	}
	opts := a.Opts
	opts.Resolver = resolver
	claims, err := aauth.VerifyAndExtractAgent(ctx, req, opts)
	if err != nil {
		return refuse(err)
	}
	if claims.Cnf.JWK == nil {
		return refuse(errNoCnf)
	}
	attrs := map[string]string{
		AttrPresented: "true",
		AttrAnchor:    anchorName,
		AttrJKT:       claims.Cnf.JWK.Thumbprint(),
	}
	if claims.Issuer != "" {
		attrs[AttrIss] = claims.Issuer
	}
	if a.Label != nil {
		for k, v := range a.Label(ctx, claims) {
			if !reserved[k] {
				attrs[k] = v
			}
		}
	}
	id := claims.Subject
	if id == "" {
		id = seam.Anonymous(s.PID).ID
	}
	return seam.Principal{
		ID:       id,
		Kind:     "agent",
		Parent:   claims.ParentAgent,
		Verified: true,
		Attrs:    attrs,
	}, claims
}

var _ RequestVerifier = AgentRequestIdentity{}
