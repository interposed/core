package adapters

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"testing"
	"time"

	aauth "github.com/aauth-dev/aauth-go"
	"github.com/golang-jwt/jwt/v5"
	"github.com/interposed/engine/seam"
)

func TestResolveNoTokenIsUnverified(t *testing.T) {
	p, err := AuthTokenIdentity{}.Resolve(context.Background(), seam.Subject{PID: 42})
	if err != nil {
		t.Fatalf("Resolve: %v", err)
	}
	if p.Verified {
		t.Fatal("no token must never resolve to a Verified principal")
	}
	if p.ID != "pid:42" {
		t.Fatalf("ID = %q, want pid:42", p.ID)
	}
}

func TestResolveTokenButNoTrustAnchorIsUnverified(t *testing.T) {
	// A token is presented, but the resolver (trust anchor) is unset: we must
	// not verify, and must not claim Verified.
	p, _ := AuthTokenIdentity{}.Resolve(context.Background(), seam.Subject{PID: 7, SignedToken: []byte("eyJ...")})
	if p.Verified {
		t.Fatal("a token with no configured resolver must stay unverified")
	}
}

func TestResolveBadTokenFailsClosed(t *testing.T) {
	// A non-nil resolver but a garbage token: verification fails, so the actor
	// is unverified and the reason is recorded. Never a fabricated Verified.
	a := AuthTokenIdentity{
		Resource: "https://resource.example",
		Verify:   aauth.AuthTokenVerifyOptions{TokenVerifyOptions: aauth.TokenVerifyOptions{Resolver: aauth.StaticResolver{}}},
	}
	p, err := a.Resolve(context.Background(), seam.Subject{PID: 9, SignedToken: []byte("not-a-jwt")})
	if err != nil {
		t.Fatalf("Resolve should not surface the verify error, got %v", err)
	}
	if p.Verified {
		t.Fatal("an invalid token must fail closed (unverified)")
	}
	if p.Attrs[AttrAuthError] == "" {
		t.Fatal("a failed verification should record auth_error for audit")
	}
}

// mintPSAuthToken mints a real aa-auth+jwt from a Person Server at issuer,
// bound to an agent key, for resource.
func mintPSAuthToken(t *testing.T, issuer, resource string, psKey ed25519.PrivateKey) string {
	t.Helper()
	agentPub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	agentJWK := aauth.NewEd25519JWK(agentPub)
	now := time.Now()
	claims := aauth.AuthClaims{
		DWK:   aauth.WellKnownPerson,
		PS:    issuer,
		Scope: "file.write",
		Cnf:   aauth.Cnf{JWK: &agentJWK},
		RegisteredClaims: jwt.RegisteredClaims{
			ID:        "jti-1",
			Issuer:    issuer,
			Subject:   "user",
			Audience:  jwt.ClaimStrings{resource},
			IssuedAt:  jwt.NewNumericDate(now),
			ExpiresAt: jwt.NewNumericDate(now.Add(10 * time.Minute)),
		},
	}
	kid := aauth.NewEd25519JWK(psKey.Public().(ed25519.PublicKey)).Kid
	tok, err := aauth.MintAuthToken(claims, psKey, kid)
	if err != nil {
		t.Fatal(err)
	}
	return tok
}

// A well-formed auth token signed by a PS the verifier does not trust resolves
// to an unverified principal with the reason recorded. The same token verifies
// once its issuer is pinned, so the refusal is about trust, not a broken token.
func TestAuthTokenUntrustedIssuerIsUnverified(t *testing.T) {
	const resource = "https://resource.example"
	const trustedIss, otherIss = "https://ps-trusted.example", "https://ps-other.example"
	_, otherKey, _ := ed25519.GenerateKey(rand.Reader)
	trustedPub, _, _ := ed25519.GenerateKey(rand.Reader)

	tok := mintPSAuthToken(t, otherIss, resource, otherKey)
	id := AuthTokenIdentity{Resource: resource, Verify: aauth.AuthTokenVerifyOptions{TokenVerifyOptions: aauth.TokenVerifyOptions{
		Resolver: aauth.StaticResolver{trustedIss: {Keys: []aauth.JWK{aauth.NewEd25519JWK(trustedPub)}}},
	}}}
	p, err := id.Resolve(context.Background(), seam.Subject{PID: 3, SignedToken: []byte(tok)})
	if err != nil {
		t.Fatalf("Resolve: %v", err)
	}
	if p.Verified {
		t.Fatal("a token from an untrusted issuer must not verify")
	}
	if p.Attrs[AttrAuthError] == "" {
		t.Fatal("the untrusted-issuer refusal must be recorded in auth_error")
	}

	// Control: pin the token's real issuer and the same token verifies.
	id.Verify.Resolver = aauth.StaticResolver{otherIss: {Keys: []aauth.JWK{aauth.NewEd25519JWK(otherKey.Public().(ed25519.PublicKey))}}}
	p, _ = id.Resolve(context.Background(), seam.Subject{PID: 3, SignedToken: []byte(tok)})
	if !p.Verified {
		t.Fatalf("control: the token should verify under its own issuer, got %+v", p)
	}
}

func TestPrincipalFromClaimsMapsVerifiedActor(t *testing.T) {
	c := &aauth.AuthClaims{
		PS:     "https://ps.example",
		Scope:  "exec:read file:write",
		Tenant: "acme",
		Cnf:    aauth.Cnf{JKT: "thumb-xyz"},
	}
	c.Subject = "agent-7"

	p := principalFromClaims(c, 100)
	if !p.Verified {
		t.Fatal("a mapped claim set is a verified actor")
	}
	if p.ID != "agent-7" {
		t.Fatalf("ID = %q, want agent-7 (the token subject)", p.ID)
	}
	if p.Kind != "agent" {
		t.Fatalf("Kind = %q, want agent", p.Kind)
	}
	for k, want := range map[string]string{"ps": "https://ps.example", "scope": "exec:read file:write", "tenant": "acme", "jkt": "thumb-xyz"} {
		if p.Attrs[k] != want {
			t.Errorf("attr %q = %q, want %q", k, p.Attrs[k], want)
		}
	}
}

func TestPrincipalFromClaimsFallsBackToPidWhenNoSubject(t *testing.T) {
	p := principalFromClaims(&aauth.AuthClaims{}, 55)
	if p.ID != "pid:55" {
		t.Fatalf("ID = %q, want pid:55 fallback", p.ID)
	}
}
