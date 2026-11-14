package adapters

import (
	"context"
	"testing"

	aauth "github.com/aauth-dev/aauth-go"
	"github.com/interposed/engine/seam"
)

func TestResolveNoTokenIsUnverified(t *testing.T) {
	p, err := AAuthIdentity{}.Resolve(context.Background(), seam.Subject{PID: 42})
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
	p, _ := AAuthIdentity{}.Resolve(context.Background(), seam.Subject{PID: 7, SignedToken: []byte("eyJ...")})
	if p.Verified {
		t.Fatal("a token with no configured resolver must stay unverified")
	}
}

func TestResolveBadTokenFailsClosed(t *testing.T) {
	// A non-nil resolver but a garbage token: verification fails, so the actor
	// is unverified and the reason is recorded. Never a fabricated Verified.
	a := AAuthIdentity{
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
	if p.Attrs["auth_error"] == "" {
		t.Fatal("a failed verification should record auth_error for audit")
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
