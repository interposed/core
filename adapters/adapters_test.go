package adapters

import (
	"context"
	"testing"

	aauth "github.com/aauth-dev/aauth-go"
	"github.com/interposed/engine/seam"
)

// The verification tests live in auth_token_test.go. These
// pin that the AAuthIdentity name still resolves fail-closed.

func TestAAuthIdentityNoTokenIsUnverified(t *testing.T) {
	p, err := AAuthIdentity{}.Resolve(context.Background(), seam.Subject{PID: 42})
	if err != nil {
		t.Fatalf("Resolve: %v", err)
	}
	if p.Verified || p.ID != "pid:42" {
		t.Fatalf("no token must resolve to the unverified pid principal, got %+v", p)
	}
}

func TestAAuthIdentityBadTokenFailsClosed(t *testing.T) {
	a := AAuthIdentity{
		Resource: "https://resource.example",
		Verify:   aauth.AuthTokenVerifyOptions{TokenVerifyOptions: aauth.TokenVerifyOptions{Resolver: aauth.StaticResolver{}}},
	}
	p, err := a.Resolve(context.Background(), seam.Subject{PID: 9, SignedToken: []byte("not-a-jwt")})
	if err != nil {
		t.Fatalf("Resolve should not surface the verify error, got %v", err)
	}
	if p.Verified || p.Attrs["auth_error"] == "" {
		t.Fatalf("an invalid token must fail closed with auth_error, got %+v", p)
	}
}
