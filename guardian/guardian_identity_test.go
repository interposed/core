package guardian

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"testing"
	"time"

	aauth "github.com/aauth-dev/aauth-go"
	"github.com/golang-jwt/jwt/v5"
	acs "github.com/interposed/acs-go/pkg/acs"
	"github.com/interposed/engine/compose"
	"github.com/interposed/engine/enforcer"
	"github.com/interposed/engine/seam/defaults"
	"github.com/interposed/interposed/adapters"
)

const (
	testIssuer   = "https://ps.test"
	testResource = "https://guardian.test"
)

// mintTestToken issues a real, signed aauth auth token for subject under a
// fresh PS key, returning the token and the JWKS that verifies it.
func mintTestToken(t *testing.T, subject string, mutate func(*aauth.AuthClaims)) (string, aauth.JWKS) {
	t.Helper()
	psPub, psKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	psJWK := aauth.NewEd25519JWK(psPub)
	agentPub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	agentJWK := aauth.NewEd25519JWK(agentPub)

	now := time.Now()
	claims := aauth.AuthClaims{
		DWK:   aauth.WellKnownPerson,
		PS:    testIssuer,
		Scope: "tools.exec",
		Cnf:   aauth.Cnf{JWK: &agentJWK},
		RegisteredClaims: jwt.RegisteredClaims{
			Issuer:    testIssuer,
			Subject:   subject,
			Audience:  jwt.ClaimStrings{testResource},
			IssuedAt:  jwt.NewNumericDate(now),
			ExpiresAt: jwt.NewNumericDate(now.Add(10 * time.Minute)),
			ID:        "tok-1",
		},
	}
	if mutate != nil {
		mutate(&claims)
	}
	tok, err := aauth.MintAuthToken(claims, psKey, psJWK.Kid)
	if err != nil {
		t.Fatal(err)
	}
	return tok, aauth.JWKS{Keys: []aauth.JWK{psJWK}}
}

// verifyingDecider builds a Decider whose identity seam is the real aauth
// adapter pinned to jwks, with a recording gate behind a quarantining policy.
func verifyingDecider(gate *recordingGate, jwks aauth.JWKS) *Decider {
	id := adapters.AAuthIdentity{
		Resource: testResource,
		Verify: aauth.AuthTokenVerifyOptions{TokenVerifyOptions: aauth.TokenVerifyOptions{
			Resolver: aauth.StaticResolver{testIssuer: jwks},
		}},
	}
	comp := compose.Core(enforcer.NewNoop(),
		defaults.StaticPolicySource{Policy: testPolicy()},
		&captureSink{}, id, gate)
	return &Decider{Comp: comp,
		Lookup: func(name string) (string, error) { return "/bin/" + name, nil },
		Stat:   func(string) (enforcer.FileID, error) { return enforcer.FileID{Dev: 1, Ino: 300}, nil }}
}

// The whole identity story in one test: a real aauth token on the ACS transport
// resolves to a VERIFIED principal, and that principal is who the consent gate
// is asked about.
func TestAauthTokenOnWireYieldsVerifiedPrincipalAtGate(t *testing.T) {
	tok, jwks := mintTestToken(t, "agent-smith", nil)
	gate := &recordingGate{answer: enforcer.DecisionDeny}
	d := verifyingDecider(gate, jwks)

	ctx := acs.WithCredential(context.Background(), "Bearer "+tok)
	v, err := d.DecideToolCall(ctx, env("agent-smith"), bash("rm -rf /tmp/x"))
	if err != nil {
		t.Fatalf("decide: %v", err)
	}
	if v.Decision != acs.DecisionDeny {
		t.Fatalf("decision = %q, want deny from the gate", v.Decision)
	}
	if gate.last == nil {
		t.Fatal("gate not consulted")
	}
	pr := gate.last.Principal
	if !pr.Verified {
		t.Fatalf("principal not Verified with a valid aauth token (attrs: %v)", pr.Attrs)
	}
	if pr.ID != "agent-smith" || pr.Kind != "agent" {
		t.Errorf("principal = %q kind %q, want agent-smith/agent", pr.ID, pr.Kind)
	}
	if pr.Attrs["ps"] != testIssuer || pr.Attrs["scope"] != "tools.exec" {
		t.Errorf("attrs missing ps/scope: %v", pr.Attrs)
	}
}

// A token for the wrong audience must not verify: the principal stays
// unverified and carries the auth error for audit. Fail-closed identity.
func TestWrongAudienceTokenStaysUnverified(t *testing.T) {
	tok, jwks := mintTestToken(t, "agent-smith", func(c *aauth.AuthClaims) {
		c.Audience = jwt.ClaimStrings{"https://other.example"}
	})
	gate := &recordingGate{answer: enforcer.DecisionDeny}
	d := verifyingDecider(gate, jwks)

	ctx := acs.WithCredential(context.Background(), "Bearer "+tok)
	if _, err := d.DecideToolCall(ctx, env("agent-smith"), bash("rm -rf /tmp/x")); err != nil {
		t.Fatalf("decide: %v", err)
	}
	if gate.last == nil {
		t.Fatal("gate not consulted")
	}
	pr := gate.last.Principal
	if pr.Verified {
		t.Fatal("wrong-audience token must not yield a Verified principal")
	}
	if pr.Attrs["auth_error"] == "" {
		t.Error("rejected token should record auth_error for audit")
	}
}

// No credential at all: anonymous, unverified, still decided (fail-closed by
// policy + gate, not by identity).
func TestNoCredentialResolvesAnonymous(t *testing.T) {
	_, jwks := mintTestToken(t, "x", nil)
	gate := &recordingGate{answer: enforcer.DecisionDeny}
	d := verifyingDecider(gate, jwks)
	if _, err := d.DecideToolCall(context.Background(), env("a"), bash("rm -rf /tmp/x")); err != nil {
		t.Fatalf("decide: %v", err)
	}
	if gate.last == nil {
		t.Fatal("gate not consulted")
	}
	if gate.last.Principal.Verified {
		t.Fatal("no credential must not verify")
	}
}
