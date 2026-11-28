package adapters

import (
	"context"
	"crypto"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	aauth "github.com/aauth-dev/aauth-go"
	"github.com/interposed/engine/seam"
)

func newAgent(t *testing.T) *aauth.Agent {
	t.Helper()
	a, err := aauth.NewAgent(aauth.AgentIdentifier{Name: "t", Domain: "host.local"})
	if err != nil {
		t.Fatal(err)
	}
	return a
}

// signedRequest builds a POST with a JSON body. tokenFrom supplies the agent
// token in Signature-Key; signer signs the HTTP message. They are the same agent
// for an honest request; a nil tokenFrom leaves the request unsigned.
func signedRequest(t *testing.T, tokenFrom, signer *aauth.Agent) *http.Request {
	t.Helper()
	const body = `{"pid":4242}`
	req := httptest.NewRequest(http.MethodPost, "http://ps.local/v0/intent", strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	req.ContentLength = int64(len(body))
	if tokenFrom == nil {
		return req
	}
	tok, err := tokenFrom.MintToken()
	if err != nil {
		t.Fatal(err)
	}
	aauth.AttachSignatureKey(req, tok)
	if err := aauth.SignRequest(req, signer.Key, signer.Thumbprint()); err != nil {
		t.Fatal(err)
	}
	return req
}

// allowSet is a revocable anchor: it accepts only keys currently in the set,
// read under a lock on every call.
type allowSet struct {
	mu   sync.Mutex
	keys map[string]bool // thumbprint -> allowed
}

func (a *allowSet) set(thumb string, ok bool) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.keys == nil {
		a.keys = map[string]bool{}
	}
	a.keys[thumb] = ok
}

func (a *allowSet) ResolveKey(_ context.Context, _, _, _ string, cnf *aauth.JWK) (crypto.PublicKey, error) {
	if cnf == nil {
		return nil, errors.New("no cnf")
	}
	a.mu.Lock()
	ok := a.keys[cnf.Thumbprint()]
	a.mu.Unlock()
	if !ok {
		return nil, errors.New("not an enrolled agent")
	}
	return cnf.PublicKey()
}

func resolve(t *testing.T, id AgentRequestIdentity, s seam.Subject) seam.Principal {
	t.Helper()
	p, err := id.Resolve(context.Background(), s)
	if err != nil {
		t.Fatalf("Resolve must not surface verification errors, got %v", err)
	}
	return p
}

// An unsigned request is the PID-only path: not verified, and not marked as a
// presented identity, so a caller can tell "nothing offered" from "offered and
// refused".
func TestAgentRequestMissingSignatureIsUnverifiedNotPresented(t *testing.T) {
	p := resolve(t, AgentRequestIdentity{}, seam.Subject{PID: 77, Binding: signedRequest(t, nil, nil)})
	if p.Verified {
		t.Fatal("an unsigned request must never be verified")
	}
	if p.Attrs[AttrPresented] == "true" {
		t.Fatal("an unsigned request presented no identity")
	}
	if p.ID != "pid:77" {
		t.Fatalf("ID = %q, want the pid fallback", p.ID)
	}
}

// A valid agent token whose HTTP message signature was made with a different
// key proves nothing about who sent the request: unverified, presented, and the
// reason recorded.
func TestAgentRequestBadHTTPSignatureFailsClosedWithAuthError(t *testing.T) {
	holder, thief := newAgent(t), newAgent(t)
	p := resolve(t, AgentRequestIdentity{}, seam.Subject{PID: 5, Binding: signedRequest(t, holder, thief)})
	if p.Verified {
		t.Fatal("a message signed by a key other than the token's must not verify")
	}
	if p.Attrs[AttrPresented] != "true" {
		t.Fatal("a signature was presented and must be marked as such")
	}
	if p.Attrs[AttrAuthError] == "" {
		t.Fatal("the failed verification must be recorded in auth_error")
	}

	// Control: the same holder signing its own request verifies.
	if p := resolve(t, AgentRequestIdentity{}, seam.Subject{PID: 5, Binding: signedRequest(t, holder, holder)}); !p.Verified {
		t.Fatalf("control: an honest signed request should verify, got %+v", p)
	}
}

// A token handed over without the signed request it travelled on is a bearer
// token nobody proved possession of: never verified, whatever the binding slot
// holds instead.
func TestAgentRequestTokenWithoutBindingIsNeverVerified(t *testing.T) {
	a := newAgent(t)
	tok, err := a.MintToken()
	if err != nil {
		t.Fatal(err)
	}
	for name, binding := range map[string]any{
		"nil binding":       nil,
		"wrong type":        "a string is not a signed request",
		"nil *http.Request": (*http.Request)(nil),
	} {
		p := resolve(t, AgentRequestIdentity{}, seam.Subject{PID: 8, SignedToken: []byte(tok), Binding: binding})
		if p.Verified {
			t.Fatalf("%s: a token without a signed request must never verify", name)
		}
		if p.Attrs[AttrPresented] != "true" || p.Attrs[AttrAuthError] == "" {
			t.Fatalf("%s: want presented=true and an auth_error, got %v", name, p.Attrs)
		}
	}

	// A token that differs from the one the request carries is not bound to it.
	other := newAgent(t)
	otherTok, _ := other.MintToken()
	p := resolve(t, AgentRequestIdentity{}, seam.Subject{PID: 8, SignedToken: []byte(otherTok), Binding: signedRequest(t, a, a)})
	if p.Verified {
		t.Fatal("a token that is not the one the request was signed with must not verify")
	}
}

// Under a non-default anchor, a correctly signed request from a key the anchor
// refuses is unverified, and the principal names the anchor that refused it.
func TestAgentRequestKeyRejectedByAnchorIsUnverified(t *testing.T) {
	enrolled, stranger := newAgent(t), newAgent(t)
	anchor := &allowSet{}
	anchor.set(enrolled.Thumbprint(), true)
	id := AgentRequestIdentity{Anchor: anchor, AnchorName: "roster"}

	p := resolve(t, id, seam.Subject{PID: 9, Binding: signedRequest(t, stranger, stranger)})
	if p.Verified {
		t.Fatal("a key the anchor rejects must not verify")
	}
	if p.Attrs[AttrAnchor] != "roster" || p.Attrs[AttrAuthError] == "" {
		t.Fatalf("want anchor=roster and an auth_error, got %v", p.Attrs)
	}

	p = resolve(t, id, seam.Subject{PID: 9, Binding: signedRequest(t, enrolled, enrolled)})
	if !p.Verified || p.Attrs[AttrAnchor] != "roster" {
		t.Fatalf("control: an anchored key should verify with anchor=roster, got %+v", p)
	}
}

// The anchor is consulted on every call: revoking a key takes effect on the very
// next request, with no restart and no cached verdict.
func TestAgentRequestAnchorReadEachCallSoRevokeIsImmediate(t *testing.T) {
	a := newAgent(t)
	anchor := &allowSet{}
	anchor.set(a.Thumbprint(), true)
	id := AgentRequestIdentity{Anchor: anchor, AnchorName: "roster"}

	if p := resolve(t, id, seam.Subject{Binding: signedRequest(t, a, a)}); !p.Verified {
		t.Fatalf("before revoke the agent should verify, got %+v", p)
	}
	anchor.set(a.Thumbprint(), false)
	if p := resolve(t, id, seam.Subject{Binding: signedRequest(t, a, a)}); p.Verified {
		t.Fatal("after revoke the next request must not verify")
	}
	anchor.set(a.Thumbprint(), true)
	if p := resolve(t, id, seam.Subject{Binding: signedRequest(t, a, a)}); !p.Verified {
		t.Fatal("re-enrolling must take effect on the next request too")
	}
}

// Label adds descriptive attrs after verification only. It never runs for an
// unverified principal, and it cannot overwrite the attrs verification set, so
// a label can never make a principal verified or rewrite its key.
func TestAgentRequestLabelCannotSetVerified(t *testing.T) {
	calls := 0
	forged := map[string]string{
		"verified": "true", AttrAnchor: "roster", AttrJKT: "forged", AttrPresented: "false",
		AttrIss: "https://forged.example", AttrAuthError: "", "enrolled": "true",
	}
	id := AgentRequestIdentity{Label: func(context.Context, *aauth.AgentClaims) map[string]string {
		calls++
		return forged
	}}

	holder, thief := newAgent(t), newAgent(t)
	p := resolve(t, id, seam.Subject{Binding: signedRequest(t, holder, thief)})
	if p.Verified || calls != 0 {
		t.Fatalf("label must not run for an unverified request (calls=%d, verified=%v)", calls, p.Verified)
	}
	if p.Attrs["enrolled"] != "" {
		t.Fatal("an unverified principal must carry no label attrs")
	}

	p = resolve(t, id, seam.Subject{Binding: signedRequest(t, holder, holder)})
	if !p.Verified || calls != 1 {
		t.Fatalf("label should run once for a verified request (calls=%d, verified=%v)", calls, p.Verified)
	}
	if p.Attrs[AttrJKT] != holder.Thumbprint() {
		t.Fatalf("label overwrote jkt: got %q", p.Attrs[AttrJKT])
	}
	if p.Attrs[AttrAnchor] != AnchorSelfSigned || p.Attrs[AttrPresented] != "true" || p.Attrs["verified"] != "" {
		t.Fatalf("label overwrote a reserved attr: %v", p.Attrs)
	}
	if p.Attrs["enrolled"] != "true" {
		t.Fatal("a non-reserved label attr should pass through")
	}
}

// VerifyRequest hands back the verified claims beside the principal, so a
// caller that binds a minted token to the agent's key uses the same verdict.
func TestAgentRequestVerifyRequestReturnsClaimsOnlyWhenVerified(t *testing.T) {
	holder, thief := newAgent(t), newAgent(t)
	p, c := AgentRequestIdentity{}.VerifyRequest(context.Background(), signedRequest(t, holder, holder), 12)
	if !p.Verified || c == nil || c.Cnf.JWK == nil || c.Cnf.JWK.Thumbprint() != holder.Thumbprint() {
		t.Fatalf("want verified principal with the holder's claims, got %+v / %+v", p, c)
	}
	if p.ID != c.Subject || p.Kind != "agent" {
		t.Fatalf("principal does not name the token subject: %+v", p)
	}
	p, c = AgentRequestIdentity{}.VerifyRequest(context.Background(), signedRequest(t, holder, thief), 12)
	if p.Verified || c != nil {
		t.Fatal("an unverified request must return no claims")
	}
}
