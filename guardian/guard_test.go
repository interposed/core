package guardian

import (
	"context"
	"errors"
	"testing"

	acs "github.com/interposed/acs-go/pkg/acs"
	"github.com/interposed/engine/compose"
	"github.com/interposed/engine/enforcer"
	"github.com/interposed/engine/policy"
	"github.com/interposed/engine/seam/defaults"
)

// guardDecider is newDecider over the same test policy flipped to GUARD
// posture: denies as enforce, quarantine hardened to silent deny.
func guardDecider(gate *recordingGate, sink *captureSink) *Decider {
	p := testPolicy()
	p.Posture = policy.Guard
	comp := compose.Core(
		enforcer.NewNoop(),
		defaults.StaticPolicySource{Policy: p},
		sink,
		defaults.AnonymousIdentity{},
		gate,
	)
	return &Decider{
		Comp: comp,
		Lookup: func(name string) (string, error) {
			for p := range world {
				if p[len(p)-len(name):] == name {
					return p, nil
				}
			}
			return "", errors.New("not found")
		},
	}
}

// TestGuardDeniesUnknownExecWithoutCeremony pins the ACS face of GUARD: a
// command that enforce would hold for consent comes back as a plain deny, the
// gate is never consulted, and - even with AskPassthrough set - the guardian
// never answers "ask". No approval path exists in this posture.
func TestGuardDeniesUnknownExecWithoutCeremony(t *testing.T) {
	gate := &recordingGate{answer: enforcer.DecisionAllow}
	sink := &captureSink{}
	d := guardDecider(gate, sink)
	d.AskPassthrough = true

	v, err := d.DecideToolCall(context.Background(), env("agent-7"), bash("rm -rf /tmp/x"))
	if err != nil {
		t.Fatalf("decide: %v", err)
	}
	if v.Decision != acs.DecisionDeny {
		t.Fatalf("decision = %q, want deny (guard hardens the hold)", v.Decision)
	}
	if gate.last != nil {
		t.Fatal("guard posture must never consult the approval gate")
	}
	if ev := sink.last(t); ev.Disposition != enforcer.DispDeny {
		t.Errorf("audit disposition = %q, want deny", ev.Disposition)
	}
}

// TestGuardHardensClassifierHoldsToo pins that the guardian's own holds (an
// unmapped capability, which no policy Decide call ever sees) are denied
// under guard, not asked.
func TestGuardHardensClassifierHoldsToo(t *testing.T) {
	gate := &recordingGate{answer: enforcer.DecisionAllow}
	d := guardDecider(gate, &captureSink{})

	tc := acs.ToolCallRequest{Tool: acs.Tool{Name: "crystal-ball"}, Capability: "telepathy.read"}
	v, err := d.DecideToolCall(context.Background(), env("agent-7"), tc)
	if err != nil {
		t.Fatalf("decide: %v", err)
	}
	if v.Decision != acs.DecisionDeny {
		t.Fatalf("decision = %q, want deny for an unmapped capability under guard", v.Decision)
	}
	if gate.last != nil {
		t.Fatal("guard posture must never consult the approval gate")
	}
}

// TestGuardKeepsExplicitVerdicts pins that guard changes nothing but the hold:
// an allowed binary still allows, a denied one still denies.
func TestGuardKeepsExplicitVerdicts(t *testing.T) {
	d := guardDecider(&recordingGate{answer: enforcer.DecisionDeny}, &captureSink{})
	if v, _ := d.DecideToolCall(context.Background(), env("a"), bash("ls -la")); v.Decision != acs.DecisionAllow {
		t.Errorf("allowed binary under guard = %q, want allow", v.Decision)
	}
	if v, _ := d.DecideToolCall(context.Background(), env("a"), bash("curl https://x.example")); v.Decision != acs.DecisionDeny {
		t.Errorf("denied binary under guard = %q, want deny", v.Decision)
	}
}
