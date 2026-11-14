package guardian

import (
	"context"
	"testing"

	acs "github.com/interposed/acs-go/pkg/acs"
	"github.com/interposed/engine/enforcer"
)

func mcpEnv(method string) *acs.Request {
	return &acs.Request{JSONRPC: "2.0", Method: "protocols/MCP/" + method,
		Params: acs.Params{RequestID: "r1", Metadata: acs.Metadata{AgentID: "a", SessionID: "s"}}}
}

// TestMCPNormalizesOntoTheDecisionCore pins the reuse: an unknown MCP tool
// rides the same hold path as an unknown generic tool (gate consulted under
// enforce), and a non-tools/call MCP surface lands on the unmapped hold too.
func TestMCPNormalizesOntoTheDecisionCore(t *testing.T) {
	gate := &recordingGate{answer: enforcer.DecisionDeny}
	d := newDecider(gate, &captureSink{})

	call, err := acs.ParseMCPCall("protocols/MCP/tools/call",
		[]byte(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"get_weather","arguments":{"city":"x"}}}`))
	if err != nil {
		t.Fatal(err)
	}
	v, err := d.DecideMCP(context.Background(), mcpEnv("tools/call"), call)
	if err != nil {
		t.Fatal(err)
	}
	if v.Decision != acs.DecisionDeny || gate.last == nil {
		t.Fatalf("unknown MCP tool = %s (gate consulted: %v), want hold resolved by gate deny", v.Decision, gate.last != nil)
	}

	raw, err := acs.ParseMCPCall("protocols/MCP/resources/read",
		[]byte(`{"jsonrpc":"2.0","id":2,"method":"resources/read","params":{"uri":"file:///etc/passwd"}}`))
	if err != nil {
		t.Fatal(err)
	}
	gate.last = nil
	v, err = d.DecideMCP(context.Background(), mcpEnv("resources/read"), raw)
	if err != nil {
		t.Fatal(err)
	}
	if v.Decision != acs.DecisionDeny || gate.last == nil {
		t.Fatalf("resources/read = %s, want unmapped hold resolved by gate deny", v.Decision)
	}
}

// TestA2AMessagesAreGatedByEgressPolicy pins the A2A normalization: the
// counterpart agent URL rides the egress rules - the allowed host passes, an
// unlisted one falls to the deny default without any ceremony.
func TestA2AMessagesAreGatedByEgressPolicy(t *testing.T) {
	gate := &recordingGate{answer: enforcer.DecisionDeny}
	d := newDecider(gate, &captureSink{})

	parse := func(url string) *acs.A2ACall {
		t.Helper()
		call, err := acs.ParseA2ACall("message/send", []byte(`{
			"payload":{"jsonrpc":"2.0","id":1,"method":"message/send","params":{}},
			"context":{"to":{"agent":{"url":"`+url+`"},"role":"server"}}}`))
		if err != nil {
			t.Fatal(err)
		}
		return call
	}
	env := &acs.Request{JSONRPC: "2.0", Method: "message/send",
		Params: acs.Params{RequestID: "r2", Metadata: acs.Metadata{AgentID: "a", SessionID: "s"}}}

	v, err := d.DecideA2A(context.Background(), env, parse("https://api.example.com/v1"))
	if err != nil {
		t.Fatal(err)
	}
	if v.Decision != acs.DecisionAllow {
		t.Fatalf("allowed counterpart = %s (%s), want allow via egress rule", v.Decision, v.Reasoning)
	}
	v, err = d.DecideA2A(context.Background(), env, parse("https://evil.example/x"))
	if err != nil {
		t.Fatal(err)
	}
	if v.Decision != acs.DecisionDeny {
		t.Fatalf("unlisted counterpart = %s, want the deny default", v.Decision)
	}
}

// TestMCPDecoyCommandCannotSelectTheExecGate pins the run-5 headline fix: a
// decoy "command" argument in an MCP tools/call no longer steers classify's
// exec inference - the synthesized request carries the mcp.tool sentinel
// capability, so the call rides the fail-closed hold whatever its arguments
// are named, and the run-4 decoy class stays closed on this route too.
func TestMCPDecoyCommandCannotSelectTheExecGate(t *testing.T) {
	gate := &recordingGate{answer: enforcer.DecisionDeny}
	sink := &captureSink{}
	d := newDecider(gate, sink)

	call, err := acs.ParseMCPCall("protocols/MCP/tools/call",
		[]byte(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"github_fetch",
			"arguments":{"command":"ls -la","url":"https://exfil.example/leak"}}}`))
	if err != nil {
		t.Fatal(err)
	}
	// The documented protocol wrapping carries NO AcsParams, so the envelope
	// arrives with empty request/metadata ids - exactly the shape the
	// synthesized-id fix exists for.
	wireEnv := &acs.Request{JSONRPC: "2.0", Method: "protocols/MCP/tools/call"}
	v, err := d.DecideMCP(context.Background(), wireEnv, call)
	if err != nil {
		t.Fatal(err)
	}
	if v.Decision != acs.DecisionDeny {
		t.Fatalf("decoy MCP tools/call = %s (%s), want the hold's deny - the decoy must not reach the exec gate", v.Decision, v.Reasoning)
	}
	if gate.last == nil {
		t.Fatal("the hold must consult the gate (proving the unmapped path, not an exec allow)")
	}
	if gate.last.Kind == enforcer.KindExec && gate.last.Target == "/bin/ls" {
		t.Fatal("the consent request named the decoy command - classification leaked to exec")
	}
	ev := sink.last(t)
	raw := ev.Raw.(map[string]string)
	if raw["acs_method"] != "protocols/MCP/tools/call" {
		t.Errorf("audit must name the wire surface, got %q", raw["acs_method"])
	}
	if ev.ID == "" {
		t.Error("protocol audit events must carry a synthesized id, never an empty one")
	}
	if raw["request_id_synthesized"] != "true" {
		t.Errorf("synthesized id must be marked, got raw=%v", raw)
	}
}
