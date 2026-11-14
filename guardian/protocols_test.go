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
