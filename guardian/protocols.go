package guardian

// Protocol governance for the core guardian: MCP and A2A traffic normalizes
// onto the same decision core the generic tool gate uses, so every posture
// (enforce ceremony, guard silent deny, defer-holds) and every audit rule
// applies to it unchanged.
//
// MCP: a tools/call is decided exactly like a steps/toolCallRequest carrying
// the same tool name and arguments. Every other MCP surface (initialize,
// prompts/get, resources/read - the canonical prompt-injection ingress -
// notifications) has no policy vocabulary yet, so it lands on the unmapped
// path: quarantine under enforce (held for consent), a silent deny under
// guard, a defer under defer-holds. Fail-closed, never fail-open.
//
// A2A: an outbound or inbound agent-to-agent message is, to this policy
// model, network reach: the counterpart agent's URL is gated through the
// same egress rules the kernel floor enforces. A message whose context names
// no counterpart URL cannot be policy-checked and lands on the unmapped path.

import (
	"context"
	"encoding/json"

	acs "github.com/interposed/acs-go/pkg/acs"
)

var _ acs.ProtocolDecider = (*Decider)(nil)

// DecideMCP governs one wrapped MCP message.
func (d *Decider) DecideMCP(ctx context.Context, env *acs.Request, call *acs.MCPCall) (acs.Verdict, error) {
	if tc, ok := call.ToolCall(); ok {
		raw := map[string]json.RawMessage{}
		if len(tc.Arguments) > 0 {
			// Best-effort decode: a non-object arguments value simply yields
			// no named arguments, and the unmapped path holds it.
			_ = json.Unmarshal(tc.Arguments, &raw)
		}
		args := make(map[string]acs.Argument, len(raw))
		for k, v := range raw {
			args[k] = acs.Argument{Value: v}
		}
		return d.DecideToolCall(ctx, env, acs.ToolCallRequest{
			Tool:      acs.Tool{Name: tc.Name},
			Arguments: args,
		})
	}
	// Not a tools/call: no mapping onto the policy model exists yet, so the
	// surface rides the unmapped-capability path (quarantine under enforce,
	// deny under guard) with a name that says what it was.
	return d.DecideToolCall(ctx, env, acs.ToolCallRequest{
		Tool: acs.Tool{Name: "mcp:" + call.Method},
	})
}

// DecideA2A governs one wrapped A2A message by its counterpart agent URL.
func (d *Decider) DecideA2A(ctx context.Context, env *acs.Request, call *acs.A2ACall) (acs.Verdict, error) {
	url := call.CounterpartURL()
	if url == "" {
		return d.DecideToolCall(ctx, env, acs.ToolCallRequest{
			Tool: acs.Tool{Name: "a2a:" + call.Method},
		})
	}
	rawURL, err := json.Marshal(url)
	if err != nil {
		return acs.Verdict{}, err
	}
	return d.DecideToolCall(ctx, env, acs.ToolCallRequest{
		Tool:       acs.Tool{Name: "a2a:" + call.Method},
		Capability: "network.egress",
		Arguments:  map[string]acs.Argument{"url": {Value: rawURL}},
	})
}
