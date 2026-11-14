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
// A2A: an agent-to-agent message is, to this policy model, network reach:
// the CLAIMED counterpart URL (the to-card only; see acs.CounterpartURL) is
// gated through the egress rule set. This is a claim-based gate, not the
// kernel floor: the cards are unauthenticated and nothing binds the claimed
// URL to the real delivery target, so its value is honest policy pressure on
// a cooperative sender plus audit attribution - the address-level backstop
// remains the kernel tier. A message whose context names no counterpart
// cannot be policy-checked and lands on the unmapped hold, fail-closed.

import (
	"context"
	"encoding/json"

	acs "github.com/interposed/acs-go/pkg/acs"
)

var _ acs.ProtocolDecider = (*Decider)(nil)

// CapabilityMCPTool is the sentinel capability every synthesized MCP tools/call
// carries. It exists so classify() can NEVER fall into its empty-capability
// argument-shape inference on this path: an MCP tool's arguments are named by
// the attacker, so an argument called "command" must not be allowed to select
// the exec gate and have the whole invocation judged by its value (audit
// finding run-5 core/guardian:DecideMCP:synthesized-toolcall-empty-capability-
// reopens-decoy-exec-inference, the MCP reopen of run-4's decoy finding). A
// capability with no classify mapping rides the unmapped hold: consent under
// enforce, silent deny under guard, defer under defer-holds - fail-closed.
const CapabilityMCPTool = "mcp.tool"

// CapabilityMCPSurface marks a non-tools/call MCP surface (initialize,
// prompts/get, resources/read, notifications), same fail-closed hold.
const CapabilityMCPSurface = "mcp.surface"

// DecideMCP governs one wrapped MCP message.
func (d *Decider) DecideMCP(ctx context.Context, env *acs.Request, call *acs.MCPCall) (acs.Verdict, error) {
	if tc, ok := call.ToolCall(); ok {
		raw := map[string]json.RawMessage{}
		if len(tc.Arguments) > 0 {
			// Best-effort decode for audit labeling only; the verdict never
			// depends on the argument shape (see CapabilityMCPTool).
			_ = json.Unmarshal(tc.Arguments, &raw)
		}
		args := make(map[string]acs.Argument, len(raw))
		for k, v := range raw {
			args[k] = acs.Argument{Value: v}
		}
		return d.DecideToolCall(ctx, env, acs.ToolCallRequest{
			Tool:       acs.Tool{Name: tc.Name},
			Capability: CapabilityMCPTool,
			Arguments:  args,
		})
	}
	// Not a tools/call: no mapping onto the policy model exists yet, so the
	// surface rides the unmapped-capability path (quarantine under enforce,
	// deny under guard) with a name that says what it was.
	return d.DecideToolCall(ctx, env, acs.ToolCallRequest{
		Tool:       acs.Tool{Name: "mcp:" + call.Method},
		Capability: CapabilityMCPSurface,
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
