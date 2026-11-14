package guardian

import (
	"context"
	"fmt"
	"strconv"
	"time"

	acs "github.com/interposed/acs-go/pkg/acs"
	"github.com/interposed/engine/enforcer"
	"github.com/interposed/engine/seam"
)

var _ acs.HookDecider = (*Decider)(nil)

// DecideHook receives every Instrument hook beyond the tool-call gate
// (toolCallResult, agentTrigger, userMessage, agentResponse, the memory and
// knowledge hooks) and audits it through the same OCSF sink the enforcement
// path uses, attributed to the same resolved principal. The verdict is allow:
// these hooks are observed, not yet gated (gating memory writes against policy
// seals is a later slice). What the audit record carries is metadata about the
// step - counts, sizes, store names, operations, a truncated query - never the
// message or memory content itself: the audit stream is not a second copy of
// the conversation.
func (d *Decider) DecideHook(ctx context.Context, env *acs.Request) (acs.Verdict, error) {
	if d.Comp == nil {
		return acs.Verdict{}, fmt.Errorf("guardian: no composition wired")
	}
	pr := d.resolveIdentity(ctx, env)

	payload, err := env.Hook()
	if err != nil {
		// The wire layer validates before dispatch, so this is defensive.
		return acs.Verdict{}, fmt.Errorf("guardian: hook payload: %w", err)
	}

	target, extra := summarizeHook(payload)
	d.auditHook(ctx, env, pr, target, extra)
	return acs.Verdict{
		Decision:  acs.DecisionAllow,
		Reasoning: env.Method + " observed and audited",
	}, nil
}

// summarizeHook reduces a hook payload to an audit target plus content-free
// attributes. Attacker-reachable strings that do get recorded (store names,
// queries) pass through sanitizeLabel and a length cap first.
func summarizeHook(payload any) (string, map[string]string) {
	extra := map[string]string{}
	switch p := payload.(type) {
	case acs.ToolCallResult:
		extra["exit_status"] = sanitizeLabel(p.ExitStatus)
		extra["outputs"] = strconv.Itoa(len(p.Outputs))
		if p.RequestIDRef != "" {
			extra["request_id_ref"] = sanitizeLabel(p.RequestIDRef)
		}
		return sanitizeLabel(p.Tool.Name), extra
	case acs.AgentTrigger:
		extra["trigger_type"] = sanitizeLabel(p.TriggerType)
		if p.Intent != nil {
			extra["intent_parsed"] = strconv.Itoa(len(p.Intent.Parsed))
			if p.Intent.ScopeMode != "" {
				extra["scope_mode"] = sanitizeLabel(p.Intent.ScopeMode)
			}
		}
		return "trigger:" + sanitizeLabel(p.TriggerType), extra
	case acs.UserMessagePayload:
		extra["content_items"] = strconv.Itoa(len(p.Content))
		extra["content_bytes"] = strconv.Itoa(contentBytes(p.Content))
		return "user-message", extra
	case acs.AgentResponsePayload:
		extra["content_items"] = strconv.Itoa(len(p.Content))
		extra["content_bytes"] = strconv.Itoa(contentBytes(p.Content))
		return "agent-response", extra
	case acs.MemoryContextRetrievalPayload:
		extra["results"] = strconv.Itoa(len(p.Results))
		return "memory:" + storeLabel(p.MemoryStore), extra
	case acs.KnowledgeRetrievalPayload:
		extra["results"] = strconv.Itoa(len(p.Results))
		extra["query"] = truncateLabel(p.Query.Value, 200)
		src := "knowledge"
		if p.Source != nil && p.Source.Name != "" {
			src = "knowledge:" + sanitizeLabel(p.Source.Name)
		}
		return src, extra
	case acs.MemoryStorePayload:
		op := p.Operation
		if op == "" {
			op = "create"
		}
		extra["operation"] = sanitizeLabel(op)
		extra["content_bytes"] = strconv.Itoa(len(p.Content.Value))
		if p.MemoryID != "" {
			extra["memory_id"] = sanitizeLabel(p.MemoryID)
		}
		return "memory:" + storeLabel(p.MemoryStore), extra
	case acs.SessionStartPayload:
		if p.PolicyMode != "" {
			extra["policy_mode"] = p.PolicyMode
		}
		if p.UserIdentity != nil && p.UserIdentity.UserID != "" {
			extra["user_id"] = sanitizeLabel(p.UserIdentity.UserID)
		}
		if p.Intent != nil {
			extra["intent_parsed"] = strconv.Itoa(len(p.Intent.Parsed))
		}
		return "session:start", extra
	case acs.SessionEndPayload:
		extra["reason"] = p.Reason
		if p.FinalChainHash != "" {
			extra["final_chain_hash"] = sanitizeLabel(p.FinalChainHash)
		}
		return "session:end", extra
	case acs.TurnStartPayload:
		extra["triggered_by"] = p.TriggeredBy
		if p.ParentTurnID != "" {
			extra["parent_turn_id"] = sanitizeLabel(p.ParentTurnID)
		}
		return "turn:" + sanitizeLabel(p.TurnID), extra
	case acs.TurnEndPayload:
		extra["outcome"] = p.Outcome
		extra["step_count"] = strconv.Itoa(p.StepCount)
		extra["tool_call_count"] = strconv.Itoa(p.ToolCallCount)
		extra["summary_present"] = strconv.FormatBool(p.Summary != nil) // the summary text never lands in the audit
		return "turn:" + sanitizeLabel(p.TurnID), extra
	case acs.PreCompactPayload:
		extra["entries"] = strconv.Itoa(len(p.EntriesToCompact))
		extra["triggered_by"] = p.TriggeredBy
		if p.EstimatedInputTokens > 0 {
			extra["estimated_input_tokens"] = strconv.Itoa(p.EstimatedInputTokens)
		}
		return "compact:pre", extra
	case acs.PostCompactPayload:
		extra["entries"] = strconv.Itoa(len(p.EntriesCompacted))
		extra["pre_compact_chain_hash"] = sanitizeLabel(p.PreCompactChainHash)
		extra["post_compact_chain_hash"] = sanitizeLabel(p.PostCompactChainHash)
		if p.LineageDepthAfter > 0 {
			extra["lineage_depth_after"] = strconv.Itoa(p.LineageDepthAfter)
		}
		// Summary text stays out; its provenance id is the lineage anchor.
		if p.Summary.Provenance != nil {
			extra["summary_provenance_id"] = sanitizeLabel(p.Summary.Provenance.ProvenanceID)
		}
		return "compact:post", extra
	case acs.SubagentStartPayload:
		extra["parent_session_id"] = sanitizeLabel(p.ParentSessionID)
		extra["parent_step_id"] = sanitizeLabel(p.ParentStepID)
		extra["intent_derivation"] = p.IntentDerivation
		if p.Descriptor != nil && p.Descriptor.AgentID != "" {
			extra["subagent_agent_id"] = sanitizeLabel(p.Descriptor.AgentID)
		}
		return "subagent:" + sanitizeLabel(p.SubagentSessionID), extra
	case acs.SubagentStopPayload:
		extra["outcome"] = p.Outcome
		extra["subagent_step_count"] = strconv.Itoa(p.SubagentStepCount)
		if p.FinalChainHash != "" {
			extra["final_chain_hash"] = sanitizeLabel(p.FinalChainHash)
		}
		return "subagent:" + sanitizeLabel(p.SubagentSessionID), extra
	case acs.SkillRegisterPayload:
		extra["digest"] = sanitizeLabel(p.Definition.Digest.Algorithm + ":" + p.Definition.Digest.Value)
		extra["declared_capabilities"] = strconv.Itoa(len(p.DeclaredCapabilities))
		extra["body_bytes"] = strconv.Itoa(len(p.Definition.Body)) // the body itself is transient inspection material, never audited
		if p.Definition.Ref != "" {
			extra["ref"] = sanitizeLabel(p.Definition.Ref)
		}
		return "skill:" + sanitizeLabel(p.SkillID), extra
	case acs.SkillLoadPayload:
		extra["digest"] = sanitizeLabel(p.Digest.Algorithm + ":" + p.Digest.Value)
		extra["load_trigger"] = p.LoadTrigger
		extra["load_depth"] = strconv.Itoa(len(p.LoadPath))
		if p.DigestVerified != nil {
			extra["digest_verified"] = strconv.FormatBool(*p.DigestVerified)
		}
		return "skill:" + sanitizeLabel(p.SkillID), extra
	case acs.SkillUnloadPayload:
		extra["reason"] = p.Reason
		if p.ReplacedBy != "" {
			extra["replaced_by"] = sanitizeLabel(p.ReplacedBy)
		}
		return "skill:" + sanitizeLabel(p.SkillID), extra
	default:
		return "unknown-hook", extra
	}
}

func contentBytes(items []acs.ContentItem) int {
	n := 0
	for _, it := range items {
		n += len(it.Value)
	}
	return n
}

func storeLabel(ref *acs.MemoryStoreRef) string {
	if ref == nil || ref.Name == "" {
		return "default"
	}
	l := sanitizeLabel(ref.Name)
	if ref.Scope != "" {
		l += "(" + sanitizeLabel(ref.Scope) + ")"
	}
	return l
}

func truncateLabel(s string, n int) string {
	s = sanitizeLabel(s)
	if len(s) > n {
		return s[:n] + "..."
	}
	return s
}

// auditHook emits one observational hook to the sink with the same dual
// attribution the enforcement path records: the resolved principal and the
// envelope's claimed ids, distinguishably.
func (d *Decider) auditHook(ctx context.Context, env *acs.Request, pr seam.Principal, target string, extra map[string]string) {
	if d.Comp.Audit == nil {
		return
	}
	raw := map[string]string{
		"source":             "acs",
		"acs_hook":           env.Method,
		"claimed_agent_id":   env.Params.Metadata.AgentID,
		"claimed_session_id": env.Params.Metadata.SessionID,
		"request_id":         env.Params.RequestID,
		"principal_id":       pr.ID,
		"principal_verified": strconv.FormatBool(pr.Verified),
	}
	if e := pr.Attrs["auth_error"]; e != "" {
		raw["auth_error"] = e
	}
	for k, v := range extra {
		raw[k] = v
	}
	_ = d.Comp.Audit.Emit(ctx, &enforcer.Event{
		ID:          env.Params.RequestID,
		Kind:        enforcer.KindUnknown,
		Process:     "acs:" + env.Method,
		Disposition: enforcer.DispObserve,
		Target:      target,
		At:          time.Now(),
		Raw:         raw,
	})
}
