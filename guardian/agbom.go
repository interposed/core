package guardian

// AgBOM (Inspect pillar) handling for the core guardian. The wire layer has
// already schema-validated the document, every component, and the agbom_hash
// before these run, fail-closed. Here the inventory is written into the same
// OCSF audit stream as every other decision - metadata only: component counts
// and a per-type histogram, never definitions or endpoints beyond the agent id
// - and allowed. Gating the component graph (deny a session carrying a banned
// model, tool, or peer; refuse a mid-session hot-swap) needs a policy
// vocabulary for components, which is an owner decision like the memory-store
// vocabulary, so this decider observes and says so rather than pretending to
// gate.

import (
	"context"
	"strconv"

	acs "github.com/interposed/acs-go/pkg/acs"
)

var _ acs.InventoryDecider = (*Decider)(nil)

// DecideAgBOMSnapshot records the session's component inventory in the audit
// chain, as agbom/snapshot requires, attributed to the resolved principal.
func (d *Decider) DecideAgBOMSnapshot(ctx context.Context, env *acs.Request, s *acs.AgBOMSnapshot) (acs.Verdict, error) {
	pr := d.resolveIdentity(ctx, env)
	extra := map[string]string{
		"components":     strconv.Itoa(len(s.AgBOM.Components)),
		"agbom_agent_id": sanitizeLabel(s.AgBOM.Agent.AgentID),
	}
	if s.Trigger != "" {
		extra["trigger"] = s.Trigger
	}
	if s.AgBOM.AgBOMHash != "" {
		extra["agbom_hash"] = s.AgBOM.AgBOMHash // already verified by the wire layer
	}
	counts := map[string]int{}
	for i := range s.AgBOM.Components {
		counts[s.AgBOM.Components[i].Type]++
	}
	for typ, n := range counts {
		extra["components_"+typ] = strconv.Itoa(n)
	}
	d.auditHook(ctx, env, pr, "agbom:"+sanitizeLabel(s.AgBOM.Agent.AgentID), extra)
	return acs.Verdict{
		Decision:  acs.DecisionAllow,
		Reasoning: "agbom/snapshot recorded in the audit chain; component-graph gating awaits a component policy vocabulary",
	}, nil
}

// DecideAgBOMChanged records a mid-session inventory mutation the same way.
func (d *Decider) DecideAgBOMChanged(ctx context.Context, env *acs.Request, ch *acs.AgBOMChanged) (acs.Verdict, error) {
	pr := d.resolveIdentity(ctx, env)
	extra := map[string]string{}
	if ch.Reason != "" {
		extra["reason"] = ch.Reason
	}
	if ch.TriggerStepID != "" {
		extra["trigger_step_id"] = sanitizeLabel(ch.TriggerStepID)
	}
	if ch.Diff != nil {
		extra["added"] = strconv.Itoa(len(ch.Diff.Added))
		extra["removed"] = strconv.Itoa(len(ch.Diff.Removed))
		extra["changed"] = strconv.Itoa(len(ch.Diff.Changed))
	} else if ch.FullSnapshot != nil {
		extra["full_snapshot_components"] = strconv.Itoa(len(ch.FullSnapshot.Components))
	}
	d.auditHook(ctx, env, pr, "agbom:changed", extra)
	return acs.Verdict{
		Decision:  acs.DecisionAllow,
		Reasoning: "agbom/changed recorded in the audit chain; component-graph gating awaits a component policy vocabulary",
	}, nil
}
