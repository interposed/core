package guardian

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	acs "github.com/interposed/acs-go/pkg/acs"
	"github.com/interposed/engine/enforcer"
)

// TestDeferHoldsAnswersQuarantineWithSchemaTrueDefer pins the defer producer:
// a hold that enforce would ceremony comes back as a schema-valid defer -
// human_approval within the ask window, deny on timeout - the gate is never
// consulted, and the audit still records the quarantine.
func TestDeferHoldsAnswersQuarantineWithSchemaTrueDefer(t *testing.T) {
	gate := &recordingGate{answer: enforcer.DecisionAllow}
	sink := &captureSink{}
	d := newDecider(gate, sink)
	d.DeferHolds = true

	v, err := d.DecideToolCall(context.Background(), env("agent-7"), bash("rm -rf /tmp/x"))
	if err != nil {
		t.Fatalf("decide: %v", err)
	}
	if v.Decision != acs.DecisionDefer {
		t.Fatalf("decision = %s (%s), want defer", v.Decision, v.Reasoning)
	}
	dd := v.DeferDetails
	if dd == nil {
		t.Fatal("a defer verdict must carry defer_details (the wire turns it into a deny otherwise)")
	}
	if dd.Reason != "pending_dependency" || dd.ResolutionMethod != "human_approval" {
		t.Errorf("defer_details = %+v, want pending_dependency / human_approval", dd)
	}
	if dd.ResolutionTimeoutMS <= 0 || dd.TimeoutDecision != acs.DecisionDeny {
		t.Errorf("defer window = %dms decision %s, want positive window and deny on timeout", dd.ResolutionTimeoutMS, dd.TimeoutDecision)
	}
	if err := dd.Validate(); err != nil {
		t.Errorf("produced defer_details must satisfy the published schema: %v", err)
	}
	if gate.last != nil {
		t.Error("defer-holds must not consult the blocking gate")
	}
	if ev := sink.last(t); ev.Disposition != enforcer.DispQuarantine {
		t.Errorf("audit disposition = %q, want quarantine (the hold is real, only its resolution moved)", ev.Disposition)
	}
}

// TestDeferHoldsKeepsExplicitVerdicts pins that only the hold moves: allow
// and deny are untouched by the mode.
func TestDeferHoldsKeepsExplicitVerdicts(t *testing.T) {
	d := newDecider(&recordingGate{answer: enforcer.DecisionDeny}, &captureSink{})
	d.DeferHolds = true
	if v, _ := d.DecideToolCall(context.Background(), env("a"), bash("ls -la")); v.Decision != acs.DecisionAllow {
		t.Errorf("allowed binary = %s, want allow", v.Decision)
	}
	if v, _ := d.DecideToolCall(context.Background(), env("a"), bash("curl https://x.example")); v.Decision != acs.DecisionDeny {
		t.Errorf("denied binary = %s, want deny", v.Decision)
	}
}

func agbomEnv(t *testing.T, method, payload string) *acs.Request {
	t.Helper()
	return &acs.Request{
		JSONRPC: "2.0", Method: method,
		Params: acs.Params{
			ACSVersion: acs.Version, RequestID: "r-agbom",
			Metadata: acs.Metadata{AgentID: "agent-7", SessionID: "s1"},
			Payload:  json.RawMessage(payload),
		},
	}
}

// TestAgBOMSnapshotIsAuditedMetadataOnly pins the Inspect slice: a snapshot is
// allowed, lands in the audit stream with component counts and the per-type
// histogram, and never copies definitions or endpoints into the record.
func TestAgBOMSnapshotIsAuditedMetadataOnly(t *testing.T) {
	sink := &captureSink{}
	d := newDecider(&recordingGate{answer: enforcer.DecisionDeny}, sink)
	env := agbomEnv(t, acs.MethodAgBOMSnapshot, `{"trigger": "session_start", "agbom": {
		"agbom_version": "0.1.0",
		"agent": {"agent_id": "agent-7"},
		"components": [
			{"id": "t1", "type": "tool", "name": "bash", "version": "1", "provider": "host",
			 "endpoint": "https://secret.internal/tool", "tool_fields": {"capability": "process.execute"}},
			{"id": "m1", "type": "memory_store", "name": "mem",
			 "memory_store_fields": {"scope": "session", "store_type": "kv"}}
		]}}`)
	s, err := env.AgBOMSnapshot()
	if err != nil {
		t.Fatalf("snapshot parse: %v", err)
	}
	v, err := d.DecideAgBOMSnapshot(context.Background(), env, s)
	if err != nil || v.Decision != acs.DecisionAllow {
		t.Fatalf("verdict = %s err %v, want allow", v.Decision, err)
	}
	ev := sink.last(t)
	raw := ev.Raw.(map[string]string)
	if raw["components"] != "2" || raw["components_tool"] != "1" || raw["components_memory_store"] != "1" {
		t.Errorf("audit record lacks the inventory counts: %v", raw)
	}
	if raw["trigger"] != "session_start" {
		t.Errorf("trigger not recorded: %v", raw)
	}
	b, _ := json.Marshal(ev)
	if strings.Contains(string(b), "secret.internal") {
		t.Error("audit record must carry inventory metadata, not component endpoints")
	}
}

// TestAgBOMChangedDiffIsAudited pins the mutation path: counts of the diff,
// the reason, and an allow.
func TestAgBOMChangedDiffIsAudited(t *testing.T) {
	sink := &captureSink{}
	d := newDecider(&recordingGate{answer: enforcer.DecisionDeny}, sink)
	env := agbomEnv(t, acs.MethodAgBOMChanged, `{"reason": "component_removed",
		"diff": {"removed": [{"id": "t1", "type": "tool"}]}}`)
	ch, err := env.AgBOMChanged()
	if err != nil {
		t.Fatalf("changed parse: %v", err)
	}
	v, err := d.DecideAgBOMChanged(context.Background(), env, ch)
	if err != nil || v.Decision != acs.DecisionAllow {
		t.Fatalf("verdict = %s err %v, want allow", v.Decision, err)
	}
	raw := sink.last(t).Raw.(map[string]string)
	if raw["removed"] != "1" || raw["reason"] != "component_removed" {
		t.Errorf("audit record lacks the diff facts: %v", raw)
	}
}

// TestLifecycleHooksAuditMetadataNeverContent pins the core's treatment of
// the lifecycle slice: a skillRegister with an inspectable body and a turnEnd
// with a summary land in the audit as counts, digests, and ids - the body and
// the summary text never do.
func TestLifecycleHooksAuditMetadataNeverContent(t *testing.T) {
	sink := &captureSink{}
	d := newDecider(&recordingGate{answer: enforcer.DecisionDeny}, sink)

	reg := agbomEnv(t, acs.MethodSkillRegister, `{"skill_id": "deployer", "declared_capabilities": ["process.execute"],
		"definition": {"digest": {"algorithm": "sha-256", "value": "aabb"}, "body": "SECRET-INLINE-INSTRUCTIONS"}}`)
	if v, err := d.DecideHook(context.Background(), reg); err != nil || v.Decision != acs.DecisionAllow {
		t.Fatalf("skillRegister = %s err %v, want allow", v.Decision, err)
	}
	raw := sink.last(t).Raw.(map[string]string)
	if raw["digest"] != "sha-256:aabb" || raw["declared_capabilities"] != "1" || raw["body_bytes"] != "26" {
		t.Errorf("skill audit lacks the metadata: %v", raw)
	}
	b, _ := json.Marshal(sink.last(t))
	if strings.Contains(string(b), "SECRET-INLINE-INSTRUCTIONS") {
		t.Error("the skill body is transient inspection material and must never land in the audit")
	}

	turn := agbomEnv(t, acs.MethodTurnEnd, `{"turn_id": "t9", "outcome": "completed", "step_count": 3,
		"summary": {"value": "PRIVATE-TURN-SUMMARY", "provenance": {"provenance_id": "p1", "origin": "agent_generated"}}}`)
	if v, err := d.DecideHook(context.Background(), turn); err != nil || v.Decision != acs.DecisionAllow {
		t.Fatalf("turnEnd = %s err %v, want allow", v.Decision, err)
	}
	raw = sink.last(t).Raw.(map[string]string)
	if raw["outcome"] != "completed" || raw["summary_present"] != "true" {
		t.Errorf("turn audit lacks the metadata: %v", raw)
	}
	b, _ = json.Marshal(sink.last(t))
	if strings.Contains(string(b), "PRIVATE-TURN-SUMMARY") {
		t.Error("the turn summary text must never land in the audit")
	}
}
