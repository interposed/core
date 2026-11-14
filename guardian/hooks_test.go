package guardian

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	acs "github.com/interposed/acs-go/pkg/acs"
	"github.com/interposed/engine/enforcer"
)

func hookEnv(t *testing.T, method, payload string) *acs.Request {
	t.Helper()
	return &acs.Request{
		JSONRPC: "2.0",
		Method:  method,
		Params: acs.Params{
			ACSVersion: acs.Version,
			RequestID:  "req-9",
			Metadata:   acs.Metadata{AgentID: "agent-x", SessionID: "sess-y"},
			Payload:    json.RawMessage(payload),
		},
	}
}

func TestObservationalHookIsAuditedWithAttribution(t *testing.T) {
	sink := &captureSink{}
	d := newDecider(&recordingGate{answer: enforcer.DecisionDeny}, sink)

	v, err := d.DecideHook(context.Background(), hookEnv(t, acs.MethodMemoryStore,
		`{"content":{"value":"secret note"},"operation":"update","memory_store":{"name":"notes","scope":"user"}}`))
	if err != nil {
		t.Fatalf("DecideHook: %v", err)
	}
	if v.Decision != acs.DecisionAllow {
		t.Fatalf("got %s, want allow (observed)", v.Decision)
	}
	ev := sink.last(t)
	raw, ok := ev.Raw.(map[string]string)
	if !ok {
		t.Fatalf("audit Raw has type %T, want map[string]string", ev.Raw)
	}
	if raw["acs_hook"] != acs.MethodMemoryStore {
		t.Fatalf("audit names hook %q, want %q", raw["acs_hook"], acs.MethodMemoryStore)
	}
	if raw["claimed_agent_id"] != "agent-x" || raw["claimed_session_id"] != "sess-y" {
		t.Fatalf("claimed ids missing from audit: %v", raw)
	}
	if raw["principal_verified"] != "false" {
		t.Fatalf("anonymous identity must audit as unverified, got %v", raw)
	}
	if raw["operation"] != "update" || ev.Target != "memory:notes(user)" {
		t.Fatalf("store metadata wrong: target=%q raw=%v", ev.Target, raw)
	}
}

func TestHookAuditCarriesSizesNeverContent(t *testing.T) {
	sink := &captureSink{}
	d := newDecider(&recordingGate{answer: enforcer.DecisionDeny}, sink)

	secret := "the launch code is 0000"
	payload := `{"content":[{"type":"text","value":"` + secret + `"}]}`
	if _, err := d.DecideHook(context.Background(), hookEnv(t, acs.MethodUserMessage, payload)); err != nil {
		t.Fatalf("DecideHook: %v", err)
	}
	ev := sink.last(t)
	raw := ev.Raw.(map[string]string)
	if raw["content_items"] != "1" || raw["content_bytes"] == "" || raw["content_bytes"] == "0" {
		t.Fatalf("size metadata missing: %v", raw)
	}
	b, _ := json.Marshal(ev)
	if strings.Contains(string(b), "launch code") {
		t.Fatalf("message content leaked into the audit record: %s", b)
	}
}

func TestKnowledgeQueryIsSanitizedAndTruncated(t *testing.T) {
	sink := &captureSink{}
	d := newDecider(&recordingGate{answer: enforcer.DecisionDeny}, sink)

	long := strings.Repeat("q", 300) + "\x1b[2K"
	payload, _ := json.Marshal(acs.KnowledgeRetrievalPayload{
		Query:   acs.KnowledgeQuery{Value: long},
		Results: []acs.KnowledgeResult{},
	})
	if _, err := d.DecideHook(context.Background(), hookEnv(t, acs.MethodKnowledgeRetrieval, string(payload))); err != nil {
		t.Fatalf("DecideHook: %v", err)
	}
	q := sink.last(t).Raw.(map[string]string)["query"]
	if len(q) > 210 {
		t.Fatalf("query not truncated: %d bytes", len(q))
	}
	if strings.ContainsAny(q, "\x1b\r\n") {
		t.Fatalf("control bytes reached the audit record: %q", q)
	}
}

func TestHookWithNoCompositionErrorsFailClosed(t *testing.T) {
	d := &Decider{}
	if _, err := d.DecideHook(context.Background(), hookEnv(t, acs.MethodAgentTrigger, `{"trigger_type":"scheduled"}`)); err == nil {
		t.Fatal("nil composition reached a verdict")
	}
}
