//go:build unix

package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	acs "github.com/interposed/acs-go/pkg/acs"
)

// captureGuardian records every envelope method it receives and answers with a
// fixed decision.
type captureGuardian struct {
	mu       sync.Mutex
	methods  []string
	decision acs.Decision
	reason   string
}

func (c *captureGuardian) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	var req acs.Request
	_ = json.NewDecoder(r.Body).Decode(&req)
	c.mu.Lock()
	c.methods = append(c.methods, req.Method)
	c.mu.Unlock()
	resp := acs.Response{JSONRPC: "2.0", ID: req.ID, Result: &acs.Result{
		Type: "final", ACSVersion: acs.Version, RequestID: req.Params.RequestID,
		Decision: c.decision, Reasoning: c.reason,
	}}
	_ = json.NewEncoder(w).Encode(resp)
}

func promptJSON(prompt string) []byte {
	b, _ := json.Marshal(map[string]any{
		"session_id":      "s1",
		"hook_event_name": "UserPromptSubmit",
		"prompt":          prompt,
	})
	return b
}

func TestUserPromptSubmitIsObservedSilently(t *testing.T) {
	cg := &captureGuardian{decision: acs.DecisionAllow}
	ts := httptest.NewServer(cg)
	defer ts.Close()

	out, mapped := runAcsHook(promptJSON("please delete everything"), ts.URL, 5*time.Second, "", "", nil)
	if mapped || out != nil {
		t.Fatalf("allowed prompt produced output %q; observation must be silent", out)
	}
	if len(cg.methods) != 1 || cg.methods[0] != acs.MethodUserMessage {
		t.Fatalf("guardian saw %v, want one %s", cg.methods, acs.MethodUserMessage)
	}
}

func TestUserPromptDenyBecomesBlock(t *testing.T) {
	cg := &captureGuardian{decision: acs.DecisionDeny, reason: "prompt refused by policy"}
	ts := httptest.NewServer(cg)
	defer ts.Close()

	out, mapped := runAcsHook(promptJSON("x"), ts.URL, 5*time.Second, "", "", nil)
	if !mapped {
		t.Fatal("explicit guardian deny was dropped")
	}
	var b blockOutput
	if err := json.Unmarshal(out, &b); err != nil || b.Decision != "block" || b.Reason != "prompt refused by policy" {
		t.Fatalf("got %s, want a block with the guardian's reason", out)
	}
}

func TestUserPromptUnreachableGuardianDoesNotBrickSession(t *testing.T) {
	out, mapped := runAcsHook(promptJSON("hello"), "http://127.0.0.1:1/acs", 300*time.Millisecond, "", "", nil)
	if mapped || out != nil {
		t.Fatalf("unreachable guardian produced output %q; telemetry loss must not block the user", out)
	}
}

func TestPostToolUseEmitsToolCallResultForAnyTool(t *testing.T) {
	cg := &captureGuardian{decision: acs.DecisionAllow}
	ts := httptest.NewServer(cg)
	defer ts.Close()

	in, _ := json.Marshal(map[string]any{
		"session_id":      "s1",
		"hook_event_name": "PostToolUse",
		"tool_name":       "Glob", // a tool the PreToolUse gate does NOT map
		"tool_input":      map[string]string{"pattern": "**/*.go"},
		"tool_response":   map[string]string{"stdout": "main.go"},
	})
	out, mapped := runAcsHook(in, ts.URL, 5*time.Second, "", "", nil)
	if mapped || out != nil {
		t.Fatalf("result observation produced output %q", out)
	}
	if len(cg.methods) != 1 || cg.methods[0] != acs.MethodToolCallResult {
		t.Fatalf("guardian saw %v, want one %s", cg.methods, acs.MethodToolCallResult)
	}
}

func TestEmptyPromptMapsToNothing(t *testing.T) {
	out, mapped := runAcsHook(promptJSON(""), "http://127.0.0.1:1/acs", time.Second, "", "", nil)
	if mapped || out != nil {
		t.Fatalf("empty prompt produced output %q", out)
	}
}

// TestSessionLifecycleHooksFlowAsObservations pins the shim's new session
// mapping: SessionStart and SessionEnd reach the guardian as their ACS steps,
// silently, and the host's end reasons map conservatively onto the ACS enum
// (clear is a cancellation, not a completion).
func TestSessionLifecycleHooksFlowAsObservations(t *testing.T) {
	cg := &captureGuardian{decision: acs.DecisionAllow}
	ts := httptest.NewServer(cg)
	defer ts.Close()

	start, _ := json.Marshal(map[string]any{"session_id": "s1", "hook_event_name": "SessionStart"})
	if out, mapped := runAcsHook(start, ts.URL, 5*time.Second, "", "", nil); mapped || out != nil {
		t.Fatalf("SessionStart produced output %q; observation must be silent", out)
	}
	end, _ := json.Marshal(map[string]any{"session_id": "s1", "hook_event_name": "SessionEnd", "reason": "clear"})
	if out, mapped := runAcsHook(end, ts.URL, 5*time.Second, "", "", nil); mapped || out != nil {
		t.Fatalf("SessionEnd produced output %q; observation must be silent", out)
	}
	if len(cg.methods) != 2 || cg.methods[0] != acs.MethodSessionStart || cg.methods[1] != acs.MethodSessionEnd {
		t.Fatalf("guardian saw %v, want sessionStart then sessionEnd", cg.methods)
	}
}

// TestSessionEndReasonMapsConservatively pins the reason table itself.
func TestSessionEndReasonMapsConservatively(t *testing.T) {
	for host, want := range map[string]string{
		"clear": "cancelled", "logout": "cancelled",
		"prompt_input_exit": "abandoned", "other": "completed", "": "completed",
	} {
		env := sessionEndEnvelope(hookInput{SessionID: "s", Reason: host})
		var p acs.SessionEndPayload
		if err := json.Unmarshal(env.Params.Payload, &p); err != nil {
			t.Fatal(err)
		}
		if p.Reason != want {
			t.Errorf("host reason %q -> %q, want %q", host, p.Reason, want)
		}
	}
}

// TestObservationalContentIsTruncatedBeforeEnveloping pins the run-5 fix: a
// padded tool output can no longer push the observational envelope past the
// guardian's 1 MiB cap and silently drop the step from the audit stream.
func TestObservationalContentIsTruncatedBeforeEnveloping(t *testing.T) {
	big, _ := json.Marshal(strings.Repeat("A", 2<<20))
	env := toolResultEnvelope(hookInput{SessionID: "s", ToolName: "Bash", ToolResponse: big})
	if env == nil {
		t.Fatal("envelope not built")
	}
	b, _ := json.Marshal(env)
	if len(b) > 1<<20 {
		t.Fatalf("observational envelope is %d bytes; it must stay under the guardian's 1 MiB cap", len(b))
	}
	if !strings.Contains(string(b), "truncated by acs-hook") {
		t.Error("truncation must be marked in the payload, never silent")
	}
}

// TestPromptTruncationHoldsOnMarshaledSize pins the run-6 re-fix: a prompt of
// control characters - whose JSON escaping expands 6x - still yields an
// envelope under the guardian's cap, so the observation cannot be pushed out
// of the audit stream by escape expansion.
func TestPromptTruncationHoldsOnMarshaledSize(t *testing.T) {
	env := userMessageEnvelope(hookInput{SessionID: "s", Prompt: strings.Repeat("\x01", 256<<10)})
	if env == nil {
		t.Fatal("envelope not built")
	}
	b, _ := json.Marshal(env)
	if len(b) > 1<<20 {
		t.Fatalf("control-character prompt envelope is %d bytes; must stay under the 1 MiB cap", len(b))
	}
	if !strings.Contains(string(b), "truncated by acs-hook") {
		t.Error("truncation must be marked")
	}
}
