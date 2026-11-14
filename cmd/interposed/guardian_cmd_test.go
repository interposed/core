//go:build unix

package main

import (
	"encoding/json"
	"errors"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	acs "github.com/interposed/acs-go/pkg/acs"
	"github.com/interposed/engine/compose"
	"github.com/interposed/engine/enforcer"
	"github.com/interposed/engine/policy"
	"github.com/interposed/engine/seam/defaults"
	"github.com/interposed/interposed/guardian"
)

// testGuardianServer serves a real acs-go guardian over a real core-backed
// decider (cmdTestDecider's deterministic policy world), so these tests run the
// whole pipeline in-process: shim -> HTTP -> wire -> core -> verdict -> shim.
func testGuardianServer(t *testing.T) *httptest.Server {
	t.Helper()
	ts := httptest.NewServer(acs.New(cmdTestDecider()))
	t.Cleanup(ts.Close)
	return ts
}

// testGuardianServerSigned is the same guardian with envelope signature
// verification configured.
func testGuardianServerSigned(t *testing.T, keys acs.HMACKeys, require bool) *httptest.Server {
	t.Helper()
	g := acs.New(cmdTestDecider())
	g.HMACKeys = keys
	g.RequireSignature = require
	ts := httptest.NewServer(g)
	t.Cleanup(ts.Close)
	return ts
}

func cmdTestDecider() *guardian.Decider {
	p := &policy.Policy{
		Name:    "cmd-test",
		Posture: policy.Enforce,
		Exec:    []policy.ExecRule{{Action: policy.Allow, Path: "/bin/ls", Dev: 1, Ino: 100}},
	}
	p.Normalize()
	comp := compose.Core(
		enforcer.NewNoop(),
		defaults.StaticPolicySource{Policy: p},
		defaults.NewOCSFSink(nullWriter{}),
		defaults.AnonymousIdentity{},
		defaults.AutoDeny{},
	)
	dec := &guardian.Decider{
		Comp: comp,
		Lookup: func(name string) (string, error) {
			if name == "ls" {
				return "/bin/ls", nil
			}
			if name == "rm" {
				return "/bin/rm", nil
			}
			return "", errors.New("not found")
		},
		Stat: func(path string) (enforcer.FileID, error) {
			if path == "/bin/ls" {
				return enforcer.FileID{Dev: 1, Ino: 100}, nil
			}
			if path == "/bin/rm" {
				return enforcer.FileID{Dev: 1, Ino: 300}, nil
			}
			return enforcer.FileID{}, errors.New("no such file")
		},
	}
	return dec
}

type nullWriter struct{}

func (nullWriter) Write(p []byte) (int, error) { return len(p), nil }

func hookJSON(tool, key, val string) []byte {
	b, _ := json.Marshal(map[string]any{
		"session_id":      "0a0a0a0a-1111-4222-8333-444444444444",
		"hook_event_name": "PreToolUse",
		"tool_name":       tool,
		"tool_input":      map[string]string{key: val},
	})
	return b
}

func decodeHookOut(t *testing.T, out []byte) (string, string) {
	t.Helper()
	var ho hookOutput
	if err := json.Unmarshal(out, &ho); err != nil {
		t.Fatalf("decode hook output: %v (%s)", err, out)
	}
	return ho.HookSpecificOutput.PermissionDecision, ho.HookSpecificOutput.PermissionDecisionReason
}

func TestHookDeniesDestructiveCommandEndToEnd(t *testing.T) {
	ts := testGuardianServer(t)
	out, mapped := runAcsHook(hookJSON("Bash", "command", "rm -rf /"), ts.URL, 5*time.Second, "", "", nil)
	if !mapped {
		t.Fatal("Bash must be a mapped tool")
	}
	pd, reason := decodeHookOut(t, out)
	if pd != "deny" {
		t.Fatalf("permissionDecision = %q, want deny (%s)", pd, reason)
	}
	if !strings.Contains(reason, "quarantined") {
		t.Errorf("reason %q should name the quarantine", reason)
	}
}

func TestHookAllowsPolicyAllowedCommandEndToEnd(t *testing.T) {
	ts := testGuardianServer(t)
	out, mapped := runAcsHook(hookJSON("Bash", "command", "ls -la"), ts.URL, 5*time.Second, "", "", nil)
	if !mapped {
		t.Fatal("Bash must be a mapped tool")
	}
	if pd, reason := decodeHookOut(t, out); pd != "allow" {
		t.Fatalf("permissionDecision = %q, want allow (%s)", pd, reason)
	}
}

// An unmapped tool produces no output at all: the shim refuses to fake a
// verdict and leaves the host's normal permission flow in charge.
func TestHookUnmappedToolEmitsNothing(t *testing.T) {
	ts := testGuardianServer(t)
	out, mapped := runAcsHook(hookJSON("Glob", "pattern", "**/*.go"), ts.URL, 5*time.Second, "", "", nil)
	if mapped || out != nil {
		t.Fatalf("unmapped tool: mapped=%v out=%s, want silent pass-through", mapped, out)
	}
}

// The shim half of fail-closed: no guardian, no action.
func TestHookGuardianUnreachableFailsClosed(t *testing.T) {
	out, mapped := runAcsHook(hookJSON("Bash", "command", "ls"), "http://127.0.0.1:1/acs", 500*time.Millisecond, "", "", nil)
	if !mapped {
		t.Fatal("Bash must be a mapped tool")
	}
	pd, reason := decodeHookOut(t, out)
	if pd != "deny" {
		t.Fatalf("permissionDecision = %q, want deny when guardian is unreachable", pd)
	}
	if !strings.Contains(reason, "unreachable") {
		t.Errorf("reason %q should say the guardian was unreachable", reason)
	}
}

func TestHookMalformedInputFailsClosed(t *testing.T) {
	out, mapped := runAcsHook([]byte("not json"), "http://127.0.0.1:1/acs", time.Second, "", "", nil)
	if !mapped {
		t.Fatal("malformed input must still produce a verdict")
	}
	if pd, _ := decodeHookOut(t, out); pd != "deny" {
		t.Fatalf("permissionDecision = %q, want deny on malformed input", pd)
	}
}

func TestMapHookDecisionSubstitutions(t *testing.T) {
	cases := map[acs.Decision]string{
		acs.DecisionAllow:  "allow",
		acs.DecisionAsk:    "ask",
		acs.DecisionDeny:   "deny",
		acs.DecisionModify: "deny", // host cannot apply a modify: substitute deny per spec
		acs.DecisionDefer:  "deny", // host cannot hold a defer: substitute deny
	}
	for in, want := range cases {
		if got := mapHookDecision(in); got != want {
			t.Errorf("mapHookDecision(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestHookEnvelopeShapesBashCall(t *testing.T) {
	env, mapped := hookEnvelope(hookInputFrom(t, hookJSON("Bash", "command", "echo hi")))
	if !mapped {
		t.Fatal("Bash must map")
	}
	if env.Method != acs.MethodToolCallRequest || env.Params.RequestID == "" {
		t.Errorf("envelope method %q request_id %q", env.Method, env.Params.RequestID)
	}
	tc, err := env.ToolCall()
	if err != nil {
		t.Fatalf("payload: %v", err)
	}
	if tc.Capability != "process.execute" || tc.RawCommand != "echo hi" {
		t.Errorf("capability %q raw_command %q", tc.Capability, tc.RawCommand)
	}
}

func hookInputFrom(t *testing.T, b []byte) hookInput {
	t.Helper()
	var h hookInput
	if err := json.Unmarshal(b, &h); err != nil {
		t.Fatalf("hook input: %v", err)
	}
	return h
}

// The signed path end to end: a shim configured with the shared secret passes a
// signature-requiring guardian; an unsigned shim is refused. Closing the
// reference implementation's unauthenticated-wire gap (their issue #70).
func TestHookEnvelopeSigningAgainstRequiringGuardian(t *testing.T) {
	keys := acs.HMACKeys{"shim": []byte("shared-secret")}
	ts := testGuardianServerSigned(t, keys, true)

	out, mapped := runAcsHook(hookJSON("Bash", "command", "ls -la"), ts.URL, 5*time.Second, "", "shim", keys["shim"])
	if !mapped {
		t.Fatal("Bash must map")
	}
	if pd, reason := decodeHookOut(t, out); pd != "allow" {
		t.Fatalf("signed shim: permissionDecision = %q, want allow (%s)", pd, reason)
	}

	out, _ = runAcsHook(hookJSON("Bash", "command", "ls -la"), ts.URL, 5*time.Second, "", "", nil)
	pd, reason := decodeHookOut(t, out)
	if pd != "deny" {
		t.Fatalf("unsigned shim against requiring guardian: %q, want deny (%s)", pd, reason)
	}
}
