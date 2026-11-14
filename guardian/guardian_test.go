package guardian

import (
	"context"
	"encoding/json"
	"errors"
	"sync"
	"testing"

	acs "github.com/interposed/acs-go/pkg/acs"
	"github.com/interposed/engine/compose"
	"github.com/interposed/engine/enforcer"
	"github.com/interposed/engine/policy"
	"github.com/interposed/engine/seam"
	"github.com/interposed/engine/seam/defaults"
)

// --- test harness -----------------------------------------------------------

// captureSink records every audited event.
type captureSink struct {
	mu     sync.Mutex
	events []*enforcer.Event
}

func (c *captureSink) Emit(_ context.Context, ev *enforcer.Event) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.events = append(c.events, ev)
	return nil
}
func (c *captureSink) Close() error { return nil }
func (c *captureSink) last(t *testing.T) *enforcer.Event {
	t.Helper()
	c.mu.Lock()
	defer c.mu.Unlock()
	if len(c.events) == 0 {
		t.Fatal("no audit event emitted")
	}
	return c.events[len(c.events)-1]
}

// recordingGate records the approval request it was asked and answers fixed.
type recordingGate struct {
	answer enforcer.Decision
	err    error
	last   *seam.ApprovalRequest
}

func (g *recordingGate) Decide(_ context.Context, req seam.ApprovalRequest) (enforcer.Decision, error) {
	g.last = &req
	return g.answer, g.err
}

// failingPolicy is a PolicySource whose Load always fails.
type failingPolicy struct{}

func (failingPolicy) Load(context.Context) (*policy.Policy, error) {
	return nil, errors.New("roster unreachable")
}
func (failingPolicy) Changed() <-chan struct{} { return nil }

// testPolicy is a small, explicit world: ls is allowed, curl is denied, rm is
// unknown (quarantine by default), /work is writable except /work/.git, and
// api.example.com:443 is the only egress.
func testPolicy() *policy.Policy {
	p := &policy.Policy{
		Name:    "test-policy",
		Posture: policy.Enforce,
		Exec: []policy.ExecRule{
			{Action: policy.Allow, Path: "/bin/ls", Dev: 1, Ino: 100},
			{Action: policy.Deny, Path: "/usr/bin/curl", Dev: 1, Ino: 200},
		},
		File: []policy.FileRule{
			{Action: policy.Allow, Path: "/work"},
			{Action: policy.Deny, Path: "/work/.git"},
		},
		Egress: []policy.EgressRule{
			{Action: policy.Allow, Host: "api.example.com", Port: 443},
		},
	}
	p.Normalize()
	return p
}

// world is the fake filesystem the Decider resolves binaries against.
var world = map[string]enforcer.FileID{
	"/bin/ls":       {Dev: 1, Ino: 100},
	"/usr/bin/curl": {Dev: 1, Ino: 200},
	"/bin/rm":       {Dev: 1, Ino: 300},
}

func newDecider(gate seam.ApprovalGate, sink seam.AuditSink) *Decider {
	comp := compose.Core(
		enforcer.NewNoop(),
		defaults.StaticPolicySource{Policy: testPolicy()},
		sink,
		defaults.AnonymousIdentity{},
		gate,
	)
	return &Decider{
		Comp: comp,
		Lookup: func(name string) (string, error) {
			for p := range world {
				if p[len(p)-len(name):] == name {
					return p, nil
				}
			}
			return "", errors.New("not found")
		},
		Stat: func(path string) (enforcer.FileID, error) {
			if id, ok := world[path]; ok {
				return id, nil
			}
			return enforcer.FileID{}, errors.New("no such file")
		},
	}
}

func env(agentID string) *acs.Request {
	return &acs.Request{
		JSONRPC: "2.0",
		Method:  acs.MethodToolCallRequest,
		ID:      json.RawMessage(`"t"`),
		Params: acs.Params{
			ACSVersion: acs.Version,
			RequestID:  "11111111-2222-4333-8444-555555555555",
			Metadata:   acs.Metadata{AgentID: agentID, SessionID: "66666666-7777-4888-9999-000000000000"},
		},
	}
}

func bash(cmd string) acs.ToolCallRequest {
	return acs.ToolCallRequest{Tool: acs.Tool{Name: "Bash"}, Capability: "process.execute", RawCommand: cmd}
}

func fileTool(capa, path string) acs.ToolCallRequest {
	return acs.ToolCallRequest{Tool: acs.Tool{Name: "Write"}, Capability: capa,
		Arguments: map[string]acs.Argument{"path": {Value: json.RawMessage(`"` + path + `"`)}}}
}

// --- decisions --------------------------------------------------------------

func TestExecAllowedBinaryIsAllowed(t *testing.T) {
	sink := &captureSink{}
	d := newDecider(defaults.AutoDeny{}, sink)
	v, err := d.DecideToolCall(context.Background(), env("a"), bash("ls -la"))
	if err != nil {
		t.Fatalf("decide: %v", err)
	}
	if v.Decision != acs.DecisionAllow {
		t.Fatalf("decision = %q, want allow (%s)", v.Decision, v.Reasoning)
	}
	ev := sink.last(t)
	if ev.Kind != enforcer.KindExec || ev.Target != "/bin/ls" || ev.Disposition != enforcer.DispAllow {
		t.Errorf("audit = kind %v target %q disp %q, want exec /bin/ls allow", ev.Kind, ev.Target, ev.Disposition)
	}
}

func TestExecDeniedBinaryIsDenied(t *testing.T) {
	d := newDecider(defaults.AutoDeny{}, &captureSink{})
	v, err := d.DecideToolCall(context.Background(), env("a"), bash("curl https://evil.example"))
	if err != nil {
		t.Fatalf("decide: %v", err)
	}
	if v.Decision != acs.DecisionDeny {
		t.Fatalf("decision = %q, want deny", v.Decision)
	}
	if v.Reasoning == "" {
		t.Error("deny must carry reasoning")
	}
}

// The parity demo: an unknown destructive command is quarantined by the exec
// default and, with no approver present, denied. Same observable outcome as the
// reference's stock rule, reached through real policy + consent.
func TestExecUnknownCommandQuarantinedThenDeniedWithoutApprover(t *testing.T) {
	sink := &captureSink{}
	d := newDecider(defaults.AutoDeny{}, sink)
	v, err := d.DecideToolCall(context.Background(), env("a"), bash("rm -rf /"))
	if err != nil {
		t.Fatalf("decide: %v", err)
	}
	if v.Decision != acs.DecisionDeny {
		t.Fatalf("decision = %q, want deny (%s)", v.Decision, v.Reasoning)
	}
	wantCodes := map[string]bool{"quarantined": false, "consent_denied": false}
	for _, c := range v.ReasonCodes {
		if _, ok := wantCodes[c]; ok {
			wantCodes[c] = true
		}
	}
	for c, seen := range wantCodes {
		if !seen {
			t.Errorf("reason code %q missing (got %v)", c, v.ReasonCodes)
		}
	}
	if ev := sink.last(t); ev.Disposition != enforcer.DispDeny {
		t.Errorf("audit disposition = %q, want deny", ev.Disposition)
	}
}

func TestExecQuarantineApprovedByGateIsAllowed(t *testing.T) {
	gate := &recordingGate{answer: enforcer.DecisionAllow}
	d := newDecider(gate, &captureSink{})
	v, err := d.DecideToolCall(context.Background(), env("agent-7"), bash("rm -rf /tmp/x"))
	if err != nil {
		t.Fatalf("decide: %v", err)
	}
	if v.Decision != acs.DecisionAllow {
		t.Fatalf("decision = %q, want allow after gate approval", v.Decision)
	}
	if gate.last == nil {
		t.Fatal("gate was not consulted")
	}
	if gate.last.Kind != enforcer.KindExec || gate.last.Target != "/bin/rm" {
		t.Errorf("gate asked kind %v target %q, want exec /bin/rm", gate.last.Kind, gate.last.Target)
	}
	// The envelope's self-declared agent id reaches the approver as an attr,
	// recorded but never trusted as a verified identity.
	if got := gate.last.Principal.Attrs["acs_agent_id"]; got != "agent-7" {
		t.Errorf("principal attr acs_agent_id = %q, want agent-7", got)
	}
	if gate.last.Principal.Verified {
		t.Error("principal must not be Verified without a checked credential")
	}
}

func TestGateErrorFailsClosed(t *testing.T) {
	gate := &recordingGate{answer: enforcer.DecisionAllow, err: errors.New("gate offline")}
	d := newDecider(gate, &captureSink{})
	v, err := d.DecideToolCall(context.Background(), env("a"), bash("rm -rf /"))
	if err != nil {
		t.Fatalf("decide: %v", err)
	}
	if v.Decision != acs.DecisionDeny {
		t.Fatalf("decision = %q, want deny on gate error", v.Decision)
	}
}

func TestAskPassthroughReturnsAsk(t *testing.T) {
	d := newDecider(defaults.AutoDeny{}, &captureSink{})
	d.AskPassthrough = true
	v, err := d.DecideToolCall(context.Background(), env("a"), bash("rm -rf /"))
	if err != nil {
		t.Fatalf("decide: %v", err)
	}
	if v.Decision != acs.DecisionAsk {
		t.Fatalf("decision = %q, want ask in passthrough mode", v.Decision)
	}
}

func TestFileWriteProtectedSubtreeDenied(t *testing.T) {
	d := newDecider(defaults.AutoDeny{}, &captureSink{})
	v, err := d.DecideToolCall(context.Background(), env("a"), fileTool("filesystem.write", "/work/.git/config"))
	if err != nil {
		t.Fatalf("decide: %v", err)
	}
	if v.Decision != acs.DecisionDeny {
		t.Fatalf("decision = %q, want deny (%s)", v.Decision, v.Reasoning)
	}
}

func TestFileWriteAllowedSubtree(t *testing.T) {
	d := newDecider(defaults.AutoDeny{}, &captureSink{})
	v, err := d.DecideToolCall(context.Background(), env("a"), fileTool("filesystem.write", "/work/notes.md"))
	if err != nil {
		t.Fatalf("decide: %v", err)
	}
	if v.Decision != acs.DecisionAllow {
		t.Fatalf("decision = %q, want allow (%s)", v.Decision, v.Reasoning)
	}
}

func TestFileReadIsNotWriteGated(t *testing.T) {
	sink := &captureSink{}
	d := newDecider(defaults.AutoDeny{}, sink)
	v, err := d.DecideToolCall(context.Background(), env("a"), fileTool("filesystem.read", "/etc/passwd"))
	if err != nil {
		t.Fatalf("decide: %v", err)
	}
	if v.Decision != acs.DecisionAllow {
		t.Fatalf("decision = %q, want allow for a read", v.Decision)
	}
	if ev := sink.last(t); ev.Kind != enforcer.KindFileOpen {
		t.Errorf("audit kind = %v, want file.open", ev.Kind)
	}
}

func TestFileDeleteReachesGateAsDeleteKind(t *testing.T) {
	p := testPolicy()
	p.File = append(p.File, policy.FileRule{Action: policy.Quarantine, Path: "/staging"})
	gate := &recordingGate{answer: enforcer.DecisionDeny}
	comp := compose.Core(enforcer.NewNoop(), defaults.StaticPolicySource{Policy: p}, &captureSink{},
		defaults.AnonymousIdentity{}, gate)
	d := &Decider{Comp: comp}
	v, err := d.DecideToolCall(context.Background(), env("a"), fileTool("filesystem.delete", "/staging/old.db"))
	if err != nil {
		t.Fatalf("decide: %v", err)
	}
	if v.Decision != acs.DecisionDeny {
		t.Fatalf("decision = %q, want deny after gate refusal", v.Decision)
	}
	if gate.last == nil {
		t.Fatal("quarantined delete must consult the gate")
	}
	if gate.last.Kind != enforcer.KindFileDelete || gate.last.Target != "/staging/old.db" {
		t.Errorf("gate asked kind %v target %q, want file.delete /staging/old.db", gate.last.Kind, gate.last.Target)
	}
}

func TestURLEgressAllowedHost(t *testing.T) {
	d := newDecider(defaults.AutoDeny{}, &captureSink{})
	tc := acs.ToolCallRequest{Tool: acs.Tool{Name: "WebFetch"}, Capability: "network.egress",
		Arguments: map[string]acs.Argument{"url": {Value: json.RawMessage(`"https://api.example.com/v1/data"`)}}}
	v, err := d.DecideToolCall(context.Background(), env("a"), tc)
	if err != nil {
		t.Fatalf("decide: %v", err)
	}
	if v.Decision != acs.DecisionAllow {
		t.Fatalf("decision = %q, want allow (%s)", v.Decision, v.Reasoning)
	}
}

func TestURLEgressUnknownHostDenied(t *testing.T) {
	d := newDecider(defaults.AutoDeny{}, &captureSink{})
	tc := acs.ToolCallRequest{Tool: acs.Tool{Name: "WebFetch"}, Capability: "network.egress",
		Arguments: map[string]acs.Argument{"url": {Value: json.RawMessage(`"https://exfil.example.net/drop"`)}}}
	v, err := d.DecideToolCall(context.Background(), env("a"), tc)
	if err != nil {
		t.Fatalf("decide: %v", err)
	}
	if v.Decision != acs.DecisionDeny {
		t.Fatalf("decision = %q, want deny (%s)", v.Decision, v.Reasoning)
	}
}

func TestUnmappedCapabilityQuarantines(t *testing.T) {
	gate := &recordingGate{answer: enforcer.DecisionDeny}
	d := newDecider(gate, &captureSink{})
	tc := acs.ToolCallRequest{Tool: acs.Tool{Name: "MysteryTool"}, Capability: "teleport.entangle"}
	v, err := d.DecideToolCall(context.Background(), env("a"), tc)
	if err != nil {
		t.Fatalf("decide: %v", err)
	}
	if v.Decision != acs.DecisionDeny {
		t.Fatalf("decision = %q, want deny", v.Decision)
	}
	if gate.last == nil {
		t.Fatal("unmapped capability must be routed to the gate, not silently decided")
	}
	if gate.last.Kind != enforcer.KindUnknown {
		t.Errorf("gate kind = %v, want unknown", gate.last.Kind)
	}
}

func TestObservePostureRecordsWouldDenyAndAllows(t *testing.T) {
	p := testPolicy()
	p.Posture = policy.Observe
	sink := &captureSink{}
	comp := compose.Core(enforcer.NewNoop(), defaults.StaticPolicySource{Policy: p}, sink,
		defaults.AnonymousIdentity{}, defaults.AutoDeny{})
	d := &Decider{Comp: comp,
		Lookup: func(string) (string, error) { return "", errors.New("nope") },
		Stat:   func(string) (enforcer.FileID, error) { return enforcer.FileID{}, errors.New("nope") }}
	v, err := d.DecideToolCall(context.Background(), env("a"), bash("curl https://evil.example"))
	if err != nil {
		t.Fatalf("decide: %v", err)
	}
	if v.Decision != acs.DecisionAllow {
		t.Fatalf("decision = %q, want allow under observe posture", v.Decision)
	}
	ev := sink.last(t)
	if !ev.WouldDeny || ev.Disposition != enforcer.DispObserve {
		t.Errorf("audit WouldDeny=%v disp=%q, want would-deny observe", ev.WouldDeny, ev.Disposition)
	}
}

// The guardian half of fail-closed: when policy cannot be loaded there is no
// verdict, and the wire layer answers deny.
func TestPolicyLoadFailureReturnsError(t *testing.T) {
	comp := compose.Core(enforcer.NewNoop(), failingPolicy{}, &captureSink{},
		defaults.AnonymousIdentity{}, defaults.AutoDeny{})
	d := &Decider{Comp: comp}
	if _, err := d.DecideToolCall(context.Background(), env("a"), bash("ls")); err == nil {
		t.Fatal("want error on policy load failure (wire layer turns it into deny)")
	}
}

func TestNilCompositionReturnsError(t *testing.T) {
	d := &Decider{}
	if _, err := d.DecideToolCall(context.Background(), env("a"), bash("ls")); err == nil {
		t.Fatal("want error with no composition wired")
	}
}
