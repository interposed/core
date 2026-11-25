// Package guardian backs the acs-go Decider with the interposed decision core:
// it maps an ACS tool-call onto the same policy, identity, consent, and audit
// seams the kernel enforcer path uses, so the cooperative hook and the syscall
// reach one verdict. The wire lives in acs-go; this package is the bridge.
//
// Mapping, by the payload's capability discriminator (with fallbacks):
//
//	process.*    (or raw_command / a "command" argument)  -> policy.DecideExec
//	network.*    ("url" argument, else "host"+"port")     -> DecideURL / DecideEgress
//	filesystem.* ("path"-like argument; .read not gated)  -> DecideFileWrite
//	anything else                                          -> quarantine (fail-closed)
//
// A policy quarantine is resolved through the ApprovalGate (the human gate in
// the composed stack): the ACS ask flow, answered by our approver rather than
// bounced to the host. Observe posture records a would-deny and allows, exactly
// as the kernel path does. Every verdict is emitted to the AuditSink.
package guardian

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	gopath "path"
	"strconv"
	"strings"
	"syscall"
	"time"

	acs "github.com/interposed/acs-go/pkg/acs"
	"github.com/interposed/engine/compose"
	"github.com/interposed/engine/enforcer"
	"github.com/interposed/engine/policy"
	"github.com/interposed/engine/seam"
)

// DefaultAskTimeout caps a consent ceremony when the Decider has none set. The
// gate honors context cancellation; on expiry the verdict is deny, fail-closed.
const DefaultAskTimeout = 60 * time.Second

// askTimeout resolves the live ceremony window: AskTimeoutFn when set, else the
// static AskTimeout, else the default.
func (d *Decider) askTimeout() time.Duration {
	if d.AskTimeoutFn != nil {
		if t := d.AskTimeoutFn(); t > 0 {
			return t
		}
	}
	if d.AskTimeout > 0 {
		return d.AskTimeout
	}
	return DefaultAskTimeout
}

// Decider implements acs.Decider over a compose.Composition. Zero-value seams
// fail closed: a nil composition or a failing policy load is an error (which
// the acs-go guardian turns into a deny), and a quarantine with no approver is
// denied by the gate itself.
type Decider struct {
	Comp *compose.Composition

	// AskTimeout bounds the consent ceremony for one quarantined action.
	// Zero means DefaultAskTimeout.
	AskTimeout time.Duration

	// AskTimeoutFn, when set, supplies the ceremony window live on each decision
	// (it overrides AskTimeout). A host that lets an operator change the hold
	// timeout at runtime points this at that live value, so the ACS ask and the
	// kernel hold share one timeout without rebuilding the Decider.
	AskTimeoutFn func() time.Duration

	// AskPassthrough, when true, returns the ACS "ask" disposition for a
	// quarantined action instead of resolving it on the composition's own
	// ApprovalGate, delegating the ceremony to the host's UI. The default is
	// false: the gate (hardware consent in the composed stack) is the approver.
	AskPassthrough bool

	// DeferHolds, when true, answers a quarantined action with the ACS
	// "defer" disposition instead of holding the connection open for a
	// ceremony: defer_details names human_approval as the resolution method,
	// AskTimeout as the window, and deny as the timeout decision, per the
	// published defer-details schema. For a host that cannot block (a batch
	// shim, a queue) while an approval lands out-of-band (a preauth grant, an
	// operator approval) and the retry succeeds. Takes precedence over
	// AskPassthrough; the CLI refuses both together to keep the deployment's
	// story unambiguous. Under a guard-posture policy neither fires: guard
	// hardens the hold to a deny before any resolution path is consulted.
	DeferHolds bool

	// Lookup resolves a bare command name against PATH. Nil means exec.LookPath.
	// Swappable so tests decide the world they run in.
	Lookup func(string) (string, error)

	// Stat returns the stable file identity for a path. Nil means a real stat.
	Stat func(string) (enforcer.FileID, error)
}

var _ acs.Decider = (*Decider)(nil)

// DecideToolCall maps one steps/toolCallRequest through the decision core.
// A returned error means no verdict could be reached; the acs-go guardian
// answers that with a fail-closed deny.
func (d *Decider) DecideToolCall(ctx context.Context, env *acs.Request, tc acs.ToolCallRequest) (acs.Verdict, error) {
	if d.Comp == nil {
		return acs.Verdict{}, fmt.Errorf("guardian: no composition wired")
	}
	pol, err := d.Comp.Policy.Load(ctx)
	if err != nil {
		return acs.Verdict{}, fmt.Errorf("guardian: policy load: %w", err)
	}
	pol.Normalize()

	pr := d.resolveIdentity(ctx, env)

	// Two-plane selection + supervision composition (enforcement-model.md §0-2),
	// resolved AFTER identity. A VERIFIED agent is governed by the AGENT plane: its
	// own signed mandate heads a chain that also carries every supervisor's mandate
	// up the line, and the effective verdict + governing posture are the MOST
	// RESTRICTIVE over that chain - so a subagent can never exceed any supervisor
	// (INV-3, no-widen), and a mandate-less subagent inherits its supervisors'
	// ceiling. Everyone else (unidentified/manual, or a verified agent with no
	// mandate anywhere in its chain) is governed by the MACHINE plane. A bare
	// claimed agent_id with no verified token is NOT an identity, so it can never
	// borrow a mandate (INV-1/2). Under the legacy agent-managed machine posture, a
	// machine-plane caller gets the guard floor (deny unknowns).
	var chain []*policy.Policy
	if pr.Verified && d.Comp.Agents != nil {
		chain = agentChain(d.Comp.Agents, pr)
	}
	switch {
	case len(chain) > 0:
		pol = chain[0] // agent plane: the governing mandate heads the chain
	case pol.Posture == policy.AgentManaged:
		pol = guardFloor()
	}
	pol.Normalize()

	cl := d.classify(pol, tc)

	// Compose the rest of the supervision chain onto the head verdict: a stricter
	// ancestor verdict replaces it, and the governing posture rises to the
	// strictest in the chain (so a Guard supervisor binds even an Observe subagent).
	governPosture := pol.Posture
	for _, anc := range chainTail(chain) {
		anc.Normalize()
		if ac := d.classify(anc, tc); policy.ActionStricter(ac.act, cl.act) {
			ac.rule = "supervisor ceiling: " + ac.rule
			cl = ac
		}
		governPosture = policy.StricterPosture(governPosture, anc.Posture)
	}

	// Task scope: a verified principal's token may carry a scope - the envelope
	// a Person Server granted for this task. When present it caps capability on
	// top of policy: an allow for a capability the scope does not grant becomes
	// an out-of-scope deny, so an off-task action is refused even where policy
	// would permit it. An empty scope (for example a self-issued internal token
	// that declared none) imposes no cap; policy alone governs.
	if sc := pr.Attrs["scope"]; sc != "" && cl.act == policy.Allow {
		if req := scopeForKind(cl.kind); req != "" && !scopeGrants(sc, req) {
			cl.act = policy.Deny
			cl.rule = "out of task scope: " + req + " not granted by [" + sc + "]"
		}
	}

	// Guard posture: denies block exactly as in enforce, but a would-be
	// quarantine hardens to a silent deny - no consent ceremony, no "ask".
	// Policy verdicts already arrive hardened (policy.harden); this covers the
	// classifier's own holds (shell metacharacters, unmapped capabilities,
	// capability/argument mismatches), which must not promise a ceremony that
	// guard will never run.
	if governPosture == policy.Guard && cl.act == policy.Quarantine {
		cl.act = policy.Deny
		if !strings.HasSuffix(cl.rule, "(guard)") {
			cl.rule += " (guard)"
		}
	}

	// Observe posture: a would-be deny or quarantine is recorded and allowed
	// through, mirroring the kernel path's observe mode.
	if governPosture == policy.Observe && cl.act != policy.Allow {
		d.audit(ctx, env, tc, cl, pr, enforcer.DispObserve, true)
		return acs.Verdict{
			Decision:    acs.DecisionAllow,
			Reasoning:   "observe posture: would " + string(cl.act) + " (" + cl.rule + ")",
			ReasonCodes: []string{"observe_posture", "would_" + string(cl.act)},
		}, nil
	}

	switch cl.act {
	case policy.Allow:
		d.audit(ctx, env, tc, cl, pr, enforcer.DispAllow, false)
		return acs.Verdict{
			Decision:   acs.DecisionAllow,
			Reasoning:  cl.rule,
			PolicyRefs: refs(pol, cl.rule),
		}, nil

	case policy.Deny:
		d.audit(ctx, env, tc, cl, pr, enforcer.DispDeny, false)
		return acs.Verdict{
			Decision:    acs.DecisionDeny,
			Reasoning:   "blocked by policy: " + cl.rule,
			ReasonCodes: []string{"policy_deny"},
			PolicyRefs:  refs(pol, cl.rule),
		}, nil

	default: // policy.Quarantine: not in allow or deny, held fail-closed.
		if d.DeferHolds {
			timeout := d.askTimeout()
			d.audit(ctx, env, tc, cl, pr, enforcer.DispQuarantine, false)
			return acs.Verdict{
				Decision:    acs.DecisionDefer,
				Reasoning:   "held for out-of-band approval: " + cl.rule,
				ReasonCodes: []string{"quarantined", "deferred"},
				PolicyRefs:  refs(pol, cl.rule),
				DeferDetails: &acs.DeferDetails{
					Reason:              "pending_dependency",
					ResolutionMethod:    "human_approval",
					ResolutionTimeoutMS: int(timeout.Milliseconds()),
					TimeoutDecision:     acs.DecisionDeny,
				},
			}, nil
		}
		if d.AskPassthrough {
			d.audit(ctx, env, tc, cl, pr, enforcer.DispQuarantine, false)
			return acs.Verdict{
				Decision:    acs.DecisionAsk,
				Reasoning:   "quarantined pending approval: " + cl.rule,
				ReasonCodes: []string{"quarantined"},
				PolicyRefs:  refs(pol, cl.rule),
			}, nil
		}
		return d.resolveAsk(ctx, env, tc, cl, pol, pr)
	}
}

// resolveAsk runs the consent ceremony for a quarantined action on the
// composition's ApprovalGate and returns the final verdict. Timeout, error, and
// no-approver all land on deny.
func (d *Decider) resolveAsk(ctx context.Context, env *acs.Request, tc acs.ToolCallRequest, cl classified, pol *policy.Policy, pr seam.Principal) (acs.Verdict, error) {
	timeout := d.askTimeout()
	actx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	dec, err := d.Comp.Approval.Decide(actx, seam.ApprovalRequest{
		Principal: pr,
		Kind:      cl.kind,
		Target:    cl.target,
		Reason:    cl.rule,
	})
	if err != nil || dec != enforcer.DecisionAllow {
		d.audit(ctx, env, tc, cl, pr, enforcer.DispDeny, false)
		reason := "quarantined and not approved: " + cl.rule
		if err != nil {
			reason = "quarantined; consent gate error (fail-closed): " + cl.rule
		}
		return acs.Verdict{
			Decision:    acs.DecisionDeny,
			Reasoning:   reason,
			ReasonCodes: []string{"quarantined", "consent_denied"},
			PolicyRefs:  refs(pol, cl.rule),
		}, nil
	}
	d.audit(ctx, env, tc, cl, pr, enforcer.DispAllow, false)
	return acs.Verdict{
		Decision:    acs.DecisionAllow,
		Reasoning:   "quarantined and approved by the consent gate: " + cl.rule,
		ReasonCodes: []string{"quarantined", "approved_by_consent"},
		PolicyRefs:  refs(pol, cl.rule),
	}, nil
}

// scopeForKind maps a classified action to the scope token a task envelope must
// grant for it. Unknown kinds require no scope (the policy still governs them).
func scopeForKind(k enforcer.EventKind) string {
	switch k {
	case enforcer.KindExec:
		return "exec"
	case enforcer.KindConnect:
		return "egress"
	case enforcer.KindFileWrite, enforcer.KindFileDelete:
		return "file:write"
	case enforcer.KindFileOpen:
		return "file:read"
	default:
		return ""
	}
}

// scopeGrants reports whether a space-separated scope set grants the required
// scope: an exact token, a prefix grant ("file" grants "file:write"), or "*".
func scopeGrants(scope, required string) bool {
	for _, s := range strings.Fields(scope) {
		if s == "*" || s == required {
			return true
		}
		if i := strings.IndexByte(required, ':'); i > 0 && s == required[:i] {
			return true
		}
	}
	return false
}

// guardFloor denies unknowns silently: guard posture with deny defaults. It is
// what a caller with no policy of its own gets under agent-managed.
func guardFloor() *policy.Policy {
	return &policy.Policy{
		Version: 1, Name: "guard-floor", Posture: policy.Guard,
		Defaults: policy.Defaults{Exec: policy.Deny, FileWrite: policy.Deny, Egress: policy.Deny},
	}
}

// agentChain returns the supervision chain governing pr, most-specific first. A
// source that implements AgentChainSource gives the whole chain; otherwise it is
// the single-mandate chain of AgentPolicyFor(pr), preserving prior behavior. An
// empty result means no agent-plane mandate (the machine plane governs).
func agentChain(src seam.AgentPolicySource, pr seam.Principal) []*policy.Policy {
	if cs, ok := src.(seam.AgentChainSource); ok {
		return cs.AgentChain(pr)
	}
	if m := src.AgentPolicyFor(pr); m != nil {
		return []*policy.Policy{m}
	}
	return nil
}

// chainTail is the ancestor mandates to compose onto the head verdict (the chain
// beyond its most-specific element).
func chainTail(chain []*policy.Policy) []*policy.Policy {
	if len(chain) < 2 {
		return nil
	}
	return chain[1:]
}

func (d *Decider) resolveIdentity(ctx context.Context, env *acs.Request) seam.Principal {
	var subj seam.Subject
	cred := strings.TrimSpace(acs.Credential(ctx))
	if t, ok := strings.CutPrefix(cred, "Bearer "); ok {
		cred = strings.TrimSpace(t)
	}
	if cred != "" {
		subj.SignedToken = []byte(cred)
	}
	pr, err := d.Comp.Identity.Resolve(ctx, subj)
	if err != nil {
		pr = seam.Anonymous(0)
	}
	if pr.Attrs == nil {
		pr.Attrs = map[string]string{}
	}
	// The envelope's self-declared identity is recorded for audit, never
	// trusted: it does not become the principal's ID or Verified state.
	pr.Attrs["acs_agent_id"] = env.Params.Metadata.AgentID
	pr.Attrs["acs_session_id"] = env.Params.Metadata.SessionID
	return pr
}

// classified is one tool call mapped onto the decision core's vocabulary.
type classified struct {
	kind   enforcer.EventKind
	target string
	argv   []string
	act    policy.Action
	rule   string
}

// classify maps the payload onto a policy decision. The DECLARED capability
// selects the gate; argument-shape inference runs only when no capability was
// declared, so a decoy "command" argument cannot divert a write or an egress to
// the weaker exec gate (audit finding
// core/guardian:classify:command-argument-precedence-skips-capability-gate).
// A capability that arrives bundled with a raw command is a mismatch and is
// held for consent. Unknown shapes land on quarantine, never on allow.
func (d *Decider) classify(pol *policy.Policy, tc acs.ToolCallRequest) classified {
	capa := strings.ToLower(tc.Capability)
	switch {
	case strings.HasPrefix(capa, "process."):
		return d.classifyExec(pol, tc)
	case strings.HasPrefix(capa, "network."), strings.HasPrefix(capa, "filesystem."):
		if tc.RawCommand != "" {
			return classified{kind: enforcer.KindUnknown, target: sanitizeLabel(tc.Tool.Name),
				act:  policy.Quarantine,
				rule: "capability/arguments mismatch: raw_command bundled with " + sanitizeLabel(capa) + " (held for consent)"}
		}
		if strings.HasPrefix(capa, "network.") {
			return classifyNetwork(pol, tc)
		}
		return classifyFile(pol, tc, capa)
	case capa == "" && (tc.RawCommand != "" || argString(tc, "command", "cmd") != ""):
		// Infer exec only when no capability was declared at all.
		return d.classifyExec(pol, tc)
	default:
		return classified{
			kind:   enforcer.KindUnknown,
			target: sanitizeLabel(tc.Tool.Name),
			act:    policy.Quarantine,
			rule:   "unmapped capability " + sanitizeLabel(strings.TrimSpace(tc.Capability+" "+tc.Tool.Name)),
		}
	}
}

// newAuditID mints a random event id for envelopes that carry none (the
// protocol wrappings); crypto/rand so ids cannot collide by sender choice.
func newAuditID() string {
	var b [12]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "acs-unidentified"
	}
	return "acs-" + hex.EncodeToString(b[:])
}

// sanitizeLabel keeps attacker-supplied strings printable wherever they enter
// rule text, consent prompts, or logs: control bytes (terminal escapes, CR/LF)
// become '.' so envelope content can never restructure what a human or a log
// consumer sees (audit finding humangate:tty-approver:unsanitized-detail-
// terminal-escape, source half).
func sanitizeLabel(s string) string {
	return strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return '.'
		}
		return r
	}, s)
}

// classifyExec decides a command execution. The command line is taken from
// raw_command (or a "command" argument), split on whitespace: good enough to
// name the binary for a simple single command, and anything it cannot name
// lands on quarantine or the unlinked-binary deny, never on allow. A line
// containing shell control characters is MORE than one simple command: the
// host executes the whole line through a shell, so a verdict derived from
// argv[0] alone would cover binaries this function never examined (audit
// finding core/guardian:classifyExec:argv0-whitespace-split-shell-metachar-
// bypass). Such lines are held for consent, fail-closed.
func (d *Decider) classifyExec(pol *policy.Policy, tc acs.ToolCallRequest) classified {
	cmdline := tc.RawCommand
	if cmdline == "" {
		cmdline = argString(tc, "command", "cmd")
	}
	if shellControl(cmdline) {
		return classified{kind: enforcer.KindExec, target: sanitizeLabel(strings.TrimSpace(cmdline)),
			act: policy.Quarantine, rule: "exec: compound or shell-metacharacter command (held for consent)"}
	}
	argv := strings.Fields(cmdline)
	if len(argv) == 0 {
		return classified{kind: enforcer.KindExec, target: tc.Tool.Name,
			act: policy.Quarantine, rule: "exec: empty command"}
	}
	path := argv[0]
	if !strings.Contains(path, "/") {
		if resolved, err := d.lookup(path); err == nil {
			path = resolved
		}
	}
	path = gopath.Clean(path)
	id, _ := d.stat(path)
	act, rule := pol.DecideExec(id, path)
	return classified{kind: enforcer.KindExec, target: path, argv: argv, act: act, rule: rule}
}

func classifyNetwork(pol *policy.Policy, tc acs.ToolCallRequest) classified {
	if u := argString(tc, "url", "uri"); u != "" {
		act, rule := pol.DecideURL(u)
		return classified{kind: enforcer.KindConnect, target: u, act: act, rule: rule}
	}
	host := argString(tc, "host", "hostname", "address")
	port := argInt(tc, "port")
	if host != "" {
		act, rule := pol.DecideEgress(nil, port, host)
		target := host
		if port > 0 {
			target = fmt.Sprintf("%s:%d", host, port)
		}
		return classified{kind: enforcer.KindConnect, target: target, act: act, rule: rule}
	}
	return classified{kind: enforcer.KindConnect, target: tc.Tool.Name,
		act: policy.Quarantine, rule: "network: no url or host argument"}
}

// shellControl reports whether cmdline contains shell metacharacters that make
// it more than one simple command (operators, separators, substitution,
// redirection, quoting, or expansion). Such a line cannot be named by argv[0].
func shellControl(cmdline string) bool {
	return strings.ContainsAny(cmdline, ";&|<>(){}`$\\\"'*?~\n\r")
}

func classifyFile(pol *policy.Policy, tc acs.ToolCallRequest, capa string) classified {
	p := argString(tc, "path", "file_path", "notebook_path", "file", "filename", "target")
	if p == "" {
		return classified{kind: enforcer.KindFileWrite, target: sanitizeLabel(tc.Tool.Name),
			act: policy.Quarantine, rule: "file: no path argument"}
	}
	// Lexical normalization before any policy consult, mirroring classifyExec:
	// "/work/../etc/x" must be judged as "/etc/x" (audit finding
	// enforcer/policy:DecideFileWrite:no-lexical-normalization-traversal;
	// DecideFileWrite/DecideFileRead now also Clean, this is defense in depth).
	p = gopath.Clean(p)
	if strings.HasSuffix(capa, ".read") {
		// Reads are not write-gated (coercive-lite is write+egress governance),
		// but the Confidential read-seal is policy the guardian must honor: in
		// a guardian-only deployment this verdict is the host's final
		// permission (audit finding core/guardian:classifyFile:read-suffix-
		// allows-without-consulting-confidential-seal).
		act, rule := pol.DecideFileRead(p)
		return classified{kind: enforcer.KindFileOpen, target: p, act: act, rule: rule}
	}
	kind := enforcer.KindFileWrite
	if strings.HasSuffix(capa, ".delete") {
		kind = enforcer.KindFileDelete
	}
	act, rule := pol.DecideFileWrite(p)
	return classified{kind: kind, target: p, act: act, rule: rule}
}

// audit emits the decision to the composition's sink. Best-effort by the sink
// contract (buffer or drop, never block): a sink failure never changes a
// verdict, the same as the kernel path. The record carries BOTH identities,
// distinguishably: the resolved principal (verified subject, or the honest
// anonymous id, plus auth_error when a presented token failed) and the
// envelope's self-declared ids under claimed_* keys that mark them as claims
// (audit finding core:acs-audit:self-declared-agent-id-attribution).
func (d *Decider) audit(ctx context.Context, env *acs.Request, tc acs.ToolCallRequest, cl classified, pr seam.Principal, disp enforcer.Disposition, wouldDeny bool) {
	if d.Comp.Audit == nil {
		return
	}
	raw := map[string]string{
		"source":             "acs",
		"acs_method":         env.Method,
		"claimed_agent_id":   env.Params.Metadata.AgentID,
		"claimed_session_id": env.Params.Metadata.SessionID,
		"request_id":         env.Params.RequestID,
		"principal_id":       pr.ID,
		"principal_verified": strconv.FormatBool(pr.Verified),
	}
	if e := pr.Attrs["auth_error"]; e != "" {
		raw["auth_error"] = e
	}
	id := env.Params.RequestID
	if id == "" {
		// The documented protocol wrappings carry no AcsParams, so every
		// MCP/A2A decision would land here with an empty event id and empty
		// claimed attribution (run-5 finding: protocol-envelope-empty-
		// acsparams-attribution). Synthesize an id so the event still joins
		// to the wire exchange; the acs_method key above names the surface,
		// and attribution to the actor rides the resolved principal.
		id = newAuditID()
		raw["request_id_synthesized"] = "true"
	}
	_ = d.Comp.Audit.Emit(ctx, &enforcer.Event{
		ID:          id,
		Kind:        cl.kind,
		Process:     tc.Tool.Name,
		ProcArgs:    cl.argv,
		Disposition: disp,
		Target:      cl.target,
		At:          time.Now(),
		WouldDeny:   wouldDeny,
		Raw:         raw,
	})
}

func (d *Decider) lookup(name string) (string, error) {
	if d.Lookup != nil {
		return d.Lookup(name)
	}
	return exec.LookPath(name)
}

func (d *Decider) stat(path string) (enforcer.FileID, error) {
	if d.Stat != nil {
		return d.Stat(path)
	}
	return statFileID(path)
}

// statFileID reads the stable filesystem identity of path, the same key the
// kernel enforcer matches on. Zero on any error (and DecideExec treats a zero
// identity fail-closed).
func statFileID(path string) (enforcer.FileID, error) {
	fi, err := os.Stat(path)
	if err != nil {
		return enforcer.FileID{}, err
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		return enforcer.FileID{}, fmt.Errorf("guardian: no stat identity for %s", path)
	}
	return enforcer.FileID{Dev: uint64(st.Dev), Ino: uint64(st.Ino)}, nil
}

// refs names the policy and matched rule on a verdict.
func refs(pol *policy.Policy, rule string) []acs.PolicyRef {
	name := pol.Name
	if name == "" {
		name = "interposed-policy"
	}
	return []acs.PolicyRef{{PolicyName: name, RuleID: rule}}
}

// argString returns the first present string-valued argument among names.
func argString(tc acs.ToolCallRequest, names ...string) string {
	for _, n := range names {
		if a, ok := tc.Arguments[n]; ok {
			var s string
			if err := json.Unmarshal(a.Value, &s); err == nil && s != "" {
				return s
			}
		}
	}
	return ""
}

// argInt returns the first present integer-valued argument among names, 0 if
// none (DecideEgress treats port 0 as any). Strict parsing: a string with
// trailing garbage ("443xyz") or an out-of-range value is 0, never a partial
// read, so the port the policy judges is the port a dialer would use (run-4
// hardening note).
func argInt(tc acs.ToolCallRequest, names ...string) int {
	for _, n := range names {
		if a, ok := tc.Arguments[n]; ok {
			var i int
			if err := json.Unmarshal(a.Value, &i); err == nil && i > 0 && i <= 65535 {
				return i
			}
			var s string
			if err := json.Unmarshal(a.Value, &s); err == nil {
				if j, err := strconv.Atoi(strings.TrimSpace(s)); err == nil && j > 0 && j <= 65535 {
					return j
				}
			}
		}
	}
	return 0
}
