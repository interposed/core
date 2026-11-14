//go:build unix

// The ACS front door: `interposed guardian` serves the OWASP Agent Control
// Standard wire over the composed decision core, and `interposed acs-hook` is
// the Claude Code PreToolUse shim that sends hook payloads to a running
// guardian and maps the disposition back.
//
// Both are fail-closed: the guardian denies when it cannot decide, and the shim
// denies when the guardian is unreachable (the reference implementation's
// default is the opposite). The shim gates only the tools it can classify; for
// an unmapped tool it emits nothing and leaves the host's normal permission
// flow in charge rather than pretending to a verdict.
package main

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"sync"
	"time"

	aauth "github.com/aauth-dev/aauth-go"
	acs "github.com/interposed/acs-go/pkg/acs"
	interposed "github.com/interposed/core"
	"github.com/interposed/core/adapters"
	"github.com/interposed/core/guardian"
	"github.com/interposed/engine/enforcer"
	"github.com/interposed/engine/seam/defaults"
	"github.com/interposed/human-gate/coregate"
)

// guardianCmd serves the ACS guardian on a local address.
func guardianCmd(args []string) int {
	fs := flag.NewFlagSet("guardian", flag.ContinueOnError)
	policyPath := fs.String("policy", "", "path to a policy YAML file (required)")
	policyPubkey := fs.String("policy-pubkey", "", "require the policy to carry a valid detached ed25519 signature (<policy>.sig) verifying against this PEM public key; refuse to start otherwise")
	addr := fs.String("addr", "127.0.0.1:8787", "listen address")
	askTimeout := fs.Duration("ask-timeout", guardian.DefaultAskTimeout, "cap on one consent ceremony")
	askPassthrough := fs.Bool("ask-passthrough", false, "return ACS \"ask\" instead of resolving consent on the local gate")
	deferHolds := fs.Bool("defer-holds", false, "return ACS \"defer\" for a quarantined action (resolution human_approval, timeout decision deny) instead of holding the connection for a ceremony; for non-blocking hosts with an out-of-band approval plane")
	traceOCSF := fs.String("trace-ocsf", "", "write the ACS-Trace OCSF stream (normative step + decision events, one JSON line each) to this file; \"-\" means stdout")
	resource := fs.String("resource", "", "aauth resource identifier this guardian represents (token audience)")
	aauthIssuer := fs.String("aauth-issuer", "", "trusted aauth issuer (with --aauth-jwks)")
	aauthJWKS := fs.String("aauth-jwks", "", "path to the trusted issuer's JWKS file")
	hmacKeyID := fs.String("hmac-key-id", "", "key_id for envelope HMAC verification (with --hmac-secret-file)")
	hmacSecretFile := fs.String("hmac-secret-file", "", "file holding the shared secret for envelope HMAC verification")
	sigKeyID := fs.String("sig-pubkey-id", "", "key_id for asymmetric envelope verification (with --sig-pubkey-file)")
	sigPubFile := fs.String("sig-pubkey-file", "", "PEM PKIX public key (P-256 ECDSA or RSA) for ACS-Crypto envelope verification")
	requireSig := fs.Bool("require-signature", false, "refuse any envelope without a valid signature")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if *policyPath == "" {
		fmt.Fprintln(os.Stderr, "interposed guardian: --policy is required")
		return 2
	}

	id := adapters.AAuthIdentity{Resource: *resource}
	identityNote := "aauth (no trust anchor: principals resolve unverified)"
	if (*aauthIssuer != "") != (*aauthJWKS != "") {
		// Half a trust anchor silently serving unverified principals is the
		// kind of misconfiguration an operator misreads; refuse it the same
		// way --require-signature without keys is refused.
		fmt.Fprintln(os.Stderr, "interposed guardian: --aauth-issuer and --aauth-jwks must be set together")
		return 2
	}
	if *aauthIssuer != "" && *aauthJWKS != "" {
		data, err := os.ReadFile(*aauthJWKS)
		if err != nil {
			fmt.Fprintf(os.Stderr, "interposed guardian: read jwks: %v\n", err)
			return 1
		}
		var jwks aauth.JWKS
		if err := json.Unmarshal(data, &jwks); err != nil {
			fmt.Fprintf(os.Stderr, "interposed guardian: parse jwks: %v\n", err)
			return 1
		}
		id.Verify = aauth.AuthTokenVerifyOptions{TokenVerifyOptions: aauth.TokenVerifyOptions{
			Resolver: aauth.StaticResolver{*aauthIssuer: jwks},
		}}
		identityNote = "aauth (issuer " + *aauthIssuer + ", pinned JWKS)"
	}

	// The guardian's policy is pinned at startup: a live rewrite of the file
	// never changes verdicts (it is detected and warned about instead), and with
	// --policy-pubkey the pinned policy must carry a valid detached signature.
	var pubPEM []byte
	policyNote := "pinned at startup (unsigned local file)"
	if *policyPubkey != "" {
		var err error
		if pubPEM, err = os.ReadFile(*policyPubkey); err != nil {
			fmt.Fprintf(os.Stderr, "interposed guardian: policy pubkey: %v\n", err)
			return 1
		}
		policyNote = "pinned at startup, signature VERIFIED against " + *policyPubkey
	}
	src, err := interposed.PinPolicy(*policyPath, pubPEM, os.Stderr)
	if err != nil {
		fmt.Fprintf(os.Stderr, "interposed guardian: %v\n", err)
		return 1
	}
	comp := interposed.AssembleWith(src, enforcer.NewNoop(), id, coregate.Gate{})
	if err := comp.Validate(); err != nil {
		fmt.Fprintf(os.Stderr, "interposed guardian: %v\n", err)
		return 1
	}
	if *askPassthrough && *deferHolds {
		fmt.Fprintln(os.Stderr, "interposed guardian: --ask-passthrough and --defer-holds are two different answers to the same hold; pick one")
		return 2
	}
	dec := &guardian.Decider{Comp: comp, AskTimeout: *askTimeout, AskPassthrough: *askPassthrough, DeferHolds: *deferHolds}

	g := acs.New(dec)
	g.RequireSignature = *requireSig
	if *traceOCSF != "" {
		if *traceOCSF == "-" {
			// stdout is ALSO the composition's audit stream. Two independent
			// JSONL producers on one pipe fd interleave past PIPE_BUF, so
			// both go through one mutex-guarded line writer (run-5 finding:
			// trace-ocsf-stdout:unsynchronized-interleaved-jsonl-writers).
			shared := &lineWriter{w: os.Stdout}
			g.Trace = shared
			comp.Audit = defaults.NewOCSFSink(shared)
		} else {
			f, err := os.OpenFile(*traceOCSF, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
			if err != nil {
				fmt.Fprintf(os.Stderr, "interposed guardian: trace-ocsf: %v\n", err)
				return 1
			}
			defer f.Close()
			g.Trace = f
		}
		g.Profiles = append(g.Profiles, "ACS-Trace")
	}
	sigNote := "off (transport only)"
	if (*hmacKeyID == "") != (*hmacSecretFile == "") {
		fmt.Fprintln(os.Stderr, "interposed guardian: --hmac-key-id and --hmac-secret-file must be set together")
		return 2
	}
	if *hmacKeyID != "" && *hmacSecretFile != "" {
		secret, err := os.ReadFile(*hmacSecretFile)
		if err != nil {
			fmt.Fprintf(os.Stderr, "interposed guardian: read hmac secret: %v\n", err)
			return 1
		}
		g.HMACKeys = acs.HMACKeys{*hmacKeyID: secret}
		sigNote = "HMAC-SHA256 (key_id " + *hmacKeyID + ")"
	}
	if (*sigKeyID == "") != (*sigPubFile == "") {
		fmt.Fprintln(os.Stderr, "interposed guardian: --sig-pubkey-id and --sig-pubkey-file must be set together")
		return 2
	}
	if *sigKeyID != "" {
		pemBytes, err := os.ReadFile(*sigPubFile)
		if err != nil {
			fmt.Fprintf(os.Stderr, "interposed guardian: read sig pubkey: %v\n", err)
			return 1
		}
		pub, err := loadSigPublicKey(pemBytes)
		if err != nil {
			fmt.Fprintf(os.Stderr, "interposed guardian: %v\n", err)
			return 1
		}
		g.PublicKeys = acs.VerificationKeys{*sigKeyID: pub}
		if sigNote == "off (transport only)" {
			sigNote = "asymmetric (key_id " + *sigKeyID + ")"
		} else {
			sigNote += " + asymmetric (key_id " + *sigKeyID + ")"
		}
	}
	if *requireSig {
		if g.HMACKeys == nil && g.PublicKeys == nil {
			// Required but no key configured: everything would be refused. Say
			// so plainly rather than serving a guardian that denies all.
			fmt.Fprintln(os.Stderr, "interposed guardian: --require-signature needs a verification key (--hmac-* or --sig-pubkey-*)")
			return 2
		}
		sigNote += ", required"
	}

	// Pre-dispatch refusals (bad signature, oversized, unparseable) would
	// otherwise leave no record in any stream - exactly the traffic an
	// investigator wants (run-5 finding: signature-rejected-gate-deny-
	// bypasses-trace-and-audit). Record them in the audit stream.
	g.OnRefused = func(env *acs.Request, reason string) {
		ev := &enforcer.Event{
			ID:          "acs-refused",
			Kind:        enforcer.KindUnknown,
			Process:     "acs:wire",
			Disposition: enforcer.DispDeny,
			Target:      reason,
			At:          time.Now(),
		}
		raw := map[string]string{"source": "acs", "refused": "pre-dispatch", "reason": reason}
		if env != nil {
			raw["acs_method"] = env.Method
			raw["claimed_agent_id"] = env.Params.Metadata.AgentID
			raw["claimed_session_id"] = env.Params.Metadata.SessionID
			raw["request_id"] = env.Params.RequestID
		}
		ev.Raw = raw
		_ = comp.Audit.Emit(context.Background(), ev)
	}

	mux := http.NewServeMux()
	mux.Handle("/acs", g)
	// Banner on stderr: stdout is the OCSF audit stream (JSON lines) and must
	// stay machine-parseable (run-4 hardening note).
	fmt.Fprintf(os.Stderr, "interposed guardian listening at http://%s/acs\n", *addr)
	fmt.Fprintln(os.Stderr, "failure posture: deny (fail-closed, always)")
	fmt.Fprintln(os.Stderr, "policy: "+policyNote)
	fmt.Fprintln(os.Stderr, "identity: "+identityNote)
	fmt.Fprintln(os.Stderr, "envelope signatures: "+sigNote)

	srv := &http.Server{Addr: *addr, Handler: mux, ReadHeaderTimeout: 5 * time.Second}
	if err := srv.ListenAndServe(); err != nil {
		fmt.Fprintf(os.Stderr, "interposed guardian: %v\n", err)
		return 1
	}
	return 0
}

// --- acs-hook: the Claude Code PreToolUse shim ------------------------------

// hookInput is the Claude Code PreToolUse hook payload (the fields the shim
// uses; the rest are ignored).
type hookInput struct {
	SessionID     string                     `json:"session_id"`
	HookEventName string                     `json:"hook_event_name"`
	ToolName      string                     `json:"tool_name"`
	ToolInput     map[string]json.RawMessage `json:"tool_input"`
	ToolResponse  json.RawMessage            `json:"tool_response"` // PostToolUse
	Prompt        string                     `json:"prompt"`        // UserPromptSubmit
	Reason        string                     `json:"reason"`        // SessionEnd
}

// blockOutput is the top-level blocking decision UserPromptSubmit hooks use.
type blockOutput struct {
	Decision string `json:"decision"`
	Reason   string `json:"reason"`
}

// hookOutput is the PreToolUse decision Claude Code expects back.
type hookOutput struct {
	HookSpecificOutput struct {
		HookEventName            string `json:"hookEventName"`
		PermissionDecision       string `json:"permissionDecision"`
		PermissionDecisionReason string `json:"permissionDecisionReason"`
	} `json:"hookSpecificOutput"`
}

func acsHookCmd(args []string) int {
	fs := flag.NewFlagSet("acs-hook", flag.ContinueOnError)
	guardianURL := fs.String("guardian", envOr("INTERPOSED_GUARDIAN", "http://127.0.0.1:8787/acs"), "guardian endpoint")
	timeout := fs.Duration("timeout", 5*time.Second, "guardian call timeout")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	stdin, err := io.ReadAll(os.Stdin)
	if err != nil {
		stdin = nil
	}
	var hmacSecret []byte
	hmacKeyID := os.Getenv("INTERPOSED_ACS_HMAC_KEY_ID")
	if f := os.Getenv("INTERPOSED_ACS_HMAC_SECRET_FILE"); hmacKeyID != "" && f != "" {
		var rerr error
		hmacSecret, rerr = os.ReadFile(f)
		if rerr != nil {
			// The envelope goes out unsigned; a signature-requiring guardian
			// then refuses it (fail-closed), a non-requiring one admits it as
			// unauthenticated. Say so instead of degrading silently.
			fmt.Fprintf(os.Stderr, "interposed acs-hook: hmac secret unreadable (%v); sending unsigned\n", rerr)
		}
	}
	out, _ := runAcsHook(stdin, *guardianURL, *timeout, os.Getenv("INTERPOSED_AAUTH_TOKEN"), hmacKeyID, hmacSecret)
	if len(out) > 0 {
		os.Stdout.Write(out)
	}
	return 0
}

// runAcsHook is the whole shim as a pure-ish function: hook JSON in, decision
// JSON out (nil when the tool is unmapped and the normal flow should decide).
// Every failure on a mapped tool is a deny: malformed input, an unreachable
// guardian, a transport error, an RPC error, or an unknown disposition.
func runAcsHook(stdin []byte, guardianURL string, timeout time.Duration, bearer, hmacKeyID string, hmacSecret []byte) ([]byte, bool) {
	var hook hookInput
	if err := json.Unmarshal(stdin, &hook); err != nil {
		return hookDecision("PreToolUse", "deny", "malformed hook input (fail-closed)"), true
	}

	// Observational hooks: the session's prompts and tool results flow into the
	// guardian's audit stream. They are telemetry, not the enforcement gate, so
	// an unreachable guardian loses audit, never the session (the PreToolUse
	// gate and the kernel floor below it stay fail-closed). A userMessage the
	// guardian explicitly DENIES is still honored with a block.
	switch hook.HookEventName {
	case "UserPromptSubmit":
		return runObserveHook(userMessageEnvelope(hook), guardianURL, timeout, bearer, hmacKeyID, hmacSecret, true)
	case "PostToolUse":
		return runObserveHook(toolResultEnvelope(hook), guardianURL, timeout, bearer, hmacKeyID, hmacSecret, false)
	case "SessionStart":
		return runObserveHook(wrapEnvelope(acs.MethodSessionStart, hook.SessionID, acs.SessionStartPayload{}),
			guardianURL, timeout, bearer, hmacKeyID, hmacSecret, false)
	case "SessionEnd":
		return runObserveHook(sessionEndEnvelope(hook), guardianURL, timeout, bearer, hmacKeyID, hmacSecret, false)
	}
	// Claude Code's PreCompact hook is deliberately NOT mapped onto
	// steps/preCompact: the ACS payload requires the step_ids being folded,
	// which the host does not provide, and fabricating them would poison the
	// provenance lineage the hook exists to protect.

	if hook.ToolName == "" {
		return hookDecision("PreToolUse", "deny", "malformed hook input (fail-closed)"), true
	}
	env, mapped := hookEnvelope(hook)
	if !mapped {
		return nil, false
	}
	res, err := postVerdict(env, guardianURL, timeout, bearer, hmacKeyID, hmacSecret)
	if err != nil {
		return hookDecision(hook.HookEventName, "deny", err.Error()+" (fail-closed)"), true
	}
	pd := mapHookDecision(res.Decision)
	reason := res.Reasoning
	if reason == "" {
		reason = "decided by interposed guardian"
	}
	return hookDecision(hook.HookEventName, pd, reason), true
}

// runObserveHook sends one observational envelope. Best-effort: nothing to send
// or a transport failure emits nothing (a warning goes to stderr) and leaves
// the session alone. canBlock lets an explicit guardian deny on userMessage
// become a block; tool results have no blocking form here.
func runObserveHook(env *acs.Request, guardianURL string, timeout time.Duration, bearer, hmacKeyID string, hmacSecret []byte, canBlock bool) ([]byte, bool) {
	if env == nil {
		return nil, false
	}
	res, err := postVerdict(env, guardianURL, timeout, bearer, hmacKeyID, hmacSecret)
	if err != nil {
		fmt.Fprintf(os.Stderr, "interposed acs-hook: %s not audited: %v\n", env.Method, err)
		return nil, false
	}
	if canBlock && res.Decision == acs.DecisionDeny {
		reason := res.Reasoning
		if reason == "" {
			reason = "blocked by interposed guardian"
		}
		b, _ := json.Marshal(blockOutput{Decision: "block", Reason: reason})
		return b, true
	}
	return nil, false
}

// postVerdict signs (when key material is present), posts, and decodes one
// envelope. Any failure to obtain a verdict is an error; the caller decides
// whether that is fail-closed (the gate) or lost telemetry (observe hooks).
func postVerdict(env *acs.Request, guardianURL string, timeout time.Duration, bearer, hmacKeyID string, hmacSecret []byte) (*acs.Result, error) {
	var body []byte
	var err error
	if hmacKeyID != "" && len(hmacSecret) > 0 {
		body, err = acs.SignRequest(env, hmacKeyID, hmacSecret)
	} else {
		body, err = json.Marshal(env)
	}
	if err != nil {
		return nil, fmt.Errorf("could not encode ACS envelope")
	}
	req, err := http.NewRequest(http.MethodPost, guardianURL, bytes.NewReader(body))
	if err != nil {
		return nil, fmt.Errorf("bad guardian URL")
	}
	req.Header.Set("Content-Type", "application/json")
	if bearer != "" {
		req.Header.Set("Authorization", "Bearer "+bearer)
	}
	client := &http.Client{Timeout: timeout}
	resp, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("guardian unreachable: %w", err)
	}
	defer resp.Body.Close()
	var rpc acs.Response
	if err := json.NewDecoder(resp.Body).Decode(&rpc); err != nil {
		return nil, fmt.Errorf("unreadable guardian response")
	}
	if rpc.Error != nil {
		return nil, fmt.Errorf("guardian error: %s", rpc.Error.Message)
	}
	if rpc.Result == nil {
		return nil, fmt.Errorf("guardian returned no verdict")
	}
	return rpc.Result, nil
}

// hookEnvelope maps one Claude Code tool call onto an ACS toolCallRequest
// envelope. The second return is false for a tool the shim does not classify:
// the shim then emits nothing and the host's own permission flow decides.
func hookEnvelope(h hookInput) (*acs.Request, bool) {
	tc := acs.ToolCallRequest{Tool: acs.Tool{Name: h.ToolName}, Arguments: map[string]acs.Argument{}}
	for k, v := range h.ToolInput {
		tc.Arguments[k] = acs.Argument{Value: v}
	}
	switch h.ToolName {
	case "Bash":
		tc.Capability = "process.execute"
		var cmd string
		_ = json.Unmarshal(h.ToolInput["command"], &cmd)
		tc.RawCommand = cmd
	case "Write", "Edit", "NotebookEdit":
		tc.Capability = "filesystem.write"
	case "Read":
		tc.Capability = "filesystem.read"
	case "WebFetch":
		tc.Capability = "network.egress"
	default:
		return nil, false
	}

	env := wrapEnvelope(acs.MethodToolCallRequest, h.SessionID, tc)
	return env, env != nil
}

// userMessageEnvelope maps a UserPromptSubmit hook onto steps/userMessage.
// An empty prompt has nothing to audit and maps to nothing.
// maxObservedContent caps attacker-sized content embedded in an observational
// envelope. The guardian refuses envelopes over 1 MiB before any record is
// made, and the shim treats that refusal as lost telemetry - which let the
// governed agent choose, per step, whether its results were audited, just by
// padding its output (run-5 finding: oversized-observational-envelope-silent-
// audit-evasion). Truncating before enveloping keeps every step auditable;
// the truncation is marked so the record never pretends to be complete.
const maxObservedContent = 256 << 10

// truncateObserved bounds one content value, marking the cut.
func truncateObserved(v []byte) json.RawMessage {
	if len(v) <= maxObservedContent {
		return v
	}
	marked, err := json.Marshal(fmt.Sprintf("[truncated by acs-hook: %d bytes, first %d shown] %.512s",
		len(v), maxObservedContent, v))
	if err != nil || len(marked) > maxObservedContent {
		// A 512-byte prefix of control characters can itself expand past any
		// fixed bound only if the cap were tiny; guard anyway so the marker
		// path can never exceed what it exists to bound.
		return json.RawMessage(`"[truncated by acs-hook]"`)
	}
	return marked
}

func userMessageEnvelope(h hookInput) *acs.Request {
	if h.Prompt == "" {
		return nil
	}
	prompt := h.Prompt
	if len(prompt) > maxObservedContent {
		prompt = fmt.Sprintf("[truncated by acs-hook: %d bytes] %.512s", len(h.Prompt), h.Prompt)
	}
	text, err := json.Marshal(prompt)
	if err != nil {
		return nil
	}
	// The cap must hold on the MARSHALED bytes: JSON escaping expands
	// control characters up to 6x, so a raw-length cap alone let a padded
	// prompt exceed the guardian's envelope limit and drop the observation
	// (run-6 finding core/cmd/acs-hook:usermessage-prebyte-cap-misses-json-
	// escape-expansion). Re-truncate on the marshaled size; the 512-byte
	// prefix re-marshals to at most a few KiB.
	if len(text) > maxObservedContent {
		prompt = fmt.Sprintf("[truncated by acs-hook: %d bytes] %.512s", len(h.Prompt), h.Prompt)
		if text, err = json.Marshal(prompt); err != nil || len(text) > maxObservedContent {
			text = json.RawMessage(`"[truncated by acs-hook]"`)
		}
	}
	return wrapEnvelope(acs.MethodUserMessage, h.SessionID, acs.UserMessagePayload{
		Content: []acs.ContentItem{{Type: "text", Value: text}},
	})
}

// toolResultEnvelope maps a PostToolUse hook onto steps/toolCallResult. Every
// tool's result is observable (unlike the gate, which only speaks for tools it
// can classify), because observation carries no risk of a pretended verdict.
func toolResultEnvelope(h hookInput) *acs.Request {
	if h.ToolName == "" {
		return nil
	}
	tr := acs.ToolCallResult{
		Tool:       acs.Tool{Name: h.ToolName},
		ExitStatus: "success", // PostToolUse fires on completed calls
		Outputs:    []acs.OutputItem{},
	}
	if len(h.ToolResponse) > 0 {
		tr.Outputs = append(tr.Outputs, acs.OutputItem{Value: truncateObserved(h.ToolResponse)})
	}
	return wrapEnvelope(acs.MethodToolCallResult, h.SessionID, tr)
}

// sessionEndEnvelope maps a Claude Code SessionEnd hook onto steps/sessionEnd.
// The host's reasons (clear, logout, prompt_input_exit, other) map onto the
// ACS enum conservatively: an explicit clear or logout is a cancellation, an
// abandoned prompt is abandoned, and everything else - including a normal
// exit - is completed.
func sessionEndEnvelope(h hookInput) *acs.Request {
	reason := "completed"
	switch h.Reason {
	case "clear", "logout":
		reason = "cancelled"
	case "prompt_input_exit":
		reason = "abandoned"
	}
	return wrapEnvelope(acs.MethodSessionEnd, h.SessionID, acs.SessionEndPayload{Reason: reason})
}

// wrapEnvelope puts one payload into a fresh ACS request envelope.
func wrapEnvelope(method, session string, payload any) *acs.Request {
	raw, err := json.Marshal(payload)
	if err != nil {
		return nil
	}
	if session == "" {
		session = newUUID()
	}
	return &acs.Request{
		JSONRPC: "2.0",
		Method:  method,
		ID:      json.RawMessage(`"1"`),
		Params: acs.Params{
			ACSVersion: acs.Version,
			RequestID:  newUUID(),
			Timestamp:  time.Now().UTC().Format(time.RFC3339),
			Metadata:   acs.Metadata{AgentID: "claude-code", SessionID: session},
			Payload:    raw,
		},
	}
}

// mapHookDecision maps an ACS disposition onto Claude Code's PreToolUse
// permission decisions. modify and defer are not applicable to this host, so
// per the spec's substitution rule they land on deny.
func mapHookDecision(d acs.Decision) string {
	switch d {
	case acs.DecisionAllow:
		return "allow"
	case acs.DecisionAsk:
		return "ask"
	default:
		return "deny"
	}
}

func hookDecision(event, decision, reason string) []byte {
	var out hookOutput
	if event == "" {
		event = "PreToolUse"
	}
	out.HookSpecificOutput.HookEventName = event
	out.HookSpecificOutput.PermissionDecision = decision
	out.HookSpecificOutput.PermissionDecisionReason = reason
	b, _ := json.Marshal(out)
	return b
}

// newUUID returns a random RFC 4122 v4 UUID string.
func newUUID() string {
	var b [16]byte
	_, _ = rand.Read(b[:])
	b[6] = (b[6] & 0x0f) | 0x40
	b[8] = (b[8] & 0x3f) | 0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:16])
}

func envOr(key, def string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return def
}

// lineWriter serializes whole-line writes across every producer sharing one
// file descriptor, so concurrent JSONL emitters cannot interleave half-lines.
type lineWriter struct {
	mu sync.Mutex
	w  io.Writer
}

func (l *lineWriter) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.w.Write(p)
}

// loadSigPublicKey parses a PEM PKIX public key of a type the ACS algorithm
// enum covers: *ecdsa.PublicKey (ECDSA-P256), *rsa.PublicKey
// (RSA-PSS-SHA256), or *mldsa.PublicKey (ML-DSA-44/65/87, FIPS 204).
func loadSigPublicKey(pemBytes []byte) (crypto.PublicKey, error) {
	block, _ := pem.Decode(pemBytes)
	if block == nil {
		return nil, fmt.Errorf("sig pubkey: no PEM block found")
	}
	pub, err := x509.ParsePKIXPublicKey(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("sig pubkey: %w", err)
	}
	switch pub.(type) {
	case *ecdsa.PublicKey, *rsa.PublicKey, *mldsa.PublicKey:
		return pub, nil
	}
	return nil, fmt.Errorf("sig pubkey: no ACS signature algorithm for a %T key", pub)
}
