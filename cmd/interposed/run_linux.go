//go:build linux

package main

import (
	"context"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"strings"
	"syscall"

	"github.com/interposed/engine/compile"
	"github.com/interposed/engine/enforcer"
	"github.com/interposed/engine/loader"
	"github.com/interposed/engine/policy"
	"github.com/interposed/engine/runner"
	"github.com/interposed/engine/seam/defaults"
	"github.com/interposed/human-gate/coregate"
	"github.com/interposed/human-gate/humangate"
)

// runCmd implements `interposed run`: the composed core enforcing. It loads a
// policy, attaches core's BPF-LSM floor, watches a process tree, and streams
// audit -- exactly as the open core does -- but resolves an unknown
// (quarantined) binary through the HUMAN-GATE consent ceremony rather than the
// core's basic y/n. That is the one difference that makes this the core combo: the
// same seam, a richer gate. (Identity -- aauth -- is composed and inspectable
// via `interposed status`; threading a verified principal onto the kernel event
// path is the next step and is deliberately not done here yet.)
//
// Machine-level, needs root on a BPF-LSM kernel.
func runCmd(args []string) int {
	fs := flag.NewFlagSet("run", flag.ContinueOnError)
	var (
		observe   = fs.Bool("observe", false, "OBSERVE posture: record would-denies, block nothing")
		pid       = fs.Int("pid", 0, "attach to an already-running process tree by pid")
		noConsent = fs.Bool("no-consent", false, "do not run a consent ceremony on an unknown binary; hold it fail-closed")
		policyKey = fs.String("policy-key", "", "require the policy to carry a valid detached ed25519 signature (<policy>.sig) verifying against this PEM public key; refuse to start otherwise")
		profile   = fs.String("profile", "", "select a named profile from the policy's `profiles:` map; empty uses the base policy")
		limitsCfg = fs.String("limits-config", "", "path to a machine-level limits file applied as a resource-limit ceiling to every run; default reads "+policy.DefaultMachineLimitsPath+" if present, else machine limits are off")
	)
	fs.Usage = func() {
		fmt.Fprint(os.Stderr, `usage:
  interposed run [flags] <policy.yaml> -- <command> [args...]   enforce (core) on a command and its descendants
  interposed run [flags] --pid <pid> <policy.yaml>              enforce (core) on an existing process tree

flags:
  --observe       record-only posture (block nothing)
  --pid <pid>     attach to an existing tree instead of spawning
  --no-consent    hold unknown binaries fail-closed instead of asking the human gate
  --policy-key <pub.pem>
                  require a valid detached signature (<policy>.sig) against this
                  ed25519 public key before loading; refuse to start otherwise.
                  Provenance, not tamper-resistance (enforcer docs/SIGNING.md).
  --profile <name>
                  select a named profile from the policy's profiles: map (an
                  unknown name falls back to the base policy, never to allow)
  --limits-config <path>
                  machine-level limits file applied as a ceiling to every run.
                  Default: read /etc/interposed/limits.yaml if present, else
                  machine limits are off. A policy may lower the ceiling per
                  run but never raise it.

An unknown binary (not in the allow or deny list) is routed to the human-gate
consent ceremony; an approval lets the binary's retry run, a refusal keeps it
blocked. Audit is JSON on stdout; the run log is on stderr.
`)
	}
	if err := fs.Parse(args); err != nil {
		return 2
	}
	rest := fs.Args()
	if len(rest) < 1 {
		fs.Usage()
		return 2
	}
	policyPath := rest[0]
	cmdArgs := rest[1:]
	if len(cmdArgs) > 0 && cmdArgs[0] == "--" {
		cmdArgs = cmdArgs[1:]
	}

	if os.Geteuid() != 0 {
		fmt.Fprintln(os.Stderr, "interposed run: must run as root on a BPF-LSM kernel")
		return 1
	}
	if *pid == 0 && len(cmdArgs) == 0 {
		fmt.Fprintln(os.Stderr, "interposed run: need a command (after --) or --pid <pid>")
		return 2
	}
	if *pid != 0 && len(cmdArgs) > 0 {
		fmt.Fprintln(os.Stderr, "interposed run: give a command or --pid, not both")
		return 2
	}

	// --policy-key requires a verified signature before the policy is loaded, so
	// the core never programs an unverified policy. Without it, the policy is a
	// trusted local file (the open default). Signing is provenance, not
	// tamper-resistance: a hostile root can still bypass it.
	var (
		p   *policy.Policy
		err error
	)
	if *policyKey != "" {
		pubPEM, rerr := os.ReadFile(*policyKey)
		if rerr != nil {
			fmt.Fprintf(os.Stderr, "interposed run: policy key: %v\n", rerr)
			return 1
		}
		src := defaults.SignedFilePolicySource{Path: policyPath, PubPEM: pubPEM}
		p, err = src.Load(context.Background())
		if err != nil {
			fmt.Fprintf(os.Stderr, "interposed run: %v\n", err)
			return 1
		}
		fmt.Fprintf(os.Stderr, "interposed: policy signature VERIFIED against %s\n", *policyKey)
	} else {
		p, err = policy.Load(policyPath)
		if err != nil {
			fmt.Fprintf(os.Stderr, "interposed run: %v\n", err)
			return 1
		}
	}

	// Select a named profile (a sub-policy) if asked. An unknown name falls back
	// to the base policy (never to allow); warn so a typo is not silent.
	if *profile != "" {
		sel := p.Profile(*profile)
		if sel == p && p.Profiles[*profile] == nil {
			fmt.Fprintf(os.Stderr, "interposed run: no profile %q in policy; using the base policy\n", *profile)
		} else {
			fmt.Fprintf(os.Stderr, "interposed: profile %q selected\n", *profile)
		}
		p = sel
	}

	// Machine-level limits ceiling, exactly as the enforcer's own run command:
	// the default path is read only if present (absent = machine limits off), an
	// explicit --limits-config must exist, and a malformed file is fail-closed.
	machPath, required := policy.DefaultMachineLimitsPath, false
	if *limitsCfg != "" {
		machPath, required = *limitsCfg, true
	}
	machLimits, err := policy.LoadMachineLimits(machPath, required)
	if err != nil {
		fmt.Fprintf(os.Stderr, "interposed run: %v\n", err)
		return 1
	}
	if machLimits != nil {
		fmt.Fprintf(os.Stderr, "interposed: machine limits ceiling applied from %s\n", machPath)
	}
	var cfgLimits runner.Rlimits
	var cgLimits runner.CgroupLimits
	if eff := policy.TightenLimits(machLimits, p.Limits); eff != nil {
		cfgLimits = runner.Rlimits{
			CPUSeconds:    eff.CPUSeconds,
			MemoryBytes:   eff.MemoryBytes,
			FileSizeBytes: eff.FileSizeBytes,
			OpenFiles:     eff.OpenFiles,
			Processes:     eff.Processes,
		}
		cgLimits = runner.CgroupLimits{
			MemoryMaxBytes: eff.MemoryMaxBytes,
			PidsMax:        eff.PidsMax,
			CPUPercent:     eff.CPUPercent,
		}
	}

	me, err := compile.Compile(p, compile.StatResolver)
	if err != nil {
		fmt.Fprintf(os.Stderr, "interposed run: compile policy: %v\n", err)
		return 1
	}
	for _, u := range me.Unresolved {
		fmt.Fprintf(os.Stderr, "interposed run: warning: exec rule path not on disk, skipped: %s\n", u)
	}
	// Path-scoped deny/quarantine egress rules are enforceable only by a
	// URL-decision surface, which this runtime does not wire; the compile
	// contract says a runtime without one must warn that they are inert
	// rather than let the operator believe a written deny covers the path
	// (run-5 finding: unenforced-path-scoped-egress-denies-silently-inert).
	for _, r := range me.UnenforcedEgress {
		fmt.Fprintf(os.Stderr, "interposed run: warning: path-scoped egress %s %q%s is NOT enforced by this runtime (no URL gate wired); the host-level rules still apply\n", r.Action, r.Host, r.Path)
	}

	ld, err := loader.New()
	if err != nil {
		fmt.Fprintf(os.Stderr, "interposed run: load enforcer: %v\n", err)
		return 1
	}
	defer ld.Close()

	deferred, err := ld.Program(me)
	if err != nil {
		fmt.Fprintf(os.Stderr, "interposed run: program policy: %v\n", err)
		return 1
	}
	if len(deferred) > 0 {
		// Host rules naming DNS names: resolve and program them (allow < quarantine
		// < deny rank is the loader's), mirroring core's own run command.
		_, failed, err := ld.ResolveAndProgram(deferred, nil)
		if err != nil {
			fmt.Fprintf(os.Stderr, "interposed run: program host rules: %v\n", err)
			return 1
		}
		enforcing := !(*observe || p.Posture == policy.Observe)
		for _, r := range failed {
			// A deny-or-hold host rule that cannot be programmed is fail-open
			// under default-allow egress: the host stays reachable by address
			// with no verdict written, and SNI matching is best-effort depth
			// only. Refuse to run, exactly as the engine's own run command
			// does; the earlier warning here hardcoded a default-deny
			// assumption that was never checked (run-5 finding:
			// failed-deny-host-resolution-no-refusal-fail-open). The
			// predicate uses the posture-hardened action so guard-hardened
			// quarantines count as the denies they are.
			if p.Effective(r.Action) != policy.Allow && p.Defaults.Egress == policy.Allow && enforcing {
				fmt.Fprintf(os.Stderr, "interposed run: egress %s host %q did not resolve and cannot be enforced under default-allow egress; refusing to run (fail-closed)\n", r.Action, r.Host)
				return 1
			}
			fmt.Fprintf(os.Stderr, "interposed run: warning: egress host %q did not resolve; rule not programmed (unreachable only under default-deny)\n", r.Host)
		}
		for _, r := range deferred {
			switch p.Effective(r.Action) { // guard: quarantine is a written deny
			case policy.Allow:
				// Allowed names feed the in-kernel DNS observer: addresses the
				// watched process resolves are learned as they appear, so
				// wildcards become enforceable and TTL churn needs no refresh.
				if err := ld.AllowName(r.Host); err != nil {
					fmt.Fprintf(os.Stderr, "interposed run: warning: observer pattern %q: %v\n", r.Host, err)
				}
			case policy.Deny:
				// Deny names also land in the SNI deny set (best-effort depth
				// beyond resolved addresses; the address floor is the backstop).
				if err := ld.DenySNI(r.Host); err != nil {
					fmt.Fprintf(os.Stderr, "interposed run: warning: sni deny %q: %v\n", r.Host, err)
				}
				// A wildcard deny has no address floor: under default-allow
				// egress that is fail-open for a written deny. Refuse, as
				// the engine's run command does.
				if strings.Contains(r.Host, "*") && p.Defaults.Egress == policy.Allow && enforcing {
					fmt.Fprintf(os.Stderr, "interposed run: wildcard egress deny %q has no address floor under default-allow egress (SNI matching is best-effort only); refusing to run (fail-closed) - use default-deny egress or exact hosts\n", r.Host)
					return 1
				}
			case policy.Quarantine:
				// A quarantined name is held at the addresses it resolved to
				// just now (kernel verdict 3, openable only by a scoped
				// grant). There is no learned-set form of a hold, so a
				// WILDCARD hold is enforced by nothing: refuse under
				// default-allow, warn under default-deny (run-5 finding:
				// wildcard quarantine had no kernel form and no warning).
				if strings.Contains(r.Host, "*") {
					if p.Defaults.Egress == policy.Allow && enforcing {
						fmt.Fprintf(os.Stderr, "interposed run: wildcard egress quarantine %q cannot be held under default-allow egress; refusing to run (fail-closed) - use default-deny egress or exact hosts\n", r.Host)
						return 1
					}
					fmt.Fprintf(os.Stderr, "interposed run: warning: wildcard egress quarantine %q has no hold form; the names are unreachable only via the default-deny floor\n", r.Host)
				}
			}
		}
	}

	deny := map[enforcer.FileID]bool{}
	for id, bits := range me.Verdicts {
		if bits&compile.Denied != 0 {
			deny[id] = true
		}
	}

	obs := *observe || p.Posture == policy.Observe
	guard := !obs && p.Posture == policy.Guard

	cfg := runner.Config{
		Backend: ld,
		Observe: obs,
		Guard:   guard,
		Deny:    deny,
		Sink:    defaults.NewOCSFSink(os.Stdout),
		Status:  os.Stderr,
		Resolve: compile.StatResolver,
		Limits:  cfgLimits,
		Cgroup:  cgLimits,
	}
	// The core combo's consent: route an unknown binary to the human-gate ceremony.
	// coregate's zero value (nil approver) is fail-closed, which is exactly what
	// --no-consent asks for. GUARD posture wires no gate at all: an unknown
	// binary is a silent deny, never a ceremony.
	if !obs && !guard && !*noConsent {
		cfg.Gate = coregate.Gate{Approver: humangate.NewTTYApprover()}
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	consent := "human-gate consent"
	switch {
	case obs:
		consent = "observe (no consent)"
	case guard:
		consent = "guard (silent deny, no consent path)"
	case *noConsent:
		consent = "fail-closed (no consent)"
	}
	fmt.Fprintf(os.Stderr, "interposed: core -- enforcer + aauth identity + %s\n", consent)
	fmt.Fprintf(os.Stderr, "interposed: policy %q loaded (%d allowed + %d denied inodes, %s)\n",
		p.Name, countBit(me.Verdicts, compile.AllowExec), len(deny), postureWord(obs, guard))

	if *pid != 0 {
		if err := cfg.Attach(ctx, uint32(*pid)); err != nil {
			fmt.Fprintf(os.Stderr, "interposed run: %v\n", err)
			return 1
		}
		return 0
	}
	code, err := cfg.Supervise(ctx, cmdArgs)
	if err != nil {
		fmt.Fprintf(os.Stderr, "interposed run: %v\n", err)
		return 1
	}
	return code
}

func postureWord(observe, guard bool) string {
	switch {
	case observe:
		return "observe"
	case guard:
		return "guard"
	}
	return "enforce"
}

func countBit(m map[enforcer.FileID]uint32, bit uint32) int {
	n := 0
	for _, v := range m {
		if v&bit != 0 {
			n++
		}
	}
	return n
}
