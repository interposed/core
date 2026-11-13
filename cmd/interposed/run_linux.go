//go:build linux

package main

import (
	"context"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"syscall"

	"github.com/interposed/core/compile"
	"github.com/interposed/core/enforcer"
	"github.com/interposed/core/loader"
	"github.com/interposed/core/policy"
	"github.com/interposed/core/runner"
	"github.com/interposed/core/seam/defaults"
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
	)
	fs.Usage = func() {
		fmt.Fprint(os.Stderr, `usage:
  interposed run [flags] <policy.yaml> -- <command> [args...]   enforce (core) on a command and its descendants
  interposed run [flags] --pid <pid> <policy.yaml>              enforce (core) on an existing process tree

flags:
  --observe       record-only posture (block nothing)
  --pid <pid>     attach to an existing tree instead of spawning
  --no-consent    hold unknown binaries fail-closed instead of asking the human gate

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

	p, err := policy.Load(policyPath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "interposed run: %v\n", err)
		return 1
	}
	me, err := compile.Compile(p, compile.StatResolver)
	if err != nil {
		fmt.Fprintf(os.Stderr, "interposed run: compile policy: %v\n", err)
		return 1
	}
	for _, u := range me.Unresolved {
		fmt.Fprintf(os.Stderr, "interposed run: warning: exec rule path not on disk, skipped: %s\n", u)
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
		for _, r := range failed {
			fmt.Fprintf(os.Stderr, "interposed run: warning: egress host %q did not resolve; rule not programmed (unreachable under default-deny)\n", r.Host)
		}
		for _, r := range deferred {
			switch r.Action {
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
			case policy.Quarantine:
				// A quarantined name is held at the addresses it resolved to
				// just now (kernel verdict 3, openable only by a scoped
				// grant). There is no learned-set form of a hold, so address
				// drift after start is governed by the egress default.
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

	cfg := runner.Config{
		Backend: ld,
		Observe: obs,
		Deny:    deny,
		Sink:    defaults.NewOCSFSink(os.Stdout),
		Status:  os.Stderr,
		Resolve: compile.StatResolver,
	}
	// The core combo's consent: route an unknown binary to the human-gate ceremony.
	// coregate's zero value (nil approver) is fail-closed, which is exactly what
	// --no-consent asks for.
	if !obs && !*noConsent {
		cfg.Gate = coregate.Gate{Approver: humangate.NewTTYApprover()}
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	consent := "human-gate consent"
	switch {
	case obs:
		consent = "observe (no consent)"
	case *noConsent:
		consent = "fail-closed (no consent)"
	}
	fmt.Fprintf(os.Stderr, "interposed: core -- enforcer + aauth identity + %s\n", consent)
	fmt.Fprintf(os.Stderr, "interposed: policy %q loaded (%d allowed + %d denied inodes, %s)\n",
		p.Name, countBit(me.Verdicts, compile.AllowExec), len(deny), postureWord(obs))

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

func postureWord(observe bool) string {
	if observe {
		return "observe"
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
