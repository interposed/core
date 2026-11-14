//go:build unix

// Command interposed is the daemon CLI for the composed stack: enforcer +
// identity + consent. Pure subcommands, text in and text out, no interactive
// TUI, no styled output, nothing that probes the terminal.
//
//	interposed version
//	interposed status --policy <file.yaml>              show the assembled composition
//	interposed run    <file.yaml> -- <command> [args]   enforce the core on a command (Linux, root)
//	interposed run    --pid <pid> <file.yaml>           enforce the core on a running process tree
//
// `run` composes core's kernel enforcer with the human-gate consent ceremony:
// an unknown binary is routed to the gate rather than held. `status` assembles
// and prints the composition on any platform.
package main

import (
	"flag"
	"fmt"
	"os"
	"sort"

	"github.com/interposed/engine/runner"
	interposed "github.com/interposed/interposed"
)

// Version is set at build time with -ldflags "-X main.Version=...".
var Version = "dev"

func main() {
	if len(os.Args) < 2 {
		usage(os.Stderr)
		os.Exit(2)
	}
	switch os.Args[1] {
	case runner.StubSentinel:
		// Re-exec trampoline for `run`: stop, wait to be watched, exec the target.
		runner.RunStub(os.Args[2:])
	case "version", "-v", "--version":
		fmt.Printf("interposed %s\n", Version)
	case "status":
		os.Exit(statusCmd(os.Args[2:]))
	case "run":
		os.Exit(runCmd(os.Args[2:]))
	case "guardian":
		os.Exit(guardianCmd(os.Args[2:]))
	case "acs-hook":
		os.Exit(acsHookCmd(os.Args[2:]))
	case "help", "-h", "--help":
		usage(os.Stdout)
	default:
		fmt.Fprintf(os.Stderr, "interposed: unknown command %q\n", os.Args[1])
		usage(os.Stderr)
		os.Exit(2)
	}
}

func usage(w *os.File) {
	fmt.Fprint(w, `interposed - composed enforcer stack (enforcer + identity + consent)

usage:
  interposed version
  interposed status --policy <file.yaml>              show the assembled composition
  interposed run    <file.yaml> -- <command> [args]   enforce the core (Linux, root)
  interposed run    --pid <pid> <file.yaml>           enforce the core on a running tree
  interposed guardian --policy <file.yaml>            serve the OWASP ACS guardian (fail-closed)
  interposed acs-hook                                 Claude Code PreToolUse shim -> guardian

exit status is non-zero on any error.
`)
}

func statusCmd(args []string) int {
	fs := flag.NewFlagSet("status", flag.ContinueOnError)
	policy := fs.String("policy", "", "path to a policy YAML file")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if *policy == "" {
		fmt.Fprintln(os.Stderr, "interposed status: --policy is required")
		return 2
	}
	comp := interposed.AssembleDefault(*policy)
	if err := comp.Validate(); err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		return 1
	}
	seams := interposed.Seams(comp)
	keys := make([]string, 0, len(seams))
	for k := range seams {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	fmt.Println("interposed composition:")
	for _, k := range keys {
		fmt.Printf("  %-9s %s\n", k+":", seams[k])
	}
	return 0
}
