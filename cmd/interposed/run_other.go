//go:build unix && !linux

package main

import (
	"fmt"
	"os"
)

// runCmd is unavailable off Linux: the enforcing runtime is core's BPF-LSM
// floor. `status` (the composition) still works everywhere.
func runCmd([]string) int {
	fmt.Fprintln(os.Stderr, "interposed run: the enforcing runtime requires Linux with BPF-LSM")
	return 1
}
