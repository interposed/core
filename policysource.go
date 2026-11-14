package interposed

import (
	"context"
	"crypto/sha256"
	"fmt"
	"io"
	"os"
	"sync"

	"github.com/interposed/engine/policy"
)

// PinnedPolicySource serves the policy that was on disk when the process
// started, for its whole life. The guardian decides every request through
// Composition.Policy.Load, so a plain file source would let a rewrite of the
// policy file change live verdicts with no ceremony - the exact gap the
// security audit flagged. Pinning closes it: the file is read, optionally
// signature-verified, and parsed exactly once; later Loads return that
// snapshot. The file is still watched for divergence, and the first time the
// bytes on disk no longer match the pinned ones a warning is written so an
// operator learns a restart is needed (or that something rewrote the policy
// underneath them).
//
// With a public key, the startup load requires a valid detached ed25519
// signature (<path>.sig) over the file's exact bytes: the guardian never
// starts on an unverified policy. Provenance, not tamper-resistance.
type PinnedPolicySource struct {
	path   string
	pinned *policy.Policy
	sum    [sha256.Size]byte
	warn   io.Writer
	once   sync.Once
}

// PinPolicy reads, optionally verifies, and parses the policy at path, now.
// pubPEM non-nil requires a valid detached signature at path+".sig"; warn
// receives the one-time divergence warning (os.Stderr in the guardian).
func PinPolicy(path string, pubPEM []byte, warn io.Writer) (*PinnedPolicySource, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("policy: read %s: %w", path, err)
	}
	if pubPEM != nil {
		sig, err := os.ReadFile(path + ".sig")
		if err != nil {
			return nil, fmt.Errorf("policy: read signature %s.sig: %w", path, err)
		}
		if err := policy.Verify(data, sig, pubPEM); err != nil {
			return nil, err
		}
	}
	p, err := policy.Parse(data)
	if err != nil {
		return nil, err
	}
	if warn == nil {
		warn = io.Discard
	}
	return &PinnedPolicySource{path: path, pinned: p, sum: sha256.Sum256(data), warn: warn}, nil
}

// Load returns the pinned policy, always. It also re-reads the file to detect
// divergence: a change (or a vanished file) is warned about once and never
// alters the verdicts this source hands out.
func (s *PinnedPolicySource) Load(context.Context) (*policy.Policy, error) {
	data, err := os.ReadFile(s.path)
	if err != nil || sha256.Sum256(data) != s.sum {
		s.once.Do(func() {
			fmt.Fprintf(s.warn, "interposed: policy file %s changed on disk after startup; still enforcing the policy pinned at startup (restart to apply a new one)\n", s.path)
		})
	}
	return s.pinned, nil
}

// Changed is nil: a pinned source never asks to be reloaded.
func (s *PinnedPolicySource) Changed() <-chan struct{} { return nil }
