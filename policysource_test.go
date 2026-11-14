package interposed

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/interposed/engine/policy"
)

func writePolicy(t *testing.T, dir, name, content string) string {
	t.Helper()
	path := filepath.Join(dir, name)
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatalf("write policy: %v", err)
	}
	return path
}

func TestPinnedPolicyIgnoresLiveRewriteAndWarnsOnce(t *testing.T) {
	dir := t.TempDir()
	path := writePolicy(t, dir, "p.yaml", "name: pinned-a\n")
	var warn bytes.Buffer
	src, err := PinPolicy(path, nil, &warn)
	if err != nil {
		t.Fatalf("PinPolicy: %v", err)
	}
	p, err := src.Load(context.Background())
	if err != nil || p.Name != "pinned-a" {
		t.Fatalf("first load: %v %+v", err, p)
	}
	if warn.Len() != 0 {
		t.Fatalf("warned before any divergence: %q", warn.String())
	}

	// A live rewrite must not change the verdictable policy.
	writePolicy(t, dir, "p.yaml", "name: pinned-b\nposture: observe\n")
	for i := 0; i < 3; i++ {
		p, err = src.Load(context.Background())
		if err != nil || p.Name != "pinned-a" {
			t.Fatalf("load %d after rewrite served the new policy: %v %+v", i, err, p)
		}
	}
	if n := strings.Count(warn.String(), "pinned at startup"); n != 1 {
		t.Fatalf("want exactly one divergence warning, got %d in %q", n, warn.String())
	}
}

func TestPinnedPolicySurvivesFileDeletion(t *testing.T) {
	dir := t.TempDir()
	path := writePolicy(t, dir, "p.yaml", "name: keeper\n")
	var warn bytes.Buffer
	src, err := PinPolicy(path, nil, &warn)
	if err != nil {
		t.Fatalf("PinPolicy: %v", err)
	}
	if err := os.Remove(path); err != nil {
		t.Fatalf("remove: %v", err)
	}
	p, err := src.Load(context.Background())
	if err != nil || p.Name != "keeper" {
		t.Fatalf("pinned policy lost when the file vanished: %v %+v", err, p)
	}
	if warn.Len() == 0 {
		t.Fatal("a vanished policy file must be warned about")
	}
}

func TestPinPolicyRequiresValidSignatureWhenKeyGiven(t *testing.T) {
	dir := t.TempDir()
	content := "name: signed\n"
	path := writePolicy(t, dir, "p.yaml", content)

	privPEM, pubPEM, err := policy.GenerateKey()
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}

	// No signature file: refused.
	if _, err := PinPolicy(path, pubPEM, nil); err == nil {
		t.Fatal("unsigned policy pinned under a required key")
	}

	sig, err := policy.Sign([]byte(content), privPEM)
	if err != nil {
		t.Fatalf("sign: %v", err)
	}
	if err := os.WriteFile(path+".sig", sig, 0o644); err != nil {
		t.Fatalf("write sig: %v", err)
	}
	src, err := PinPolicy(path, pubPEM, nil)
	if err != nil {
		t.Fatalf("signed policy refused: %v", err)
	}
	if p, _ := src.Load(context.Background()); p.Name != "signed" {
		t.Fatalf("wrong policy pinned: %+v", p)
	}

	// Policy altered after signing: refused at the next startup.
	writePolicy(t, dir, "p.yaml", "name: altered\n")
	if _, err := PinPolicy(path, pubPEM, nil); err == nil {
		t.Fatal("altered policy pinned under a stale signature")
	}
}
