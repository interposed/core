package guardian

import (
	"testing"
	"time"
)

// TestAskTimeoutResolution pins that AskTimeoutFn (the live hold timeout)
// overrides the static AskTimeout, that a zero from the fn falls back, and that
// an unset Decider uses the default.
func TestAskTimeoutResolution(t *testing.T) {
	d := &Decider{AskTimeout: 10 * time.Second}
	if d.askTimeout() != 10*time.Second {
		t.Fatalf("static: got %v", d.askTimeout())
	}
	d.AskTimeoutFn = func() time.Duration { return 42 * time.Second }
	if d.askTimeout() != 42*time.Second {
		t.Fatalf("fn override: got %v", d.askTimeout())
	}
	d.AskTimeoutFn = func() time.Duration { return 0 } // live value unset -> static
	if d.askTimeout() != 10*time.Second {
		t.Fatalf("fn zero -> static: got %v", d.askTimeout())
	}
	if (&Decider{}).askTimeout() != DefaultAskTimeout {
		t.Fatal("unset -> default")
	}
}
