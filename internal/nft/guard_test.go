package nft

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"testing"
	"time"
)

// fakeKernel records every script applied through a Guard.
type fakeKernel struct {
	mu      sync.Mutex
	applied []string
	fail    func(n int) error
	slow    chan struct{} // if set, the first apply blocks until closed
}

func (k *fakeKernel) apply(_ context.Context, script []byte) error {
	k.mu.Lock()
	n := len(k.applied)
	k.applied = append(k.applied, string(script))
	slow, fail := k.slow, k.fail
	k.mu.Unlock()
	if n == 0 && slow != nil {
		<-slow
	}
	if fail != nil {
		return fail(n)
	}
	return nil
}

func startGuard(t *testing.T, k *fakeKernel, window time.Duration) *Guard {
	t.Helper()
	src := filepath.Join(t.TempDir(), "new.nft")
	if err := os.WriteFile(src, []byte("NEW"), 0o600); err != nil {
		t.Fatal(err)
	}
	g := newGuard(window)
	g.retry = time.Millisecond
	g.snapshot = func(context.Context, string) ([]byte, error) { return []byte("OLD"), nil }
	g.apply = k.apply
	g.audit = func(AuditEntry) error { return nil }
	go g.run(src, "rollback.nft")
	return g
}

func wait(t *testing.T, ch <-chan struct{}, what string) {
	t.Helper()
	select {
	case <-ch:
	case <-time.After(5 * time.Second):
		t.Fatalf("timed out waiting for %s", what)
	}
}

func TestGuard(t *testing.T) {
	boom := errors.New("boom")
	cases := []struct {
		name    string
		window  time.Duration
		fail    func(int) error
		act     func(*Guard)
		outcome GuardOutcome
		applied []string
	}{
		{"expires", 10 * time.Millisecond, nil, func(*Guard) {}, GuardExpired, []string{"NEW", "OLD"}},
		{"confirmed", time.Hour, nil, (*Guard).Confirm, GuardConfirmed, []string{"NEW"}},
		{"cancelled", time.Hour, nil, (*Guard).Cancel, GuardCancelled, []string{"NEW", "OLD"}},
		{"apply rejected", time.Hour, func(int) error { return boom }, nil, GuardAborted, []string{"NEW"}},
		{"rollback retried", time.Hour, func(n int) error {
			if n == 1 {
				return boom
			}
			return nil
		}, (*Guard).Cancel, GuardCancelled, []string{"NEW", "OLD", "OLD"}},
		{"rollback fails", time.Hour, func(n int) error {
			if n > 0 {
				return boom
			}
			return nil
		}, (*Guard).Cancel, GuardRollbackFailed, []string{"NEW", "OLD", "OLD", "OLD"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			k := &fakeKernel{fail: tc.fail}
			g := startGuard(t, k, tc.window)
			if tc.act != nil {
				wait(t, g.Armed(), "armed")
				tc.act(g)
			}
			wait(t, g.Done(), "done")
			if got := g.Result().Outcome; got != tc.outcome {
				t.Errorf("outcome = %v, want %v (err %v)", got, tc.outcome, g.Result().Err)
			}
			if !slices.Equal(k.applied, tc.applied) {
				t.Errorf("applied %q, want %q", k.applied, tc.applied)
			}
		})
	}
}

// Quitting while nft is still applying must not leave the new ruleset
// in place unguarded.
func TestGuardCancelDuringApply(t *testing.T) {
	k := &fakeKernel{slow: make(chan struct{})}
	g := startGuard(t, k, time.Hour)
	g.Cancel()
	close(k.slow)
	wait(t, g.Done(), "done")
	if g.Result().Outcome != GuardCancelled || !slices.Equal(k.applied, []string{"NEW", "OLD"}) {
		t.Errorf("got %+v, applied %q", g.Result(), k.applied)
	}
}
