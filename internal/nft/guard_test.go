package nft

import (
	"context"
	"errors"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/dobrevit/nft-tui/internal/model"
	"github.com/dobrevit/nft-tui/internal/staged"
)

// fakeKernel records every script applied through a Guard.
type fakeKernel struct {
	mu      sync.Mutex
	applied []string
	fail    func(n int) error
	slow    chan struct{} // if set, the first apply blocks until closed

	noWayBack error // what checking the rollback script returns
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
	g := newGuard(window)
	g.retry = time.Millisecond
	g.capture = func(context.Context, string) ([]byte, error) { return []byte("OLD"), nil }
	g.check = func(context.Context, []byte) error { return k.noWayBack }
	g.revert = k.apply
	g.audit = func(AuditEntry) error { return nil }
	go g.run("rollback.nft", func(ctx context.Context) error { return k.apply(ctx, []byte("NEW")) })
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
			wantBack := tc.outcome == GuardCancelled || tc.outcome == GuardExpired
			if g.Result().RolledBack != wantBack {
				t.Errorf("RolledBack = %v, want %v", !wantBack, wantBack)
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

// If the current ruleset can't be put back, the change must not happen.
func TestGuardRefusesWithoutWayBack(t *testing.T) {
	k := &fakeKernel{noWayBack: errors.New("syntax error")}
	g := startGuard(t, k, time.Hour)
	wait(t, g.Done(), "done")
	if r := g.Result(); r.Outcome != GuardAborted || !errors.Is(r.Err, ErrNoRollback) {
		t.Errorf("got %+v, want an abort with ErrNoRollback", r)
	}
	if len(k.applied) != 0 {
		t.Errorf("applied %q anyway", k.applied)
	}
}

func TestTouchedTables(t *testing.T) {
	add := func(table, body string) staged.Op {
		return &staged.AddRule{Family: model.FamilyINet, Table: table, Chain: "c", Body: body}
	}
	got, ok := touchedTables([]staged.Op{add("a", "accept"), add("b", "tcp dport { 1, 2 } drop"), add("a", "drop")})
	want := []tableRef{{model.FamilyINet, "a"}, {model.FamilyINet, "b"}}
	if !ok || !slices.Equal(got, want) {
		t.Errorf("got %v %v, want %v", got, ok, want)
	}
	// Bodies that smuggle in other statements can touch any table.
	for _, body := range []string{"accept; flush table inet z", "accept\ndelete table inet z"} {
		if _, ok := touchedTables([]staged.Op{add("a", body)}); ok {
			t.Errorf("%q: claimed to know which tables it touches", body)
		}
	}
}
