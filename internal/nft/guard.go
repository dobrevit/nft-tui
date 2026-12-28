package nft

import (
	"context"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"sync"
	"time"
)

// Guard is one restore protected by a dead-man's switch: snapshot the
// live ruleset, apply the new one, then put the old one back unless
// Confirm is called in time.
//
// It runs in its own goroutine and depends on nothing but the clock and
// nft. In particular it never waits for the UI: a restore that cuts off
// the operator's SSH session also blocks writes to their terminal, and
// the rollback has to happen precisely then.
type Guard struct {
	snapshot func(ctx context.Context, path string) ([]byte, error)
	apply    func(ctx context.Context, script []byte) error
	audit    func(AuditEntry) error
	window   time.Duration
	retry    time.Duration

	confirm     chan struct{}
	cancel      chan struct{}
	confirmOnce sync.Once
	cancelOnce  sync.Once

	armed    chan struct{} // closed once the countdown starts
	deadline time.Time     // valid after armed
	done     chan struct{} // closed once settled
	result   GuardResult   // valid after done
}

// GuardOutcome is how a guarded restore ended.
type GuardOutcome int

const (
	// GuardAborted — the new ruleset was never applied.
	GuardAborted GuardOutcome = iota
	// GuardConfirmed — the operator kept the new ruleset.
	GuardConfirmed
	// GuardCancelled — rolled back on request (or because we're exiting).
	GuardCancelled
	// GuardExpired — rolled back because nobody confirmed.
	GuardExpired
	// GuardRollbackFailed — the previous ruleset could not be put back.
	GuardRollbackFailed
)

// GuardResult describes a settled Guard.
type GuardResult struct {
	Outcome GuardOutcome
	Err     error // set for GuardAborted and GuardRollbackFailed
}

const (
	applyTimeout     = 30 * time.Second
	rollbackAttempts = 3
)

// GuardedRestore starts restoring source. The pre-restore ruleset is
// saved to rollbackPath; the rollback itself uses the copy in memory, so
// tampering with (or losing) that file can't change what is restored.
func (c *Committer) GuardedRestore(source, rollbackPath string, window time.Duration) *Guard {
	g := newGuard(window)
	g.snapshot = c.snapshotTo
	g.apply = c.restoreScript
	g.audit = c.Audit
	go g.run(source, rollbackPath)
	return g
}

func newGuard(window time.Duration) *Guard {
	return &Guard{
		window:  window,
		retry:   time.Second,
		confirm: make(chan struct{}),
		cancel:  make(chan struct{}),
		armed:   make(chan struct{}),
		done:    make(chan struct{}),
	}
}

// Confirm keeps the new ruleset. No effect once settled.
func (g *Guard) Confirm() { g.confirmOnce.Do(func() { close(g.confirm) }) }

// Cancel rolls back now — or, if the restore is still being applied, as
// soon as it has been. No effect once settled.
func (g *Guard) Cancel() { g.cancelOnce.Do(func() { close(g.cancel) }) }

// Armed is closed when the new ruleset is live and the countdown runs.
func (g *Guard) Armed() <-chan struct{} { return g.armed }

// Deadline is when the rollback fires. Only valid after Armed.
func (g *Guard) Deadline() time.Time { return g.deadline }

// Done is closed when the restore is settled one way or the other.
func (g *Guard) Done() <-chan struct{} { return g.done }

// Result returns the outcome. Only valid after Done.
func (g *Guard) Result() GuardResult { return g.result }

func (g *Guard) run(source, rollbackPath string) {
	defer close(g.done)
	ctx, stop := context.WithTimeout(context.Background(), applyTimeout)
	defer stop()

	script, err := os.ReadFile(source)
	if err != nil {
		g.result = GuardResult{GuardAborted, fmt.Errorf("read snapshot %s: %w", source, err)}
		return
	}
	previous, err := g.snapshot(ctx, rollbackPath)
	if err != nil {
		g.result = GuardResult{GuardAborted, fmt.Errorf("could not capture rollback: %w", err)}
		return
	}
	if err := g.apply(ctx, script); err != nil {
		if ctx.Err() == nil {
			g.result = GuardResult{GuardAborted, err}
			return
		}
		// We killed nft for taking too long. It may already have
		// handed the transaction to the kernel, so don't assume the
		// old ruleset is still there.
		slog.Error("restore timed out; rolling back", "err", err.Error())
		g.rollback(previous, rollbackPath, GuardAborted, err)
		return
	}
	g.record("restore", source)
	slog.Info("restore applied; dead-man's switch armed",
		"source", source, "rollback", rollbackPath, "window", g.window)

	g.deadline = time.Now().Add(g.window)
	timer := time.NewTimer(g.window)
	defer timer.Stop()
	close(g.armed)

	select {
	case <-g.confirm:
		slog.Info("restore confirmed", "rollback_retained", rollbackPath)
		g.result = GuardResult{Outcome: GuardConfirmed}
	case <-g.cancel:
		slog.Warn("restore cancelled; rolling back")
		g.rollback(previous, rollbackPath, GuardCancelled, nil)
	case <-timer.C:
		slog.Warn("dead-man's switch fired; rolling back")
		g.rollback(previous, rollbackPath, GuardExpired, nil)
	}
}

// rollback reinstates script and settles with the given outcome.
func (g *Guard) rollback(script []byte, path string, outcome GuardOutcome, cause error) {
	var err error
	for i := range rollbackAttempts {
		if i > 0 {
			time.Sleep(g.retry)
		}
		ctx, stop := context.WithTimeout(context.Background(), applyTimeout)
		err = g.apply(ctx, script)
		stop()
		if err == nil {
			g.record("rollback", path)
			g.result = GuardResult{outcome, cause}
			return
		}
		slog.Error("rollback failed", "attempt", i+1, "err", err.Error())
	}
	g.result = GuardResult{GuardRollbackFailed, err}
}

func (g *Guard) record(action, file string) {
	if err := g.audit(AuditEntry{Action: action, File: file}); err != nil {
		slog.Error("audit log write failed", "action", action, "err", err.Error())
	}
}

// RollbackPath returns a fresh path for a pre-restore snapshot.
func (c *Committer) RollbackPath() string {
	dir := c.AuditDir
	if dir == "" {
		dir = DefaultAuditDir()
	}
	return filepath.Join(dir,
		fmt.Sprintf("rollback-%s.nft", time.Now().Format("20060102-150405.000")))
}
