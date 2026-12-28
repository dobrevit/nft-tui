package nft

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/mdlayher/netlink"
	"golang.org/x/sys/unix"

	"github.com/dobrevit/nft-tui/internal/model"
	"github.com/dobrevit/nft-tui/internal/staged"
)

// Guard is one ruleset change (a commit or a restore) protected by a
// dead-man's switch: save the live ruleset, apply the change, then put
// the old ruleset back unless Confirm is called in time.
//
// It runs in its own goroutine and depends on nothing but the clock and
// nft. In particular it never waits for the UI: a change that cuts off
// the operator's SSH session also blocks writes to their terminal, and
// the rollback has to happen precisely then.
type Guard struct {
	// capture saves the live ruleset to path and returns the script
	// that undoes the change.
	capture func(ctx context.Context, path string) ([]byte, error)
	check   func(ctx context.Context, script []byte) error
	revert  func(ctx context.Context, script []byte) error
	audit   func(AuditEntry) error
	// kept is called when the change has been confirmed, if set.
	kept   func()
	window time.Duration
	retry  time.Duration

	confirm     chan struct{}
	cancel      chan struct{}
	confirmOnce sync.Once
	cancelOnce  sync.Once

	armed    chan struct{} // closed once the countdown starts
	deadline time.Time     // valid after armed
	done     chan struct{} // closed once settled
	result   GuardResult   // valid after done
}

// GuardOutcome is how a guarded change ended.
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
	// RolledBack reports that the old ruleset was put back. Its tables
	// were recreated, so rule handles read earlier may now belong to
	// other rules.
	RolledBack bool
	// AuditPath is the archived script of a commit, if there is one, and
	// AuditErr what went wrong recording it. Neither affects Outcome.
	AuditPath string
	AuditErr  error
	// NoUndo is why a confirmed commit can't be undone later, if so.
	NoUndo error
}

// ErrNoRollback means a change was not attempted because the current
// ruleset couldn't be put back afterwards. It happens when nft can't
// read back its own listing (some iptables-nft rules), or when another
// process owns one of the tables involved.
var ErrNoRollback = errors.New("the current ruleset could not be restored automatically")

const (
	applyTimeout     = 60 * time.Second
	rollbackAttempts = 3
)

// GuardedRestore starts restoring source. The pre-restore ruleset is
// saved to rollbackPath; the rollback itself uses the copy in memory, so
// tampering with (or losing) that file can't change what is restored.
func (c *Committer) GuardedRestore(source, rollbackPath string, window time.Duration) *Guard {
	g := c.newGuard(window)
	g.capture = func(ctx context.Context, path string) ([]byte, error) {
		full, err := c.snapshotTo(ctx, path)
		return withFlush(full), err
	}
	go func() {
		script, err := os.ReadFile(source)
		if err != nil {
			g.settle(GuardAborted, fmt.Errorf("read snapshot %s: %w", source, err))
			return
		}
		g.run(rollbackPath, func(ctx context.Context) error {
			if err := c.restoreScript(ctx, script); err != nil {
				return err
			}
			g.record(AuditEntry{Action: "restore", File: source, Saved: filepath.Base(rollbackPath)})
			return nil
		})
	}()
	return g
}

// GuardedCommit is Commit behind a dead-man's switch. rollbackPath gets
// the whole ruleset, for manual recovery, but the rollback replaces only
// the tables ops touch: other programs keep changing theirs while the
// countdown runs, and may own tables we aren't allowed to recreate.
//
// Once confirmed, what it takes to undo it is recorded.
func (c *Committer) GuardedCommit(ops []staged.Op, rollbackPath string, window time.Duration) *Guard {
	return c.GuardedUndo(ops, "", rollbackPath, window)
}

// GuardedUndo is GuardedCommit for ops that undo another commit, the one
// whose script is called undoes.
func (c *Committer) GuardedUndo(ops []staged.Op, undoes, rollbackPath string, window time.Duration) *Guard {
	g := c.newGuard(window)
	var rec *recorder
	g.capture = func(ctx context.Context, path string) ([]byte, error) {
		script, err := c.captureFor(ctx, ops, path)
		if err == nil {
			rec = c.newRecorder(ctx, ops)
		}
		return script, err
	}
	g.kept = func() { g.result.NoUndo = rec.save(filepath.Base(g.result.AuditPath)) }
	change := func(ctx context.Context) error {
		path, err := c.commit(ctx, ops, AuditEntry{Saved: filepath.Base(rollbackPath), Undoes: undoes})
		if err == nil || errors.As(err, new(*AuditError)) {
			rec.committed()
		}
		g.result.AuditPath = path
		// An audit problem is not a commit problem: the change is live
		// and needs the countdown like any other.
		var auditErr *AuditError
		if errors.As(err, &auditErr) {
			slog.Error("commit applied but not recorded", "err", err.Error())
			g.result.AuditErr = auditErr
			return nil
		}
		return err
	}
	go g.run(rollbackPath, change)
	return g
}

// captureFor saves the whole ruleset to path and returns a script that
// puts back just the tables ops touch.
func (c *Committer) captureFor(ctx context.Context, ops []staged.Op, path string) ([]byte, error) {
	// The names below end up on nft's command line.
	if err := checkTargets(ops); err != nil {
		return nil, err
	}
	full, err := c.snapshotTo(ctx, path)
	if err != nil {
		return nil, err
	}
	tables, ok := touchedTables(ops)
	if !ok {
		return withFlush(full), nil
	}
	existing, err := listTables()
	if err != nil {
		return nil, err
	}
	var script bytes.Buffer
	for _, t := range tables {
		if !slices.Contains(existing, t) {
			// We are about to create it.
			fmt.Fprintf(&script, "add table %[1]s %[2]s\ndelete table %[1]s %[2]s\n", t.family, t.name)
			continue
		}
		listing, err := c.list(ctx, "table", string(t.family), t.name)
		if err != nil {
			return nil, err
		}
		// `add` first, so that `delete` can't fail if the table is gone.
		fmt.Fprintf(&script, "add table %[1]s %[2]s\ndelete table %[1]s %[2]s\n%[3]s\n",
			t.family, t.name, listing)
	}
	return script.Bytes(), nil
}

type tableRef struct {
	family model.Family
	name   string
}

// touchedTables lists the tables ops change. ok is false if that can't
// be known: the raw editor accepts any text, so a rule body may carry
// further statements that act on anything.
func touchedTables(ops []staged.Op) (tables []tableRef, ok bool) {
	for _, op := range ops {
		// A string can't end early: nft has no way to escape a quote.
		text := freeText(op)
		if strings.Contains(text, "\n") || strings.ContainsAny(quoted.ReplaceAllString(text, ""), `;"`) {
			return nil, false
		}
		family, name, _ := op.Target()
		if ref := (tableRef{family, name}); !slices.Contains(tables, ref) {
			tables = append(tables, ref)
		}
	}
	return tables, true
}

// freeText returns what op passes to nft as the operator typed it.
func freeText(op staged.Op) string {
	switch op := op.(type) {
	case *staged.ReplaceElement:
		return op.New
	case *staged.MoveRules:
		var b strings.Builder
		for i := range op.Moves {
			m := &op.Moves[i]
			b.WriteString(m.Body + ` "` + strings.ReplaceAll(m.Comment, `"`, "'") + `" `)
		}
		return b.String()
	case *staged.CreateTable, *staged.DeleteTable, *staged.FlushTable,
		*staged.CreateChain, *staged.DeleteChain, *staged.FlushChain, *staged.SetPolicy,
		*staged.CreateSet, *staged.DeleteSet, *staged.FlushSet, *staged.Recreate:
		return ""
	}
	return op.NFT()
}

// listTables returns the tables there are.
func listTables() ([]tableRef, error) {
	c, err := netlink.Dial(unix.NETLINK_NETFILTER, nil)
	if err != nil {
		return nil, fmt.Errorf("open netlink: %w", err)
	}
	defer func() { _ = c.Close() }()
	handles, err := dumpHandles(c, unix.NFT_MSG_GETTABLE, 0, unix.NFTA_TABLE_NAME, nftaTableHandle)
	if err != nil {
		return nil, fmt.Errorf("dump tables: %w", err)
	}
	out := make([]tableRef, 0, len(handles))
	for key := range handles {
		out = append(out, tableRef{key.family, key.name})
	}
	return out, nil
}

func withFlush(listing []byte) []byte {
	return append([]byte("flush ruleset\n"), listing...)
}

func (c *Committer) newGuard(window time.Duration) *Guard {
	g := newGuard(window)
	g.check = c.checkScript
	g.revert = c.applyScript
	g.audit = c.Audit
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

// Cancel rolls back now — or, if the change is still being applied, as
// soon as it has been. No effect once settled.
func (g *Guard) Cancel() { g.cancelOnce.Do(func() { close(g.cancel) }) }

// Armed is closed when the change is live and the countdown runs.
func (g *Guard) Armed() <-chan struct{} { return g.armed }

// Deadline is when the rollback fires. Only valid after Armed.
func (g *Guard) Deadline() time.Time { return g.deadline }

// Done is closed when the change is settled one way or the other.
func (g *Guard) Done() <-chan struct{} { return g.done }

// Result returns the outcome. Only valid after Done.
func (g *Guard) Result() GuardResult { return g.result }

// run makes the change and sees it through. change must leave the
// ruleset alone if it fails.
func (g *Guard) run(rollbackPath string, change func(context.Context) error) {
	ctx, stop := context.WithTimeout(context.Background(), applyTimeout)
	defer stop()

	undo, err := g.capture(ctx, rollbackPath)
	if err != nil {
		g.settle(GuardAborted, fmt.Errorf("could not capture rollback: %w", err))
		return
	}
	// Find out that there's no way back before we need one.
	if err := g.check(ctx, undo); err != nil {
		if ctx.Err() == nil {
			err = fmt.Errorf("%w: %w", ErrNoRollback, err)
		}
		g.settle(GuardAborted, err)
		return
	}
	if err := change(ctx); err != nil {
		if ctx.Err() == nil {
			g.settle(GuardAborted, err)
			return
		}
		// We killed nft for taking too long. It may already have
		// handed the transaction to the kernel, so don't assume the
		// old ruleset is still there.
		slog.Error("ruleset change timed out; rolling back", "err", err.Error())
		g.rollback(undo, rollbackPath, GuardAborted, err)
		return
	}
	slog.Info("ruleset changed; dead-man's switch armed",
		"rollback", rollbackPath, "window", g.window)

	g.deadline = time.Now().Add(g.window)
	timer := time.NewTimer(g.window)
	defer timer.Stop()
	close(g.armed)

	select {
	case <-g.confirm:
		slog.Info("ruleset change confirmed", "rollback_retained", rollbackPath)
		if g.kept != nil {
			g.kept()
		}
		g.settle(GuardConfirmed, nil)
	case <-g.cancel:
		slog.Warn("ruleset change cancelled; rolling back")
		g.rollback(undo, rollbackPath, GuardCancelled, nil)
	case <-timer.C:
		slog.Warn("dead-man's switch fired; rolling back")
		g.rollback(undo, rollbackPath, GuardExpired, nil)
	}
}

// settle publishes the outcome. Call it exactly once.
func (g *Guard) settle(outcome GuardOutcome, err error) {
	g.result.Outcome, g.result.Err = outcome, err
	close(g.done)
}

// rollback runs undo and settles with the given outcome.
func (g *Guard) rollback(undo []byte, path string, outcome GuardOutcome, cause error) {
	var err error
	for i := range rollbackAttempts {
		if i > 0 {
			time.Sleep(g.retry)
		}
		ctx, stop := context.WithTimeout(context.Background(), applyTimeout)
		err = g.revert(ctx, undo)
		stop()
		if err == nil {
			g.record(AuditEntry{Action: "rollback", File: path})
			g.result.RolledBack = true
			g.settle(outcome, cause)
			return
		}
		slog.Error("rollback failed", "attempt", i+1, "err", err.Error())
	}
	g.settle(GuardRollbackFailed, err)
}

func (g *Guard) record(e AuditEntry) {
	if err := g.audit(e); err != nil {
		slog.Error("audit log write failed", "action", e.Action, "err", err.Error())
	}
}

// RollbackPath returns a fresh path for a snapshot taken before a change.
func (c *Committer) RollbackPath() string {
	dir := c.AuditDir
	if dir == "" {
		dir = DefaultAuditDir()
	}
	return filepath.Join(dir,
		fmt.Sprintf("rollback-%s.nft", time.Now().Format("20060102-150405.000")))
}
