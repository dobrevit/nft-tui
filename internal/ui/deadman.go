package ui

import (
	"fmt"
	"time"

	"github.com/gdamore/tcell/v2"
	"github.com/rivo/tview"

	"github.com/dobrevit/nft-tui/internal/nft"
)

// deadmanPhase tracks where in the restore lifecycle we are.
type deadmanPhase int

const (
	dmIdle      deadmanPhase = iota // overlay hidden
	dmConfirm                       // showing "press Y to apply, Esc to cancel"
	dmApply                         // snapshotting + restoring (transient)
	dmCountdown                     // restored, countdown ticking
	dmDone                          // overlay hidden; final state in status bar
	dmError                         // rollback failed — overlay shows error
)

// deadmanWindow is how long the operator has to confirm after a
// restore is applied. Matches Cisco's `reload in 5` ergonomics scaled
// for nftables turnarounds.
const deadmanWindow = 60 * time.Second

// confirmGrace is how long the countdown ignores Y after it appears.
// The same key starts the restore, so without this a key repeat would
// confirm it before the operator has seen anything.
const confirmGrace = time.Second

// deadmanState is what the overlay shows. Only the UI goroutine touches
// it; the restore itself lives in guard, which runs independently.
type deadmanState struct {
	phase deadmanPhase
	// snapshotPath is the file the operator asked us to restore from.
	snapshotPath string
	// rollbackPath is where the pre-restore ruleset is saved.
	rollbackPath string
	guard        *nft.Guard
	shownAt      time.Time // when the countdown appeared
}

// buildDeadmanPage assembles the centred overlay for the restore
// confirmation + countdown. One page, two visual states driven by
// e.deadman.phase.
func (e *Explorer) buildDeadmanPage() tview.Primitive {
	e.deadmanView = tview.NewTextView().
		SetDynamicColors(true).
		SetWrap(true)
	e.deadmanView.SetBorder(true).
		SetTitle(" Restore from snapshot ").
		SetTitleAlign(tview.AlignLeft)
	e.deadmanView.SetInputCapture(e.deadmanInputCapture)

	return tview.NewFlex().SetDirection(tview.FlexColumn).
		AddItem(nil, 0, 1, false).
		AddItem(
			tview.NewFlex().SetDirection(tview.FlexRow).
				AddItem(nil, 0, 1, false).
				AddItem(e.deadmanView, 14, 0, true).
				AddItem(nil, 0, 1, false),
			0, 2, true,
		).
		AddItem(nil, 0, 1, false)
}

func (e *Explorer) deadmanInputCapture(ev *tcell.EventKey) *tcell.EventKey {
	switch e.deadman.phase {
	case dmConfirm:
		if ev.Key() == tcell.KeyEscape {
			e.closeDeadman("[yellow]restore cancelled[-]")
			return nil
		}
		if ev.Rune() == 'y' || ev.Rune() == 'Y' {
			e.beginRestore()
			return nil
		}
	case dmCountdown:
		if ev.Key() == tcell.KeyEscape {
			e.deadman.guard.Cancel()
			return nil
		}
		if ev.Rune() == 'y' || ev.Rune() == 'Y' {
			if time.Since(e.deadman.shownAt) >= confirmGrace {
				e.deadman.guard.Confirm()
			}
			return nil
		}
	case dmError:
		if ev.Key() == tcell.KeyEscape {
			e.closeDeadman("[red]rollback errored — see audit dir for the rollback file[-]")
			return nil
		}
	}
	return ev
}

// requestRestore is the entry point: `:r <path>` lands here. Shows the
// confirmation overlay; nothing touches the kernel until the operator
// presses Y.
func (e *Explorer) requestRestore(snapshotPath string) {
	// Check the mode, not just the committer: one is always configured
	// (`:w` needs it), and a restore flushes the whole ruleset.
	if !e.writeMode || e.committer == nil {
		e.setStatus("[red]read-only mode — start with --write to restore[-]")
		return
	}
	if e.deadman == nil {
		e.deadman = &deadmanState{}
	}
	if e.deadman.phase != dmIdle && e.deadman.phase != dmDone {
		e.setStatus("[yellow]a restore is already in progress[-]")
		return
	}
	e.deadman = &deadmanState{
		phase:        dmConfirm,
		snapshotPath: snapshotPath,
	}
	e.renderDeadman()
	e.pages.ShowPage("deadman")
	e.app.SetFocus(e.deadmanView)
}

// beginRestore is called when the operator confirms the initial prompt.
// The guard does the work; watchGuard only mirrors its progress.
func (e *Explorer) beginRestore() {
	e.deadman.phase = dmApply
	e.deadman.rollbackPath = e.committer.RollbackPath()
	e.deadman.guard = e.committer.GuardedRestore(
		e.deadman.snapshotPath, e.deadman.rollbackPath, deadmanWindow)
	e.activeGuard.Store(e.deadman.guard)
	e.renderDeadman()
	go e.watchGuard(e.deadman.guard)
}

// watchGuard keeps the overlay in step with g. If the terminal is
// stalled these updates block — which is why nothing here has any part
// in deciding or performing the rollback.
func (e *Explorer) watchGuard(g *nft.Guard) {
	select {
	case <-g.Done():
	case <-g.Armed():
		e.app.QueueUpdateDraw(func() {
			e.deadman.phase = dmCountdown
			e.deadman.shownAt = time.Now()
			e.renderDeadman()
		})
	}
	tick := time.NewTicker(time.Second)
	defer tick.Stop()
	for {
		select {
		case <-g.Done():
			e.app.QueueUpdateDraw(func() { e.finishRestore(g.Result()) })
			return
		case <-tick.C:
			e.app.QueueUpdateDraw(e.renderDeadman)
		}
	}
}

// finishRestore shows how a guarded restore ended.
func (e *Explorer) finishRestore(r nft.GuardResult) {
	switch r.Outcome {
	case nft.GuardConfirmed:
		e.closeDeadman("[green]restore confirmed — rollback file retained at " + esc(e.deadman.rollbackPath) + "[-]")
	case nft.GuardCancelled:
		e.closeDeadman("[yellow]restore cancelled — rolled back[-]")
	case nft.GuardExpired:
		e.closeDeadman("[yellow]dead-man's switch fired — auto-rolled back[-]")
	case nft.GuardRollbackFailed:
		e.deadman.phase = dmError
		e.renderDeadman()
		e.setStatus("[red]rollback FAILED: " + esc(r.Err.Error()) + "[-]")
		return
	default:
		e.closeDeadman("[red]restore aborted — previous ruleset in place: " + esc(r.Err.Error()) + "[-]")
		return
	}
	msg := e.status.GetText(false)
	e.FullRebuild()
	e.setStatus(msg)
}

// Shutdown must be called before the process exits, however that came
// about. If a restore is waiting for confirmation it is rolled back, and
// Shutdown returns once that's done: dying with the countdown running
// would leave an unconfirmed ruleset in place for good. ok is false if
// there was nothing to do. Safe to call from any goroutine, repeatedly.
func (e *Explorer) Shutdown() (result nft.GuardResult, ok bool) {
	g := e.activeGuard.Load()
	if g == nil {
		return nft.GuardResult{}, false
	}
	select {
	case <-g.Done():
		return g.Result(), false // settled before we were asked to exit
	default:
	}
	g.Cancel()
	<-g.Done()
	return g.Result(), true
}

// closeDeadman hides the overlay and surfaces msg on the status bar.
func (e *Explorer) closeDeadman(msg string) {
	if e.deadman != nil {
		e.deadman.phase = dmDone
	}
	e.pages.HidePage("deadman")
	e.app.SetFocus(e.tree)
	if msg != "" {
		e.setStatus(msg)
	}
}

// renderDeadman repaints the overlay according to the current phase.
func (e *Explorer) renderDeadman() {
	if e.deadman == nil {
		return
	}
	switch e.deadman.phase {
	case dmConfirm:
		e.deadmanView.SetText(fmt.Sprintf(
			"[::b]Restore the ruleset from a snapshot?[::-]\n\n"+
				"  source: %s\n\n"+
				"This will [red]flush every table[-] and then apply the file as a\n"+
				"single nft transaction. A rollback snapshot of the [::b]current[::-]\n"+
				"state is captured first; if you don't confirm within %s you\n"+
				"will be automatically rolled back.\n\n"+
				"  [yellow]Y[-] apply (with auto-rollback)        [yellow]Esc[-] cancel",
			esc(e.deadman.snapshotPath), deadmanWindow))

	case dmApply:
		e.deadmanView.SetText(
			"[gray]applying restore — taking rollback snapshot, then nft -f…[-]")

	case dmCountdown:
		remaining := time.Until(e.deadman.guard.Deadline()).Round(time.Second)
		if remaining < 0 {
			remaining = 0
		}
		bar := countdownBar(remaining, deadmanWindow)
		e.deadmanView.SetText(fmt.Sprintf(
			"[::b]Restore applied — confirm within %s or auto-rollback[::-]\n\n"+
				"  source:   %s\n"+
				"  rollback: %s\n\n"+
				"  %s   %s remaining\n\n"+
				"  [yellow]Y[-] keep new ruleset    [yellow]Esc[-] roll back now",
			deadmanWindow, esc(e.deadman.snapshotPath), esc(e.deadman.rollbackPath),
			bar, remaining))

	case dmError:
		e.deadmanView.SetText(fmt.Sprintf(
			"[red]ROLLBACK FAILED[-]\n\n"+
				"The dead-man's switch tried to restore the previous state but\n"+
				"nft -f returned an error. The rollback file is preserved at:\n\n"+
				"  %s\n\n"+
				"Investigate manually. Press [yellow]Esc[-] to dismiss this overlay.",
			esc(e.deadman.rollbackPath)))
	}
}

// countdownBar produces a fixed-width visual representation of the
// remaining time. Filled blocks shrink as the countdown advances.
func countdownBar(remaining, total time.Duration) string {
	const width = 40
	if total <= 0 {
		return ""
	}
	filled := int(float64(remaining) / float64(total) * float64(width))
	if filled < 0 {
		filled = 0
	}
	if filled > width {
		filled = width
	}
	colour := "[green]"
	switch {
	case remaining <= 5*time.Second:
		colour = "[red]"
	case remaining <= 15*time.Second:
		colour = "[yellow]"
	}
	bar := colour
	for i := 0; i < width; i++ {
		if i < filled {
			bar += "█"
		} else {
			bar += "░"
		}
	}
	bar += "[-]"
	return bar
}
