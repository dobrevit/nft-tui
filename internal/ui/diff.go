package ui

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"strings"
	"time"

	"github.com/gdamore/tcell/v2"
	"github.com/rivo/tview"

	"github.com/dobrevit/nft-tui/internal/nft"
	"github.com/dobrevit/nft-tui/internal/staged"
)

// dryRunState tracks the outcome of the most recent `nft -c -f`
// invocation against the current staged ChangeList.
type dryRunState int

const (
	dryRunNotRun dryRunState = iota
	dryRunPass
	dryRunFail
)

// buildDiffPage assembles the staged-changes / diff page. Two stacked
// panes: a TextView listing the staged ops (with real before/after for
// ReplaceRule), and a TextView showing the raw nft script that will be
// passed to nft -f.
//
// F3 dry-runs, u unstages the selected op, U unstages everything, Esc
// returns to the explorer. F2 (commit) lands in Phase 3.3.
func (e *Explorer) buildDiffPage() tview.Primitive {
	e.diffSummary = tview.NewTextView().
		SetDynamicColors(true).
		SetWrap(false)
	e.diffSummary.SetBorder(true).
		SetTitle(" Staged changes ").
		SetTitleAlign(tview.AlignLeft)
	attachTextViewScrollHints(e.diffSummary)

	e.diffScript = tview.NewTextView().
		SetDynamicColors(false).
		SetWrap(false)
	e.diffScript.SetBorder(true).
		SetTitle(" nft script (will be passed to nft -f) ").
		SetTitleAlign(tview.AlignLeft)
	attachTextViewScrollHints(e.diffScript)

	e.diffStatus = tview.NewTextView().
		SetDynamicColors(true).
		SetTextAlign(tview.AlignLeft)

	footer := tview.NewTextView().
		SetDynamicColors(true).
		SetTextAlign(tview.AlignLeft).
		SetText("[yellow]F2[-] commit (after F3 passes)   [yellow]F3[-] dry-run   [yellow]u[-] unstage last   [yellow]U[-] unstage all   [yellow]Esc[-] back")

	inner := tview.NewFlex().SetDirection(tview.FlexRow).
		AddItem(e.diffSummary, 0, 2, true).
		AddItem(e.diffScript, 0, 3, false).
		AddItem(e.diffStatus, 1, 0, false).
		AddItem(footer, 1, 0, false)
	inner.SetBorder(true).
		SetTitle(" Diff & commit ").
		SetTitleAlign(tview.AlignLeft)
	inner.SetInputCapture(e.diffInputCapture)
	e.diffLayout = inner

	// Centre at ~80% width / 90% height.
	return tview.NewFlex().SetDirection(tview.FlexColumn).
		AddItem(nil, 0, 1, false).
		AddItem(
			tview.NewFlex().SetDirection(tview.FlexRow).
				AddItem(nil, 0, 1, false).
				AddItem(inner, 0, 18, true).
				AddItem(nil, 0, 1, false),
			0, 9, true,
		).
		AddItem(nil, 0, 1, false)
}

func (e *Explorer) diffInputCapture(ev *tcell.EventKey) *tcell.EventKey {
	switch ev.Key() {
	case tcell.KeyEsc:
		e.closeDiff()
		return nil
	case tcell.KeyF2:
		e.commitStaged()
		return nil
	case tcell.KeyF3:
		e.runDryRun()
		return nil
	}
	switch ev.Rune() {
	case 'u':
		if _, ok := e.staged.Pop(); ok {
			e.dryRun = dryRunNotRun // staged list changed; previous result stale
			e.refreshDiff()
			e.refreshStatusBar(e.rs.FetchedAt)
		}
		return nil
	case 'U':
		e.staged.Clear()
		e.dryRun = dryRunNotRun
		e.refreshDiff()
		e.refreshStatusBar(e.rs.FetchedAt)
		return nil
	}
	return ev
}

// openDiff shows the diff page and repopulates it from the current
// staged ChangeList.
func (e *Explorer) openDiff() {
	e.refreshDiff()
	e.pages.ShowPage("diff")
	e.app.SetFocus(e.diffSummary)
}

// closeDiff returns to the main explorer.
func (e *Explorer) closeDiff() {
	e.pages.HidePage("diff")
	e.refreshDetail() // something may have been unstaged
	e.app.SetFocus(e.tree)
}

// refreshDiff repopulates the two panes from e.staged. Called on open
// and after any staged-list mutation.
func (e *Explorer) refreshDiff() {
	ops := e.staged.Ops()
	e.diffSummary.SetTitle(fmt.Sprintf(" Staged changes (%d) ", len(ops)))
	e.diffSummary.SetText(e.renderDiffSummary(ops))
	e.diffScript.SetText(renderNFTScript(ops))
	e.refreshDryRunStatus()
}

func (e *Explorer) refreshDryRunStatus() {
	// One line will do, except for what went wrong.
	height := 1
	if e.dryRun == dryRunFail {
		height = 7
	}
	e.diffLayout.ResizeItem(e.diffStatus, height, 0)
	switch e.dryRun {
	case dryRunNotRun:
		if e.staged.Len() == 0 {
			e.diffStatus.SetText("[gray]nothing staged[-]")
		} else {
			e.diffStatus.SetText("[gray]dry-run: not yet run — press F3 to validate[-]")
		}
	case dryRunPass:
		e.diffStatus.SetText("[green]dry-run: ✓ OK — safe to commit[-]")
	case dryRunFail:
		e.diffStatus.SetText("[red]dry-run: ✗ FAILED[-]\n" + escLines(e.dryRunErr))
	}
}

// renderDiffSummary produces the [::b]summary[::-] of staged ops with a
// real before/after for ReplaceRule by looking up the original rule via
// the explorer's ruleIdx (captured at the most recent read).
func (e *Explorer) renderDiffSummary(ops []staged.Op) string {
	if len(ops) == 0 {
		return "[gray](no staged changes — open the editor with `a` to add a rule)[-]"
	}
	var b strings.Builder
	for i, op := range ops {
		fmt.Fprintf(&b, "[::b][%d][::-] ", i+1)
		switch v := op.(type) {
		case *staged.AddRule:
			fmt.Fprintf(&b, "[green]+ add[-]   %s %s %s\n      %s",
				v.Family, esc(v.Table), esc(v.Chain), escLines(v.Body))
			if v.Comment != "" {
				fmt.Fprintf(&b, ` comment "%s"`, esc(v.Comment))
			}
			b.WriteByte('\n')

		case *staged.InsertRule:
			fmt.Fprintf(&b, "[green]+ insert[-] %s %s %s @position %d\n      %s",
				v.Family, esc(v.Table), esc(v.Chain), v.Position, escLines(v.Body))
			if e.isStale(v) {
				b.WriteString(staleMark)
			}
			b.WriteByte('\n')

		case *staged.DeleteRule:
			fmt.Fprintf(&b, "[red]- delete[-]  %s %s %s handle %d",
				v.Family, esc(v.Table), esc(v.Chain), v.Handle)
			if old, ok := e.pickedRule(v, v.Rules()[0]); ok {
				fmt.Fprintf(&b, "\n      [red]was:[-] %s", esc(old))
			} else {
				b.WriteString(staleMark)
			}
			b.WriteByte('\n')

		case *staged.ReplaceRule:
			fmt.Fprintf(&b, "[yellow]~ replace[-] %s %s %s handle %d\n",
				v.Family, esc(v.Table), esc(v.Chain), v.Handle)
			old, ok := e.pickedRule(v, v.Rules()[0])
			if ok {
				fmt.Fprintf(&b, "      [red]- %s[-]\n", esc(old))
			}
			fmt.Fprintf(&b, "      [green]+ %s[-]", escLines(v.Body))
			if v.Comment != "" {
				fmt.Fprintf(&b, ` comment "%s"`, esc(v.Comment))
			}
			if !ok {
				b.WriteString(staleMark)
			}
			b.WriteByte('\n')

		case *staged.MoveRules:
			fmt.Fprintf(&b, "[yellow]↕ move[-]    %s", esc(v.String()))
			for i := range v.Moves {
				m := &v.Moves[i]
				side := "before"
				if m.After {
					side = "after"
				}
				fmt.Fprintf(&b, "\n      #%d to %s #%d", m.Rule.Handle, side, m.To.Handle)
				if to, ok := e.pickedRule(v, m.To); ok {
					fmt.Fprintf(&b, " (%s)", esc(truncate(to, 40)))
				}
				old, ok := e.pickedRule(v, m.Rule)
				body, comment := splitCommentFromNFT(old)
				if ok && (normaliseBody(body) != normaliseBody(m.Body) || comment != m.Comment) {
					fmt.Fprintf(&b, "\n      [red]- %s[-]\n      [green]+ %s[-]", esc(old), escLines(m.Body))
					if m.Comment != "" {
						fmt.Fprintf(&b, ` comment "%s"`, esc(m.Comment))
					}
				} else {
					fmt.Fprintf(&b, "\n      %s", escLines(m.Body))
				}
			}
			if e.isStale(v) {
				b.WriteString(staleMark)
			}
			b.WriteByte('\n')

		case staged.ContentsOp:
			_, what, ok := e.contentsOf(v)
			fmt.Fprintf(&b, "[red]%s[-]", esc(op.Describe()))
			if ok {
				fmt.Fprintf(&b, "\n      [red]removes:[-] %s", what)
			}
			if e.isStale(op) {
				b.WriteString(staleContentsMark)
			}
			b.WriteByte('\n')

		case *staged.DeleteSet, *staged.FlushSet:
			fmt.Fprintf(&b, "[red]%s[-]\n", esc(op.Describe()))

		case *staged.CreateTable, *staged.CreateChain, *staged.CreateSet:
			fmt.Fprintf(&b, "[green]%s[-]\n", esc(op.Describe()))
			if _, body, ok := strings.Cut(op.NFT(), "{ "); ok {
				fmt.Fprintf(&b, "      %s\n", esc(strings.TrimSuffix(body, " }")))
			}

		case *staged.Recreate:
			fmt.Fprintf(&b, "[green]%s[-]\n", esc(op.Describe()))

		case *staged.SetPolicy:
			fmt.Fprintf(&b, "[yellow]%s[-]\n", esc(op.Describe()))

		case *staged.AddElements:
			fmt.Fprintf(&b, "[green]+ add[-]   %s   %d element(s)", esc(v.String()), len(v.Elements))
			for i, el := range v.Elements {
				if i == maxShownElements {
					fmt.Fprintf(&b, "\n      … and %d more", len(v.Elements)-i)
					break
				}
				fmt.Fprintf(&b, "\n      [green]+ %s[-]", esc(el))
			}
			b.WriteByte('\n')

		case *staged.DeleteElement, *staged.ReplaceElement:
			ref := op.(staged.ElementOp)
			key, value := ref.Element()
			if value != "" {
				key += " : " + value
			}
			if r, ok := op.(*staged.ReplaceElement); ok {
				fmt.Fprintf(&b, "[yellow]~ replace[-] %s\n      [red]- %s[-]\n      [green]+ %s[-]",
					esc(r.String()), esc(key), esc(r.New))
			} else {
				family, table, _ := op.Target()
				fmt.Fprintf(&b, "[red]- delete[-]  %s %s %s\n      [red]- %s[-]",
					family, esc(table), esc(ref.SetName()), esc(key))
			}
			if e.isStale(op) {
				b.WriteString(staleElementMark)
			}
			b.WriteByte('\n')

		default:
			fmt.Fprintf(&b, "%s\n", escLines(op.Describe()))
		}
		b.WriteByte('\n')
	}
	return b.String()
}

// staleMark flags an op that Committer will refuse to apply.
const staleMark = "\n      [red]✗ rule changed since you picked it — unstage and redo[-]"

const staleContentsMark = "\n      [red]✗ rules there changed since you staged this — unstage and redo[-]"

const staleElementMark = "\n      [red]✗ changed or gone since you picked it — unstage and redo[-]"

// maxShownElements limits how much of a long list the summary shows. The
// script below it has them all.
const maxShownElements = 10

// isStale reports whether op refers to a rule or element that is not, or
// no longer, the one the operator picked.
func (e *Explorer) isStale(op staged.Op) bool {
	switch v := op.(type) {
	case staged.RuleOp:
		return slices.ContainsFunc(v.Rules(), func(p staged.PickedRule) bool {
			_, ok := e.pickedRule(v, p)
			return !ok
		})
	case staged.ContentsOp:
		digest, _, ok := e.contentsOf(v)
		return !ok || digest != v.Contents()
	case staged.ElementOp:
		key, value := v.Element()
		for _, t := range e.rs.Tables {
			for _, s := range t.Sets {
				if setKey(s) != opSetKey(v) {
					continue
				}
				for i := range s.Elements {
					if s.Elements[i].Key == key {
						return s.Elements[i].Value != value
					}
				}
			}
		}
		return true
	}
	return false
}

// pickedRule returns the text of p, a rule op refers to. ok is false if
// that place in the ruleset no longer holds the rule the operator picked.
func (e *Explorer) pickedRule(op staged.Op, p staged.PickedRule) (text string, ok bool) {
	family, table, chain := op.Target()
	r, ok := e.ruleIdx[fmt.Sprintf("%s|%s|%s|%d", family, table, chain, p.Handle)]
	if !ok || r.ID != p.ID {
		return "", false
	}
	return r.NFT, true
}

// renderNFTScript serialises the staged ops as the file that would be
// passed to `nft -f`. Mirrors what internal/nft/commit.go writes.
func renderNFTScript(ops []staged.Op) string {
	if len(ops) == 0 {
		return "# (empty)\n"
	}
	var b strings.Builder
	for _, op := range ops {
		b.WriteString(op.NFT())
		b.WriteByte('\n')
	}
	return b.String()
}

// runDryRun invokes the Committer and stashes the result for display.
// Runs in a goroutine so the UI stays responsive against large rulesets;
// the result lands via QueueUpdateDraw.
func (e *Explorer) runDryRun() {
	if e.committer == nil {
		e.dryRun = dryRunFail
		e.dryRunErr = "no committer configured (start with --write)"
		e.refreshDryRunStatus()
		return
	}
	ops := e.staged.Ops()
	if len(ops) == 0 {
		e.dryRun = dryRunNotRun
		e.refreshDryRunStatus()
		return
	}

	e.diffStatus.SetText("[gray]dry-run: running…[-]")
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		err := e.committer.DryRun(ctx, ops)
		e.app.QueueUpdateDraw(func() {
			if err != nil {
				e.dryRun = dryRunFail
				e.dryRunErr = err.Error()
			} else {
				e.dryRun = dryRunPass
				e.dryRunErr = ""
			}
			e.refreshDryRunStatus()
		})
	}()
}

// commitStaged is the F2 entry point. Validates preconditions, then
// shows the confirmation modal — the operator must explicitly
// acknowledge before nft -f runs against the kernel. The actual apply
// is in applyCommit (called from the modal's Done handler).
func (e *Explorer) commitStaged() {
	switch {
	case !e.writeMode || e.committer == nil:
		e.diffStatus.SetText("[red]read-only mode — start with --write to commit[-]")
		return
	case e.staged.Len() == 0:
		e.diffStatus.SetText("[gray]nothing staged to commit[-]")
		return
	case e.dryRun != dryRunPass:
		e.diffStatus.SetText(
			"[yellow]press F3 first — commit requires a passing dry-run[-]")
		return
	}
	e.askCommit(fmt.Sprintf(
		"Apply %d staged change(s)?\n\nThis runs `nft -f` against the kernel. "+
			"You then have %.0f seconds to confirm that you still have access, or it is rolled back.",
		e.staged.Len(), deadmanWindow.Seconds()), commitApply, commitCancel)
}

// Buttons of the commit modal.
const (
	commitApply     = "Apply"
	commitUnguarded = "Apply without rollback"
	commitCancel    = "Cancel"
)

// askCommit opens the commit modal; the first button has the focus.
func (e *Explorer) askCommit(text string, buttons ...string) {
	e.commitConfirm.ClearButtons().AddButtons(buttons).SetText(text).SetFocus(0)
	e.pages.ShowPage("confirm-commit")
	e.app.SetFocus(e.commitConfirm)
}

// applyCommit commits the staged ops behind a dead-man's switch. Called
// from the confirmation modal's Apply branch.
func (e *Explorer) applyCommit() {
	ops := e.staged.Ops()
	slog.Info("commit starting", "ops", len(ops))
	e.deadman = &deadmanState{
		commitOps:    len(ops),
		rollbackPath: e.committer.RollbackPath(),
	}
	e.runGuard(e.committer.GuardedUndo(ops, e.undoes(ops), e.deadman.rollbackPath, deadmanWindow))
}

// applyUnguarded commits with no way back, for rulesets that can't be
// put back automatically. Only on explicit request.
func (e *Explorer) applyUnguarded() {
	ops := e.staged.Ops()
	slog.Warn("commit starting without rollback", "ops", len(ops))
	e.deadman = &deadmanState{phase: dmApply, commitOps: len(ops)}
	e.showDeadman()
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
		defer cancel()
		path, err := e.committer.Commit(ctx, ops)
		r := nft.GuardResult{Outcome: nft.GuardConfirmed, AuditPath: path, NoUndo: nft.ErrNoUndo}
		if err != nil && !errors.As(err, new(*nft.AuditError)) {
			r.Outcome = nft.GuardAborted
		}
		if r.Outcome == nft.GuardConfirmed {
			r.AuditErr = err
		} else {
			r.Err = err
		}
		e.app.QueueUpdateDraw(func() { e.finishCommit(r) })
	}()
}

// finishCommit shows how a commit ended.
func (e *Explorer) finishCommit(r nft.GuardResult) {
	n := e.deadman.commitOps
	audit := ""
	if r.AuditPath != "" {
		audit = "  audit: " + esc(r.AuditPath)
	}
	if r.AuditErr != nil {
		audit += "  [red]" + esc(r.AuditErr.Error()) + "[-]"
	}

	msg := ""
	switch r.Outcome {
	case nft.GuardConfirmed:
		slog.Info("commit applied", "ops", n, "audit", r.AuditPath)
		if r.NoUndo == nil {
			audit = "  Z undoes this" + audit
		} else {
			audit += "  [yellow]" + esc(r.NoUndo.Error()) + "[-]"
		}
		msg = fmt.Sprintf("[green]committed %d change(s)[-]", n) + audit
	case nft.GuardCancelled:
		msg = fmt.Sprintf("[yellow]rolled back %d change(s)[-]", n) + audit
	case nft.GuardExpired:
		msg = fmt.Sprintf("[yellow]not confirmed in time — rolled back %d change(s)[-]", n) + audit
	case nft.GuardRollbackFailed:
	default:
		slog.Error("commit failed", "ops", n, "err", r.Err.Error())
		if r.RolledBack {
			msg = "[red]commit failed and was rolled back: " + esc(r.Err.Error()) + "[-]"
			break
		}
		// Nothing happened: leave the changes staged for another try.
		e.closeDeadman("")
		e.app.SetFocus(e.diffSummary)
		if errors.Is(r.Err, nft.ErrNoRollback) {
			// nft's first message says why; what follows is an excerpt
			// of a script the operator didn't write.
			why := strings.SplitN(r.Err.Error(), "\n", 3)
			e.askCommit("No automatic rollback for this commit: "+
				escLines(truncate(strings.Join(why[:min(2, len(why))], "\n"), 250))+
				"\n\nIf it cuts off your access, nothing will undo it.",
				commitCancel, commitUnguarded)
			return
		}
		e.dryRun = dryRunFail
		e.dryRunErr = "commit failed: " + r.Err.Error()
		e.refreshDryRunStatus()
		return
	}
	e.rulesetReplaced(r, msg)
}

// buildCommitConfirm constructs the tview.Modal that gates F2; askCommit
// fills it in.
func (e *Explorer) buildCommitConfirm() tview.Primitive {
	e.commitConfirm = tview.NewModal().
		SetDoneFunc(func(_ int, label string) {
			e.pages.HidePage("confirm-commit")
			switch label {
			case commitApply:
				e.applyCommit()
			case commitUnguarded:
				e.applyUnguarded()
			default:
				e.app.SetFocus(e.diffSummary)
			}
		})
	return e.commitConfirm
}
