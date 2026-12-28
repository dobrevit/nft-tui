package ui

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/gdamore/tcell/v2"
	"github.com/rivo/tview"

	"github.com/dobrevit/nft-tui/internal/model"
	"github.com/dobrevit/nft-tui/internal/nft"
	"github.com/dobrevit/nft-tui/internal/staged"
)

// History of commits, and undoing them. An undo stages the opposite
// changes: from there on it is a commit like any other.

// stagedUndo remembers which commit the staged changes undo.
type stagedUndo struct {
	of  string // file name of its script
	ops []staged.Op
}

func (e *Explorer) buildHistoryPage() tview.Primitive {
	e.historyTable = tview.NewTable().SetSelectable(true, false).SetFixed(1, 0)
	e.historyTable.SetBorder(true).SetTitle(" Latest first ").SetTitleAlign(tview.AlignLeft)
	attachTableScrollHints(e.historyTable)
	e.historyTable.SetSelectionChangedFunc(func(row, _ int) { e.showHistoryEntry(row - 1) })
	e.historyScript = tview.NewTextView().SetWrap(false)
	e.historyScript.SetBorder(true).SetTitle(" nft script ").SetTitleAlign(tview.AlignLeft)
	attachTextViewScrollHints(e.historyScript)
	e.historyHint = tview.NewTextView().SetDynamicColors(true).SetWordWrap(true)
	footer := tview.NewTextView().SetDynamicColors(true).
		SetText("[yellow]Enter[-] undo the selected one   [yellow]Tab[-] list/script   [yellow]Esc[-] back")

	page := tview.NewFlex().SetDirection(tview.FlexRow).
		AddItem(e.historyTable, 0, 3, true).
		AddItem(e.historyScript, 0, 2, false).
		AddItem(e.historyHint, 4, 0, false).
		AddItem(footer, 1, 0, false)
	page.SetBorder(true).SetTitle(" History ").SetTitleAlign(tview.AlignLeft)
	page.SetInputCapture(func(ev *tcell.EventKey) *tcell.EventKey {
		switch {
		case ev.Key() == tcell.KeyEsc:
			e.closeHistory()
		case ev.Key() == tcell.KeyTab:
			if e.historyTable.HasFocus() {
				e.app.SetFocus(e.historyScript)
			} else {
				e.app.SetFocus(e.historyTable)
			}
		case ev.Key() == tcell.KeyEnter || ev.Rune() == 'Z':
			if row, _ := e.historyTable.GetSelection(); row >= 1 && row <= len(e.history) {
				e.undo(row - 1)
			}
		default:
			return ev
		}
		return nil
	})
	return page
}

// loadHistory reads the audit log into e.history.
func (e *Explorer) loadHistory() bool {
	if e.committer == nil || e.committer.AuditDir == "" {
		e.notify("[yellow]no history: there is no audit directory[-]")
		return false
	}
	entries, err := e.committer.History()
	if err != nil {
		e.notify("[red]can't read the history: " + esc(err.Error()) + "[-]")
		return false
	}
	e.history = entries
	return true
}

// openHistory shows the history with entry i selected.
func (e *Explorer) openHistory(i int) {
	e.historyTable.Clear()
	for col, h := range []string{"WHEN", "WHO", "WHAT", ""} {
		e.historyTable.SetCell(0, col, headerCell(h))
	}
	for i := range e.history {
		h := &e.history[i]
		who := h.SudoUser
		if who == "" {
			who = h.User
		}
		if who == "" {
			who = fmt.Sprint(h.UID)
		}
		what, state := fmt.Sprintf("%d change(s)", h.Ops), ""
		switch {
		case h.Action == "save":
			what = "saved to " + h.File
		case h.Action != "commit":
			what = h.Action + " " + filepath.Base(h.File)
		case h.Undoes != "":
			what = "undo of the commit " + e.commitTime(h.Undoes)
		}
		color := tcell.ColorWhite
		switch {
		case h.RolledBack:
			state, color = "rolled back", tcell.ColorGray
		case h.Undone:
			state, color = "undone", tcell.ColorGray
		}
		for col, text := range []string{h.At.Local().Format("2006-01-02 15:04:05"), who, what, state} {
			e.historyTable.SetCell(i+1, col, dataCell(esc(text)).SetTextColor(color))
		}
	}
	if len(e.history) == 0 {
		e.historyTable.SetCell(1, 0, dataCell("[gray]<nothing committed yet>[-]"))
	}
	e.historyTable.Select(i+1, 0)
	e.showHistoryEntry(i)
	e.pages.ShowPage("history")
	e.app.SetFocus(e.historyTable)
}

// commitTime tells when the commit with that script was made.
func (e *Explorer) commitTime(file string) string {
	for i := range e.history {
		if e.history[i].File == file {
			return "of " + e.history[i].At.Local().Format("2006-01-02 15:04:05")
		}
	}
	return file
}

func (e *Explorer) closeHistory() {
	e.pages.HidePage("history")
	e.app.SetFocus(e.tree)
}

// maxHistoryScript limits how much of a script the page shows.
const maxHistoryScript = 64 << 10

func (e *Explorer) showHistoryEntry(i int) {
	e.historyHint.SetText("")
	if i < 0 || i >= len(e.history) {
		e.historyScript.SetText("")
		return
	}
	h := &e.history[i]
	text := h.Body
	if len(text) > maxHistoryScript {
		text = text[:maxHistoryScript] + "\n…"
	}
	if h.Action != "commit" {
		text = "from " + h.File
	}
	lines := strings.Split(text, "\n")
	for i := range lines {
		lines[i] = model.Printable(lines[i])
	}
	if h.Action == "save" {
		lines = []string{"the live ruleset, to " + model.Printable(h.File)}
		if h.Saved != "" {
			lines = append(lines, "old content: "+filepath.Join(e.committer.AuditDir, filepath.Base(h.Saved)))
		}
	}
	e.historyScript.SetText(strings.Join(lines, "\n")).ScrollToBeginning()
	if h.Action == "save" {
		return
	}
	e.historyHint.SetText("[gray]" + esc("file: "+filepath.Join(e.committer.AuditDir, filepath.Base(h.File))) + "[-]")
}

// undoLast undoes the latest commit that isn't undone and isn't an undo.
func (e *Explorer) undoLast() {
	if !e.canWrite() || !e.loadHistory() {
		return
	}
	i := slices.IndexFunc(e.history, func(h nft.HistoryEntry) bool {
		return !h.RolledBack && !h.Undone && h.Undoes == "" && h.Action != "save"
	})
	if i < 0 {
		e.notify("[yellow]nothing to undo[-]")
		return
	}
	e.undo(i)
}

// undo stages what takes back entry i of e.history, and shows it. If that
// isn't possible it says why, on the history page.
func (e *Explorer) undo(i int) {
	h := &e.history[i]
	refuse := func(why string) {
		e.openHistory(i)
		e.historyHint.SetText("[yellow]" + esc(why) + "[-]")
	}
	switch {
	case !e.canWrite():
		refuse("read-only mode — start with --write to undo")
		return
	case h.Action == "save":
		why := "Saving didn't change the live ruleset, so there is nothing to undo."
		if h.Saved != "" {
			why += " The file from before is " + filepath.Join(e.committer.AuditDir, filepath.Base(h.Saved)) + "."
		}
		refuse(why)
		return
	case h.RolledBack:
		refuse("This was rolled back, so there is nothing to undo.")
		return
	case h.Undone:
		refuse("This is undone already. To do it again, undo the undo.")
		return
	case e.staged.Len() > 0:
		refuse("There are staged changes. Commit or unstage them first (D).")
		return
	}

	saved := ""
	if h.Saved != "" {
		saved = filepath.Join(e.committer.AuditDir, filepath.Base(h.Saved))
		if _, err := os.Stat(saved); err != nil {
			saved = ""
		}
	}
	if h.Action != "commit" {
		if saved == "" {
			refuse("The ruleset from before this restore isn't there any more.")
			return
		}
		e.closeHistory()
		e.requestRestore(saved) // asks first
		return
	}

	u, err := e.committer.LoadUndo(h.File)
	var ops []staged.Op
	if err == nil {
		e.FullRebuild() // to check against what is there now
		ops, err = u.Resolve(e.rs)
	}
	if err != nil {
		why := err.Error()
		if errors.Is(err, nft.ErrNoUndo) {
			why = "This commit " + why + "."
		}
		if saved != "" {
			why += " The whole ruleset from before it is in " + saved + " (:r puts it back, and drops all changes made since)."
		}
		refuse(why)
		return
	}
	e.closeHistory()
	for _, op := range ops {
		e.stage(op)
	}
	e.stagedUndo = stagedUndo{of: h.File, ops: ops}
	e.refreshDetail()
	e.openDiff()
	e.notify(fmt.Sprintf("staged what undoes the commit of %s — F3 dry-run, F2 commit", h.At.Local().Format("2006-01-02 15:04:05")))
}

// undoes returns which commit ops undo: "" if none, or not all of it.
func (e *Explorer) undoes(ops []staged.Op) string {
	for _, op := range e.stagedUndo.ops {
		if !slices.Contains(ops, op) {
			return ""
		}
	}
	return e.stagedUndo.of
}
