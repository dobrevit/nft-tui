package ui

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/gdamore/tcell/v2"
	"github.com/rivo/tview"

	"github.com/dobrevit/nft-tui/internal/model"
	"github.com/dobrevit/nft-tui/internal/nft"
)

// Saving the live ruleset to the file that is loaded at boot, and showing
// whether they differ: in the header all the time, and in detail on a
// page of its own.

const (
	confirmSave = "Save"
	saveTimeout = 30 * time.Second
)

// SetSavePath sets the file that is loaded at boot. Without one, there is
// nothing to compare with or to save to. Call it before StartRefresh.
func (e *Explorer) SetSavePath(path string) { e.savePath = path }

// --- header ------------------------------------------------------------------

// savedSignature changes when the ruleset does, as far as we can see that.
func savedSignature(rs *model.Ruleset) [32]byte {
	h := sha256.New()
	_, _ = h.Write([]byte(outline(rs)))
	for _, t := range rs.Tables {
		for _, c := range t.Chains {
			for _, r := range c.Rules {
				_, _ = h.Write(r.ID.Sum[:])
			}
		}
		for _, s := range t.Sets {
			for i := range s.Elements {
				if el := &s.Elements[i]; el.TimeoutLeft == 0 {
					_, _ = fmt.Fprintf(h, "%q %q %q", el.Key, el.Value, el.Comment)
				}
			}
		}
	}
	return [32]byte(h.Sum(nil))
}

// queueSaveCheck has the header brought up to date if the ruleset changed.
func (e *Explorer) queueSaveCheck() {
	if e.saveCheck == nil {
		return
	}
	if sig := savedSignature(e.rs); sig != e.saveSignature {
		e.saveSignature = sig
		select {
		case e.saveCheck <- struct{}{}:
		default:
		}
	}
}

// watchSaved compares the live ruleset with the file whenever one of them
// changes, and every minute in case that went unnoticed.
func (e *Explorer) watchSaved(stop <-chan struct{}) {
	var (
		saved  *nft.Saved
		info   fs.FileInfo
		last   time.Time
		pause  time.Duration
		ticker = time.NewTicker(2 * time.Second)
	)
	defer ticker.Stop()
	for {
		changed := last.IsZero()
		select {
		case <-stop:
			return
		case <-e.saveCheck:
			changed = true
		case <-ticker.C:
		}
		now, _ := os.Stat(e.savePath)
		if !sameFile(info, now) {
			saved, info = nil, now
		}
		if !changed && saved != nil && time.Since(last) < time.Minute {
			continue
		}
		// Never spend more than a tenth of the time on this.
		select {
		case <-stop:
			return
		case <-time.After(pause - time.Since(last)):
		}

		start := time.Now()
		ctx, cancel := context.WithTimeout(context.Background(), saveTimeout)
		if saved == nil {
			var err error
			if saved, err = e.committer.ReadSaved(ctx, e.savePath); err != nil {
				slog.Warn("can't read the saved ruleset", "path", e.savePath, "err", err.Error())
			}
		}
		differs := false
		if saved != nil {
			rows, err := e.committer.CompareLive(ctx, saved)
			if err != nil {
				slog.Warn("can't compare with the saved ruleset", "err", err.Error())
			}
			differs = err == nil && (saved.Broken != "" || nft.Differs(rows))
		}
		cancel()
		last = time.Now()
		pause = 10 * last.Sub(start)
		e.app.QueueUpdateDraw(func() {
			e.unsaved = differs
			e.refreshHeader()
		})
	}
}

func sameFile(a, b fs.FileInfo) bool {
	if a == nil || b == nil {
		return a == nil && b == nil
	}
	return os.SameFile(a, b) && a.Size() == b.Size() && a.ModTime().Equal(b.ModTime())
}

// --- page --------------------------------------------------------------------

func (e *Explorer) buildSavedPage() tview.Primitive {
	e.savedTable = tview.NewTable().SetSelectable(true, false).SetFixed(1, 0)
	e.savedTable.SetBorder(true).SetTitle(" Tables ").SetTitleAlign(tview.AlignLeft)
	attachTableScrollHints(e.savedTable)
	e.savedTable.SetSelectionChangedFunc(func(row, _ int) { e.showSavedDiff(row - 1) })
	e.savedDiff = tview.NewTextView().SetDynamicColors(true).SetWrap(false)
	e.savedDiff.SetBorder(true).SetTitleAlign(tview.AlignLeft)
	attachTextViewScrollHints(e.savedDiff)
	e.savedHint = tview.NewTextView().SetDynamicColors(true).SetWordWrap(true)
	footer := tview.NewTextView().SetDynamicColors(true).
		SetText("[yellow]F2[-] save   [yellow]Space[-] what to do with the table   [yellow]R[-] reload   [yellow]Tab[-] pane   [yellow]Esc[-] back")

	e.savedLayout = tview.NewFlex().SetDirection(tview.FlexRow).
		AddItem(e.savedTable, 0, 2, true).
		AddItem(e.savedDiff, 0, 3, false).
		AddItem(e.savedHint, 1, 0, false).
		AddItem(footer, 1, 0, false)
	e.savedLayout.SetBorder(true).SetTitleAlign(tview.AlignLeft)
	e.savedLayout.SetInputCapture(e.savedInputCapture)
	return e.savedLayout
}

func (e *Explorer) buildSaveConfirm() tview.Primitive {
	e.saveConfirm = tview.NewModal().AddButtons([]string{confirmSave, commitCancel}).
		SetDoneFunc(func(_ int, label string) {
			e.pages.HidePage("confirm-save")
			e.app.SetFocus(e.savedTable)
			if label == confirmSave {
				e.save()
			}
		})
	return e.saveConfirm
}

func (e *Explorer) savedInputCapture(ev *tcell.EventKey) *tcell.EventKey {
	switch {
	case ev.Key() == tcell.KeyEsc:
		e.pages.HidePage("saved")
		e.app.SetFocus(e.tree)
	case ev.Key() == tcell.KeyTab:
		if e.savedTable.HasFocus() {
			e.app.SetFocus(e.savedDiff)
		} else {
			e.app.SetFocus(e.savedTable)
		}
	case ev.Key() == tcell.KeyF2:
		e.requestSave()
	case ev.Rune() == 'R':
		e.openSaved()
	case ev.Rune() == ' ':
		row, _ := e.savedTable.GetSelection()
		if row >= 1 && row <= len(e.saveRows) {
			r := &e.saveRows[row-1]
			choices := r.Choices()
			r.Choice = choices[(slices.Index(choices, r.Choice)+1)%len(choices)]
			e.refreshSaved()
		}
	default:
		return ev
	}
	return nil
}

// openSaved shows the page and starts comparing.
func (e *Explorer) openSaved() {
	if e.committer == nil || e.savePath == "" {
		e.notify("[yellow]there is no file to save to: see -save-file[-]")
		return
	}
	e.saved, e.saveRows = nil, nil
	e.savedLayout.SetTitle(" Live ruleset and " + esc(e.savePath) + " ")
	e.savedTable.Clear()
	e.savedDiff.SetText("").SetTitle("")
	e.setSavedHint("[gray]comparing…[-]")
	e.pages.ShowPage("saved")
	e.app.SetFocus(e.savedTable)
	e.saveRun++
	run := e.saveRun
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), saveTimeout)
		defer cancel()
		var rows []nft.SaveRow
		s, err := e.committer.ReadSaved(ctx, e.savePath)
		boot := ""
		if err == nil {
			rows, err = e.committer.CompareLive(ctx, s)
			boot = nft.NotLoadedAtBoot(ctx, e.savePath)
		}
		e.app.QueueUpdateDraw(func() {
			if run == e.saveRun { // the latest
				e.showSaved(s, rows, boot, err)
			}
		})
	}()
}

// showSaved fills the page.
func (e *Explorer) showSaved(s *nft.Saved, rows []nft.SaveRow, boot string, err error) {
	if err != nil {
		e.setSavedHint("[red]can't compare: " + escLines(err.Error()) + "[-]")
		return
	}
	e.saved, e.saveRows, e.saveBoot = s, rows, boot
	e.unsaved = s.Broken != "" || nft.Differs(rows)
	e.refreshHeader()
	e.refreshSaved()
	first := slices.IndexFunc(rows, func(r nft.SaveRow) bool { return r.Changes() })
	e.savedTable.Select(max(first, 0)+1, 0).ScrollToBeginning()
}

func (e *Explorer) refreshSaved() {
	e.savedTable.Clear()
	for col, h := range []string{"IN THE FILE", "TABLE", "", ""} {
		e.savedTable.SetCell(0, col, headerCell(h))
	}
	for i := range e.saveRows {
		r := &e.saveRows[i]
		t := r.Table()
		state := ""
		switch {
		case r.Same():
			state = "saved"
		case r.File == nil && e.saved.Broken == "":
			state = "not in the file"
		case r.File == nil:
		case r.Live == nil:
			state = "not live"
		default:
			added, removed := 0, 0
			for _, line := range nft.DiffTables(r.File, r.Live) {
				switch line.Op {
				case '+':
					added++
				case '-':
					removed++
				}
			}
			state = fmt.Sprintf("differs: +%d -%d", added, removed)
		}
		var notes []string
		if t.ManagedBy != "" {
			notes = append(notes, "managed by "+t.ManagedBy)
		}
		if t.Problem != "" {
			notes = append(notes, "can't be saved: "+t.Problem)
		}
		color := tcell.ColorWhite
		if !r.Changes() {
			color = tcell.ColorGray
		}
		for col, text := range []string{saveChoice(r), t.Ref(), state, strings.Join(notes, "; ")} {
			e.savedTable.SetCell(i+1, col, dataCell(esc(text)).SetTextColor(color))
		}
	}
	if len(e.saveRows) == 0 {
		e.savedTable.SetCell(1, 0, dataCell("[gray]<no tables>[-]"))
	}
	row, _ := e.savedTable.GetSelection()
	e.showSavedDiff(row - 1)
	e.setSavedHint(e.savedNotes()...)
}

func keepsOld(r nft.SaveRow) bool { return r.Choice == nft.SaveKeep }

// saveChoice says what will be in the file for a table.
func saveChoice(r *nft.SaveRow) string {
	switch {
	case r.Same() && r.Choice != nft.SaveNot:
		return "as it is"
	case r.Choice == nft.SaveLive:
		return "live version"
	case r.Choice == nft.SaveKeep:
		return "keep old version"
	case r.File != nil:
		return "remove"
	}
	return "leave out"
}

func (e *Explorer) showSavedDiff(i int) {
	if i < 0 || i >= len(e.saveRows) {
		e.savedDiff.SetText("").SetTitle("")
		return
	}
	r := &e.saveRows[i]
	e.savedDiff.SetTitle(" What changes in the file: " + esc(model.Printable(r.Table().Ref())) + " ")
	if !r.Changes() {
		e.savedDiff.SetText("[gray]nothing[-]")
		return
	}
	var b strings.Builder
	for _, line := range nft.DiffTables(r.File, r.Result()) {
		text := esc(strings.ReplaceAll(line.Text, "\t", "  "))
		switch line.Op {
		case '+':
			b.WriteString("[green]+" + text + "[-]\n")
		case '-':
			b.WriteString("[red]-" + text + "[-]\n")
		case '@':
			b.WriteString("[gray] …[-]\n")
		default:
			b.WriteString(" " + text + "\n")
		}
	}
	e.savedDiff.SetText(b.String()).ScrollToBeginning()
}

// savedNotes says what to know before saving.
func (e *Explorer) savedNotes() []string {
	s := e.saved
	var out []string
	warn := func(text string) { out = append(out, "[yellow]"+esc(text)+"[-]") }
	switch {
	case !s.Exists:
		out = append(out, "[gray]The file doesn't exist yet.[-]")
	case s.Broken != "":
		warn("nft can't load the file as it is: " + s.Broken)
	case !nft.Differs(e.saveRows) && !slices.ContainsFunc(e.saveRows, keepsOld):
		out = append(out, "[green]The file is up to date.[-]")
	}
	if e.saveBoot != "" {
		warn(e.saveBoot + ", so the file isn't loaded at boot.")
	}
	if len(s.Loses) > 0 {
		warn("Lost from the file when saving: " + strings.Join(s.Loses, ", ") + ". A copy is kept.")
	}
	if s.Flushes && slices.ContainsFunc(e.saveRows, func(r nft.SaveRow) bool { return r.Result() == nil && r.Live != nil }) {
		out = append(out, "[gray]Reloading the file removes the tables that aren't in it: it has flush ruleset.[-]")
	}
	temporary := 0
	var interfaces []string
	for i := range e.saveRows {
		if t := e.saveRows[i].Result(); t != nil {
			temporary += t.Temporary
			interfaces = append(interfaces, t.Interfaces()...)
		}
	}
	if temporary > 0 {
		out = append(out, fmt.Sprintf("[gray]Not saved: %d element(s) that expire.[-]", temporary))
	}
	if len(interfaces) > 0 {
		slices.Sort(interfaces)
		warn("Loads only if these interfaces exist by then: " + strings.Join(slices.Compact(interfaces), ", ") + ". iifname/oifname don't need that.")
	}
	if n := e.staged.Len(); n > 0 {
		warn(fmt.Sprintf("%d staged change(s) aren't live yet, so not saved either.", n))
	}
	return out
}

// setSavedHint shows lines below the diff, with as much room as they need.
func (e *Explorer) setSavedHint(lines ...string) {
	text := strings.Join(lines, "\n")
	e.savedHint.SetText(text).ScrollToBeginning()
	_, _, width, _ := e.savedLayout.GetInnerRect()
	height := len(tview.WordWrap(text, max(width, 40)))
	e.savedLayout.ResizeItem(e.savedHint, min(max(height, 1), 7), 0)
}

func (e *Explorer) requestSave() {
	refuse := func(why string) { e.setSavedHint("[yellow]" + esc(why) + "[-]") }
	switch {
	case e.saved == nil:
		return // still comparing, or that failed
	case !e.writeMode:
		refuse("read-only mode — start with --write to save")
		return
	case e.saved.Broken == "" && !nft.Differs(e.saveRows):
		refuse("There is nothing to change in the file.")
		return
	}
	n := 0
	for i := range e.saveRows {
		if e.saveRows[i].Result() != nil {
			n++
		}
	}
	text := fmt.Sprintf("Write %d table(s) to %s?", n, esc(e.saved.Path))
	if n == 0 {
		text = fmt.Sprintf("Write a file without any tables to %s?", esc(e.saved.Path))
	}
	if len(e.saved.Loses) > 0 {
		text += "\n\nThis loses " + esc(strings.Join(e.saved.Loses, ", ")) + "."
	}
	if e.saved.Broken != "" {
		text += "\n\nnft can't load the old file. What is in it but not live is lost."
	}
	if e.saved.Exists {
		text += "\n\nA copy of the old file is kept."
	}
	e.saveConfirm.SetText(text).SetFocus(0)
	e.pages.ShowPage("confirm-save")
	e.app.SetFocus(e.saveConfirm)
}

func (e *Explorer) save() {
	s, rows := e.saved, slices.Clone(e.saveRows)
	e.saved = nil // no second time
	e.setSavedHint("[gray]saving…[-]")
	e.saveRun++
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), saveTimeout)
		defer cancel()
		backup, err := e.committer.Save(ctx, s, rows)
		e.app.QueueUpdateDraw(func() { e.finishSave(s, rows, backup, err) })
	}()
}

func (e *Explorer) finishSave(s *nft.Saved, rows []nft.SaveRow, backup string, err error) {
	incomplete := ""
	if errors.As(err, new(*nft.AuditError)) {
		incomplete, err = "  [red]but it isn't in the audit log[-]", nil
	}
	if err != nil {
		slog.Error("save failed", "path", s.Path, "err", err.Error())
		e.saved = s
		hint := "[red]" + escLines(err.Error()) + "[-]"
		if errors.Is(err, nft.ErrSavedChanged) {
			hint = "[red]Not saved: " + esc(err.Error()) + ".[-] Press R to compare again."
		}
		e.setSavedHint(hint)
		return
	}
	slog.Info("ruleset saved", "path", s.Path, "backup", backup)
	e.unsaved = slices.ContainsFunc(rows, keepsOld)
	e.refreshHeader()
	if name, _ := e.pages.GetFrontPage(); name == "saved" {
		e.pages.HidePage("saved")
		e.app.SetFocus(e.tree)
	}
	msg := "[green]saved to " + esc(s.Path) + "[-]" + incomplete
	if backup != "" {
		msg += "  old: " + esc(filepath.Base(backup))
	}
	e.notify(msg)
}
