package ui

import (
	"fmt"
	"strings"

	"github.com/gdamore/tcell/v2"
	"github.com/rivo/tview"

	"github.com/dobrevit/nft-tui/internal/check"
	"github.com/dobrevit/nft-tui/internal/model"
	"github.com/dobrevit/nft-tui/internal/nft"
)

// Page with what the checks found in the live ruleset.

type checksPage struct {
	table  *tview.Table
	detail *tview.TextView
	hint   *tview.TextView

	all        []check.Finding
	shown      []check.Finding // what is in the table
	hideNoHits bool
}

func (e *Explorer) buildChecksPage() tview.Primitive {
	p := &e.checks
	p.table = tview.NewTable().SetSelectable(true, false).SetFixed(1, 0)
	p.table.SetBorder(true).SetTitleAlign(tview.AlignLeft)
	attachTableScrollHints(p.table)
	p.table.SetSelectionChangedFunc(func(row, _ int) { e.showFinding(row - 1) })
	p.table.SetSelectedFunc(func(_, _ int) { e.goToFinding(false) })
	p.detail = tview.NewTextView().SetDynamicColors(true).SetWordWrap(true)
	p.detail.SetBorder(true).SetTitle(" Why ").SetTitleAlign(tview.AlignLeft)
	attachTextViewScrollHints(p.detail)
	p.hint = tview.NewTextView().SetDynamicColors(true).SetWordWrap(true)
	footer := tview.NewTextView().SetDynamicColors(true).
		SetText("[yellow]Enter[-] go there   [yellow]b[-] go to the rule before it   [yellow]Space[-] no hits on/off   [yellow]Esc[-] back")

	page := tview.NewFlex().SetDirection(tview.FlexRow).
		AddItem(p.table, 0, 3, true).
		AddItem(p.detail, 8, 0, false).
		AddItem(p.hint, 2, 0, false).
		AddItem(footer, 1, 0, false)
	page.SetBorder(true).SetTitle(" Ruleset checks ").SetTitleAlign(tview.AlignLeft)
	page.SetInputCapture(func(ev *tcell.EventKey) *tcell.EventKey {
		switch {
		case ev.Key() == tcell.KeyEsc:
			e.closeChecks()
		case ev.Key() == tcell.KeyTab:
			if p.table.HasFocus() {
				e.app.SetFocus(p.detail)
			} else {
				e.app.SetFocus(p.table)
			}
		case ev.Rune() == 'b':
			e.goToFinding(true)
		case ev.Rune() == ' ':
			p.hideNoHits = !p.hideNoHits
			e.refreshChecks()
		default:
			return ev
		}
		return nil
	})
	return page
}

func (e *Explorer) openChecks() {
	e.pages.ShowPage("checks")
	e.app.SetFocus(e.checks.table)
	e.runChecks()
}

func (e *Explorer) closeChecks() {
	e.pages.HidePage("checks")
	e.app.SetFocus(e.tree)
}

// runChecks checks the ruleset that is shown.
func (e *Explorer) runChecks() {
	e.checks.all = check.Ruleset(e.rs)
	e.refreshChecks()
}

// sameFinding reports whether a and b are about the same thing, also if the
// ruleset was read again in between.
func sameFinding(a, b *check.Finding) bool {
	return a.Kind == b.Kind && findingPlace(a) == findingPlace(b)
}

func findingPlace(f *check.Finding) string {
	place := fmt.Sprintf("%s %s", f.Table.Family, f.Table.Name)
	switch {
	case f.Rule != nil:
		place += fmt.Sprintf(" › %s #%d", f.Chain.Name, f.Rule.Handle)
	case f.Chain != nil:
		place += " › " + f.Chain.Name
	case f.Set != nil:
		place += " @" + f.Set.Name
	}
	return place
}

func (e *Explorer) refreshChecks() {
	p := &e.checks
	row, _ := p.table.GetSelection()
	var old *check.Finding
	if row >= 1 && row <= len(p.shown) {
		old = &p.shown[row-1]
	}
	p.shown = nil
	counts := map[check.Kind]int{}
	for i := range p.all {
		counts[p.all[i].Kind]++
		if p.all[i].Kind != check.NoHits || !p.hideNoHits {
			p.shown = append(p.shown, p.all[i])
		}
	}

	p.table.Clear()
	for col, h := range []string{"FOUND", "WHERE", "WHAT"} {
		p.table.SetCell(0, col, headerCell(h).SetExpansion(0))
	}
	selected := min(max(row, 1), max(len(p.shown), 1))
	for i := range p.shown {
		f := &p.shown[i]
		if old != nil && sameFinding(old, f) {
			selected = i + 1
		}
		what := ""
		switch {
		case f.Rule != nil:
			what = nft.WithoutCounts(f.Rule.NFT)
		case f.Chain != nil:
			what = fmt.Sprintf("%d rule(s)", len(f.Chain.Rules))
		case f.Set != nil:
			what = fmt.Sprintf("%d element(s)", len(f.Set.Elements))
		}
		color := tcell.ColorWhite
		switch f.Kind {
		case check.NeverRuns:
			color = tcell.ColorRed
		case check.Redundant, check.Repeated:
			color = tcell.ColorYellow
		case check.NoHits:
			color = tcell.ColorGray
		}
		for col, text := range []string{f.Kind.String(), findingPlace(f), what} {
			p.table.SetCell(i+1, col, tview.NewTableCell(esc(text)).SetTextColor(color))
		}
	}
	if len(p.shown) == 0 {
		p.table.SetCell(1, 0, tview.NewTableCell("[green]nothing found[-]"))
	}

	var title []string
	for k := check.NeverRuns; k <= check.NoHits; k++ {
		if counts[k] > 0 {
			title = append(title, fmt.Sprintf("%s: %d", k, counts[k]))
		}
	}
	p.table.SetTitle(" " + strings.Join(append(title, "")[:max(len(title), 1)], ", ") + " ")
	p.table.Select(selected, 0)
	e.showFinding(selected - 1)
	p.hint.SetText(strings.Join(e.checksNotes(), "\n"))
}

// checksNotes says what the checks didn't look at.
func (e *Explorer) checksNotes() []string {
	var out []string
	if n := e.staged.Len(); n > 0 {
		out = append(out, fmt.Sprintf("[yellow]These are the live rules, without your %d staged change(s).[-]", n))
	}
	uncounted := 0
	for _, r := range e.ruleIdx {
		if !r.Counter.Present {
			uncounted++
		}
	}
	if uncounted > 0 {
		out = append(out, fmt.Sprintf("[gray]%d rule(s) have no counter, so there is no telling if they get hits: C adds one.[-]", uncounted))
	}
	return out
}

func (e *Explorer) showFinding(i int) {
	p := &e.checks
	if i < 0 || i >= len(p.shown) {
		p.detail.SetText("")
		return
	}
	f := &p.shown[i]
	var b strings.Builder
	b.WriteString(esc(f.Text) + "\n")
	for _, r := range []*model.Rule{f.By, f.Rule} {
		if r != nil {
			fmt.Fprintf(&b, "[gray]#%d[-] %s\n", r.Handle, esc(nft.WithoutCounts(r.NFT)))
		}
	}
	if owner := nft.TableOwner(f.Table.Name); owner != "" {
		fmt.Fprintf(&b, "[yellow]%s manages this table, so it may undo your changes.[-]\n", owner)
	}
	p.detail.SetText(b.String()).ScrollToBeginning()
}

// goToFinding closes the page and selects what the finding is about, or the
// rule that is the reason.
func (e *Explorer) goToFinding(reason bool) {
	p := &e.checks
	row, _ := p.table.GetSelection()
	if row < 1 || row > len(p.shown) {
		return
	}
	f := p.shown[row-1]
	rule := f.Rule
	if reason {
		if rule = f.By; rule == nil {
			return
		}
	}
	e.closeChecks()
	if f.Set != nil {
		e.jumpToSet(f.Set)
		return
	}
	e.goTo(f.Chain, rule)
}

// goTo selects a chain, and the rule unless it is nil.
func (e *Explorer) goTo(c *model.Chain, r *model.Rule) {
	if r != nil && e.filter != "" && !ruleMatches(r, e.filter) {
		e.filterInput.SetText("")
		e.filter = ""
	}
	e.jumpToChain(c)
	if r != nil {
		e.selectRule(r)
	}
}

func (e *Explorer) jumpToSet(s *model.Set) {
	if node, ok := e.nodeBySet[s]; ok {
		e.jumpToNode(node)
	}
}

// jumpToNode selects a node of the tree, wherever that is.
func (e *Explorer) jumpToNode(node *tview.TreeNode) {
	for _, n := range e.tree.GetPath(node) {
		if n != node {
			n.SetExpanded(true)
		}
	}
	e.tree.SetCurrentNode(node)
	e.onTreeChange(node) // the tree itself does that only when drawn
	e.app.SetFocus(e.tree)
}
