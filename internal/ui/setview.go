package ui

import (
	"fmt"
	"strings"
	"time"

	"github.com/gdamore/tcell/v2"
	"github.com/rivo/tview"

	"github.com/dobrevit/nft-tui/internal/model"
	"github.com/dobrevit/nft-tui/internal/nft"
	"github.com/dobrevit/nft-tui/internal/staged"
)

// The set page shows a set's elements in a table, for sets and maps
// alike. Its cells are made as they are drawn: blocklists get long.

type elementColumn struct {
	header string
	value  func(*model.SetElement) string
}

// elementTable feeds the set page's tview.Table.
type elementTable struct {
	tview.TableContentReadOnly
	columns  []elementColumn
	elements []*model.SetElement
	// marks holds the staged ops by element key.
	marks map[string]staged.ElementOp
	// empty is shown if there are no elements.
	empty string
}

func (t *elementTable) GetRowCount() int { return 1 + max(1, len(t.elements)) }

func (t *elementTable) GetColumnCount() int { return len(t.columns) }

func (t *elementTable) GetCell(row, col int) *tview.TableCell {
	if col < 0 || col >= len(t.columns) || row < 0 {
		return nil
	}
	if row == 0 {
		return headerCell(t.columns[col].header)
	}
	if len(t.elements) == 0 {
		if row == 1 && col == 0 {
			return dataCell("[gray]" + t.empty + "[-]")
		}
		return nil
	}
	if row > len(t.elements) {
		return nil
	}
	el := t.elements[row-1]
	text := esc(t.columns[col].value(el))
	if op, ok := t.marks[el.Key]; ok {
		mark, color := "- ", "red"
		if _, ok := op.(*staged.ReplaceElement); ok {
			mark, color = "~ ", "yellow"
		}
		if col > 0 {
			mark = ""
		}
		text = fmt.Sprintf("[%s]%s%s[-]", color, mark, text)
	}
	return dataCell(text)
}

func elementColumns(s *model.Set) []elementColumn {
	cols := []elementColumn{{"ELEMENT", func(el *model.SetElement) string { return el.Key }}}
	if s.IsMap {
		cols = append(cols, elementColumn{"VALUE", func(el *model.SetElement) string { return el.Value }})
	}
	if s.Flags.Timeout {
		cols = append(cols, elementColumn{"EXPIRES IN", func(el *model.SetElement) string {
			if el.TimeoutLeft == 0 {
				return "—"
			}
			return model.FormatDuration(max(time.Second, el.TimeoutLeft.Round(time.Second)))
		}})
	}
	for i := range s.Elements {
		if s.Elements[i].Counter.Present {
			cols = append(cols,
				elementColumn{"PKTS", func(el *model.SetElement) string { return humanCount(el.Counter.Packets) }},
				elementColumn{"BYTES", func(el *model.SetElement) string { return humanBytes(el.Counter.Bytes) }})
			break
		}
	}
	return append(cols, elementColumn{"COMMENT", func(el *model.SetElement) string { return el.Comment }})
}

func (e *Explorer) buildSetPage() tview.Primitive {
	e.setInfo = tview.NewTextView().SetDynamicColors(true).SetWrap(false)
	e.setTable = tview.NewTable().SetSelectable(true, false).SetFixed(1, 0)
	e.setTable.SetBorder(true).SetTitleAlign(tview.AlignLeft)
	attachTableScrollHints(e.setTable)
	e.setFlex = tview.NewFlex().SetDirection(tview.FlexRow).
		AddItem(e.setInfo, 2, 0, false).
		AddItem(e.setTable, 0, 1, true).
		AddItem(e.filterInput, 0, 0, false)
	return e.setFlex
}

// showSet shows s in the right pane. If it was there already, the same
// element stays selected.
func (e *Explorer) showSet(s *model.Set) {
	selected := ""
	sameSet := e.shownSet == setKey(s)
	if el := e.highlightedElement(); el != nil && sameSet {
		selected = el.Key
	}
	e.shownSet = setKey(s)
	e.currentSet = s

	kind, typ := "set", s.KeyType
	if s.IsMap {
		kind, typ = "map", s.KeyType+" : "+s.DataType
	}
	title := fmt.Sprintf(" %s %s %s › %s ", kind, s.Table.Family, s.Table.Name, s.Name)
	if e.filter != "" {
		title += fmt.Sprintf(" — filter: %q ", e.filter)
	}
	e.setTable.SetTitle(esc(title))

	info := fmt.Sprintf("%d elements   type %s", len(s.Elements), typ)
	var second []string
	for _, f := range []struct {
		on   bool
		name string
	}{{s.Flags.Constant, "constant"}, {s.Flags.Dynamic, "dynamic"}, {s.Flags.Interval, "interval"}} {
		if f.on {
			second = append(second, f.name)
		}
	}
	if s.Flags.Timeout {
		text := "timeout"
		if s.Timeout > 0 {
			text += " " + model.FormatDuration(s.Timeout)
		}
		second = append(second, text)
	}
	if s.Anonymous {
		second = []string{"part of a rule — edit the rule to change it"}
	}
	if s.Comment != "" {
		second = append(second, "# "+s.Comment)
	}
	e.setInfo.SetText(" " + esc(info) + "\n [gray]" + esc(strings.Join(second, "   ")) + "[-]")

	c := &elementTable{columns: elementColumns(s), empty: "<empty>", marks: map[string]staged.ElementOp{}}
	for _, op := range e.staged.Ops() {
		if ref, ok := op.(staged.ElementOp); ok && opSetKey(ref) == setKey(s) {
			key, _ := ref.Element()
			c.marks[key] = ref
		}
	}
	filter := strings.ToLower(e.filter)
	row := 0
	for i := range s.Elements {
		el := &s.Elements[i]
		if filter != "" && !strings.Contains(strings.ToLower(el.Key+" "+el.Value+" "+el.Comment), filter) {
			continue
		}
		c.elements = append(c.elements, el)
		if el.Key == selected {
			row = len(c.elements)
		}
	}
	if len(s.Elements) > 0 {
		c.empty = "<no matches for filter>"
	}
	e.elements = c
	e.setTable.SetContent(c)
	switch {
	case !sameSet:
		e.setTable.Select(1, 0).ScrollToBeginning()
	case row > 0:
		e.setTable.Select(row, 0)
	default: // the selected element is gone: stay where it was
		old, _ := e.setTable.GetSelection()
		e.setTable.Select(max(1, min(old, len(c.elements))), 0)
	}
	e.detail.SwitchToPage("set")
}

// setKey identifies a set across refreshes.
func setKey(s *model.Set) string {
	return fmt.Sprintf("%s|%s|%s", s.Table.Family, s.Table.Name, s.Name)
}

func opSetKey(op staged.SetOp) string {
	family, table, _ := op.Target()
	return fmt.Sprintf("%s|%s|%s", family, table, op.SetName())
}

// selectedElement returns the element to act on, nil if no set is shown.
func (e *Explorer) selectedElement() *model.SetElement {
	if e.currentSet == nil {
		return nil
	}
	return e.highlightedElement()
}

// highlightedElement is the selected row of the set table, even if that is
// not on screen.
func (e *Explorer) highlightedElement() *model.SetElement {
	if e.elements == nil {
		return nil
	}
	row, _ := e.setTable.GetSelection()
	if row < 1 || row > len(e.elements.elements) {
		return nil
	}
	return e.elements.elements[row-1]
}

// editableSet returns the shown set if its elements can be edited, else
// says why not.
func (e *Explorer) editableSet() *model.Set {
	switch s := e.currentSet; {
	case !e.writeMode:
		e.setStatus("[yellow]read-only mode — start with --write to edit[-]")
	case s.Anonymous:
		e.setStatus("[yellow]this set is part of a rule — edit the rule instead[-]")
	default:
		return s
	}
	return nil
}

// pickElement returns the selected element if it can be edited.
func (e *Explorer) pickElement() (*model.Set, *model.SetElement) {
	s := e.editableSet()
	if s == nil {
		return nil, nil
	}
	el := e.selectedElement()
	switch {
	case el == nil:
		e.setStatus("[yellow]no element selected[-]")
	case nft.HasPlaceholder(el.Key + " " + el.Value):
		e.setStatus("[yellow]nft-tui can't spell this element, so it can't edit it[-]")
	case e.elements.marks[el.Key] != nil:
		e.setStatus("[yellow]already staged — press D to review or unstage[-]")
	default:
		return s, el
	}
	return nil, nil
}

// stageDeleteElement stages the deletion of the selected element and
// moves on to the next, so that several can be picked in a row.
func (e *Explorer) stageDeleteElement() {
	s, el := e.pickElement()
	if el == nil {
		return
	}
	e.stage(&staged.DeleteElement{SetRef: refTo(s), Key: el.Key, Value: el.Value})
	row, _ := e.setTable.GetSelection()
	e.showSet(s)
	if row < len(e.elements.elements) {
		e.setTable.Select(row+1, 0)
	}
	e.setStatus(fmt.Sprintf("staged delete of %s from %s (%d staged) — D to review, F3 dry-run, F2 commit",
		esc(el.Key), esc(s.Name), e.staged.Len()))
}

func (e *Explorer) yankElement() {
	el := e.selectedElement()
	if el == nil {
		e.setStatus("[yellow]no element selected to yank[-]")
		return
	}
	if err := yankToTerminal(el.NFT()); err != nil {
		e.setStatus("[red]yank failed: " + esc(err.Error()) + "[-]")
		return
	}
	e.setStatus("yanked element " + esc(el.Key))
}

func refTo(s *model.Set) staged.SetRef {
	return staged.SetRef{Family: s.Table.Family, Table: s.Table.Name, Set: s.Name}
}

// --- dialog to add or change elements ---------------------------------------

func (e *Explorer) buildElementPage() tview.Primitive {
	e.elemTitle = tview.NewTextView().SetDynamicColors(true)
	e.elemInput = tview.NewTextArea()
	e.elemInput.SetBorder(true).SetTitleAlign(tview.AlignLeft)
	e.elemHint = tview.NewTextView().SetDynamicColors(true).SetWordWrap(true)
	e.elemInput.SetChangedFunc(e.refreshElementHint)
	footer := tview.NewTextView().SetDynamicColors(true).
		SetText("[yellow]F5[-] stage   [yellow]F6[-] stage+diff   [yellow]Esc[-] cancel")

	inner := tview.NewFlex().SetDirection(tview.FlexRow).
		AddItem(e.elemTitle, 1, 0, false).
		AddItem(e.elemInput, 0, 1, true).
		AddItem(e.elemHint, 3, 0, false).
		AddItem(footer, 1, 0, false)
	inner.SetBorder(true).SetTitle(" Elements ").SetTitleAlign(tview.AlignLeft)
	inner.SetInputCapture(func(ev *tcell.EventKey) *tcell.EventKey {
		switch ev.Key() {
		case tcell.KeyEsc:
			e.closeElementPage()
		case tcell.KeyF5:
			e.stageElements()
		case tcell.KeyF6:
			if e.stageElements() {
				e.openDiff()
			}
		default:
			return ev
		}
		return nil
	})
	return tview.NewFlex().
		AddItem(nil, 0, 1, false).
		AddItem(tview.NewFlex().SetDirection(tview.FlexRow).
			AddItem(nil, 0, 1, false).
			AddItem(inner, 0, 6, true).
			AddItem(nil, 0, 1, false), 0, 6, true).
		AddItem(nil, 0, 1, false)
}

// openElementPage opens the dialog to add elements to the shown set, or
// to change the selected one.
func (e *Explorer) openElementPage(change bool) {
	s := e.editableSet()
	if s == nil {
		return
	}
	e.elemSet, e.elemOld = s, nil
	text, what := "", "Add to"
	title := " One per line, or separated by commas "
	if change {
		_, el := e.pickElement()
		if el == nil {
			return
		}
		old := *el // the ruleset may be refreshed meanwhile
		e.elemOld = &old
		text, what, title = old.NFT(), "Change element of", " Element "
	}
	e.elemTitle.SetText(fmt.Sprintf("[::b]%s[::-]   %s", what, esc(refTo(s).String())))
	e.elemInput.SetTitle(title)
	e.elemInput.SetPlaceholder(elementExample(s))
	e.elemInput.SetText(text, true)
	e.refreshElementHint()
	e.pages.ShowPage("elements")
	e.app.SetFocus(e.elemInput)
}

func (e *Explorer) closeElementPage() {
	e.pages.HidePage("elements")
	e.app.SetFocus(e.setTable)
}

// elementOp builds the op for what's in the dialog. skipped counts
// elements that are in the set already.
func (e *Explorer) elementOp() (op staged.Op, skipped int, err error) {
	s, old := e.elemSet, e.elemOld
	elements, err := parseElements(e.elemInput.GetText(), s)
	if err != nil {
		return nil, 0, err
	}
	if old != nil {
		switch {
		case len(elements) != 1:
			return nil, 0, fmt.Errorf("enter exactly one element, not %d", len(elements))
		case elements[0].text == old.NFT():
			return nil, 0, errUnchanged
		}
		return &staged.ReplaceElement{SetRef: refTo(s), Key: old.Key, Value: old.Value, New: elements[0].text}, 0, nil
	}
	if len(elements) == 0 {
		return nil, 0, errNoElements
	}
	present := make(map[string]bool, len(s.Elements))
	for i := range s.Elements {
		present[s.Elements[i].Key] = true
	}
	for _, other := range e.staged.Ops() {
		if f, ok := other.(*staged.FlushSet); ok && opSetKey(f) == setKey(s) {
			clear(present)
		}
		// Gone by the time this is applied.
		if ref, ok := other.(staged.ElementOp); ok && opSetKey(ref) == setKey(s) {
			key, _ := ref.Element()
			delete(present, key)
		}
	}
	add := &staged.AddElements{SetRef: refTo(s)}
	for _, el := range elements {
		if !present[el.key] {
			add.Elements = append(add.Elements, el.text)
			continue
		}
		// nft would say nothing, and ignore a new comment or timeout.
		if s.IsMap || el.text != el.key || len(elements) == 1 {
			return nil, 0, fmt.Errorf("%s is there already — select it and press e to change it", el.key)
		}
		skipped++
	}
	if len(add.Elements) == 0 {
		return nil, 0, fmt.Errorf("all %d are there already", skipped)
	}
	return add, skipped, nil
}

func (e *Explorer) refreshElementHint() {
	op, skipped, err := e.elementOp()
	switch {
	case err == errNoElements, err == errUnchanged:
		e.elemHint.SetText("[gray]" + esc(elementSyntax(e.elemSet)) + "[-]")
	case err != nil:
		e.elemHint.SetText("[red]" + esc(err.Error()) + "[-]")
	default:
		text := op.NFT()
		if len(text) > 200 {
			text = text[:200] + "…"
		}
		if add, ok := op.(*staged.AddElements); ok && len(add.Elements) > 1 {
			text = fmt.Sprintf("%d elements: %s", len(add.Elements), text)
		}
		if skipped > 0 {
			text = fmt.Sprintf("%d there already, skipped. %s", skipped, text)
		}
		e.elemHint.SetText("[green]" + escLines(text) + "[-]")
	}
}

func (e *Explorer) stageElements() bool {
	op, _, err := e.elementOp()
	if err != nil {
		e.elemHint.SetText("[red]" + esc(err.Error()) + "[-]")
		return false
	}
	e.stage(op)
	e.closeElementPage()
	if e.currentSet != nil {
		e.showSet(e.currentSet)
	}
	e.setStatus(fmt.Sprintf("staged %s (%d staged) — D to review, F3 dry-run, F2 commit",
		esc(truncate(op.Describe(), 60)), e.staged.Len()))
	return true
}
