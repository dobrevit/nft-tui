package ui

import (
	"fmt"
	"strings"

	"github.com/gdamore/tcell/v2"
	"github.com/rivo/tview"

	"github.com/dobrevit/nft-tui/internal/model"
	"github.com/dobrevit/nft-tui/internal/staged"
)

// editorMode selects between add-rule, edit-existing-rule, and
// insert-relative-to-rule semantics.
type editorMode int

const (
	modeAdd editorMode = iota
	modeEdit
	// modeInsert stages a staged.InsertRule against editorTarget.position
	// (anchor handle). editorTarget.after selects before vs after.
	modeInsert
)

// editorTarget identifies what the editor will produce a StagedOp against.
// handle  — non-zero in modeEdit (the rule to replace)
// position/after — set in modeInsert (the anchor rule + relative side)
type editorTarget struct {
	family   model.Family
	table    string
	chain    string
	handle   uint64
	position uint64
	after    bool
	ruleID   model.RuleID // of the rule handle or position refers to
}

// buildEditorPage assembles the modal-style page that hosts the rule
// editor. Phase 3.1 ships raw mode only: the user types nft syntax
// directly into a TextArea and sees the full `add rule …` / `replace
// rule …` statement live in the preview pane.
//
// F5 stages, Esc cancels. F6 (stage + jump to diff) is wired in 3.2.
func (e *Explorer) buildEditorPage() tview.Primitive {
	e.editorTitle = tview.NewTextView().
		SetDynamicColors(true).
		SetTextAlign(tview.AlignLeft)

	// Construct the preview FIRST. buildEditorForm initialises its
	// DropDown widgets via SetCurrentOption(0), which synchronously
	// fires the onSelect callback → push() → editorBody.SetText →
	// refreshEditorPreview. If editorPreview isn't built yet that
	// chain dereferences a nil receiver and panics. (Ditto for the
	// raw TextArea writing into an unset preview.)
	e.editorPreview = tview.NewTextView().
		SetDynamicColors(true).
		SetWrap(true)
	e.editorPreview.SetBorder(true).
		SetTitle(" Preview (will be staged) ").
		SetTitleAlign(tview.AlignLeft)
	attachTextViewScrollHints(e.editorPreview)

	e.editorBody = tview.NewTextArea().
		SetPlaceholder(`e.g. tcp dport 22 counter accept`)
	e.editorBody.SetBorder(true).
		SetTitle(" Rule body — raw nft syntax — F8 to switch to form ").
		SetTitleAlign(tview.AlignLeft)
	e.editorBody.SetChangedFunc(e.refreshEditorPreview)

	e.editorForm = e.buildEditorForm()

	e.editorComment = tview.NewInputField().
		SetLabel("Comment: ").
		SetFieldWidth(0)
	e.editorComment.SetChangedFunc(func(_ string) { e.refreshEditorPreview() })

	footer := tview.NewTextView().
		SetDynamicColors(true).
		SetTextAlign(tview.AlignLeft).
		SetText("[yellow]F5[-] stage   [yellow]F6[-] stage+diff   [yellow]F8[-] form/raw   [yellow]Esc[-] cancel")

	// editorViews holds form and raw side-by-side at the same depth;
	// only one is visible at a time. Initial state: form on, raw off.
	e.editorViews = tview.NewFlex().SetDirection(tview.FlexRow).
		AddItem(e.editorForm, 0, 3, true).
		AddItem(e.editorBody, 0, 0, false)

	inner := tview.NewFlex().SetDirection(tview.FlexRow).
		AddItem(e.editorTitle, 1, 0, false).
		AddItem(e.editorViews, 0, 3, true).
		AddItem(e.editorComment, 1, 0, false).
		AddItem(e.editorPreview, 0, 2, false).
		AddItem(footer, 1, 0, false)
	inner.SetBorder(true).
		SetTitle(" Edit rule ").
		SetTitleAlign(tview.AlignLeft)
	inner.SetInputCapture(e.editorInputCapture)

	// Centre at ~75% width / 80% height.
	return tview.NewFlex().SetDirection(tview.FlexColumn).
		AddItem(nil, 0, 1, false).
		AddItem(
			tview.NewFlex().SetDirection(tview.FlexRow).
				AddItem(nil, 0, 1, false).
				AddItem(inner, 0, 8, true).
				AddItem(nil, 0, 1, false),
			0, 6, true,
		).
		AddItem(nil, 0, 1, false)
}

func (e *Explorer) editorInputCapture(ev *tcell.EventKey) *tcell.EventKey {
	switch ev.Key() {
	case tcell.KeyEsc:
		e.closeEditor()
		return nil
	case tcell.KeyF5:
		e.stageFromEditor(false)
		return nil
	case tcell.KeyF6:
		// Stage and jump to the diff page so the operator can review
		// (and Phase 3.3 commit) without an extra keystroke.
		e.stageFromEditor(true)
		e.openDiff()
		return nil
	case tcell.KeyF8:
		e.toggleEditorView()
		return nil
	case tcell.KeyTab, tcell.KeyBacktab:
		return e.cycleEditorFocus(ev)
	}
	return ev
}

// cycleEditorFocus implements Tab / Shift+Tab traversal across the
// editor's three focus slots: the form (or the raw TextArea in raw
// view) → comment → back. Inside the form, tview's own field-cycle
// handles item-to-item Tab; we only intervene at the edges so the
// cycle continues into comment instead of wrapping.
func (e *Explorer) cycleEditorFocus(ev *tcell.EventKey) *tcell.EventKey {
	if e.editorView == viewForm && e.editorForm.HasFocus() {
		return e.cycleFromForm(ev)
	}
	switch e.app.GetFocus() {
	case e.editorBody:
		e.app.SetFocus(e.editorComment)
		return nil
	case e.editorComment:
		e.cycleFromComment(ev)
		return nil
	}
	return ev
}

// cycleFromForm handles Tab/Backtab when focus is inside the form.
// Returns nil if we steered focus out to comment; otherwise returns
// the event so tview's form cycles to the next/previous item.
func (e *Explorer) cycleFromForm(ev *tcell.EventKey) *tcell.EventKey {
	item, _ := e.editorForm.GetFocusedItemIndex()
	last := e.editorForm.GetFormItemCount() - 1
	leave := (ev.Key() == tcell.KeyTab && item == last) ||
		(ev.Key() == tcell.KeyBacktab && item == 0)
	if leave {
		e.app.SetFocus(e.editorComment)
		return nil
	}
	return ev
}

// cycleFromComment moves focus out of the comment field into the form
// (or the raw TextArea in raw view). Forward enters the form at the
// first item; backward enters at the last so Shift+Tab from comment
// lands where the eye expects.
func (e *Explorer) cycleFromComment(ev *tcell.EventKey) {
	if e.editorView != viewForm {
		e.app.SetFocus(e.editorBody)
		return
	}
	if ev.Key() == tcell.KeyBacktab {
		e.editorForm.SetFocus(e.editorForm.GetFormItemCount() - 1)
	} else {
		e.editorForm.SetFocus(0)
	}
	e.app.SetFocus(e.editorForm)
}

// openEditorAdd opens the editor in modeAdd targeting the supplied chain.
// Requires writeMode; no-op otherwise. Defaults to the form view —
// new rules are usually simple enough that the structured form is
// faster than typing nft by hand.
func (e *Explorer) openEditorAdd(c *model.Chain) {
	if !e.writeMode {
		e.setStatus("[yellow]read-only mode — start with --write to edit[-]")
		return
	}
	e.editorMode = modeAdd
	e.editorTarget = editorTarget{
		family: c.Table.Family,
		table:  c.Table.Name,
		chain:  c.Name,
	}
	e.editorTitle.SetText(fmt.Sprintf(
		"[::b]Add rule[::-]   %s %s %s",
		c.Table.Family, esc(c.Table.Name), esc(c.Name)))
	e.editorBody.SetText("", true)
	e.editorComment.SetText("")
	e.resetForm()
	e.showFormView()
	e.refreshEditorPreview()
	e.pages.ShowPage("editor")
	e.app.SetFocus(e.editorForm)
}

// openEditorReplace opens the editor in modeEdit for the supplied rule.
// The body is prefilled with the rule's rendered NFT text. Edits
// default to the raw view because parsing existing nft text into the
// form's structured fields is more complex than this phase ships;
// the operator can hit F8 once they've cleared the body to switch.
func (e *Explorer) openEditorReplace(r *model.Rule) {
	if !e.canWrite() {
		return
	}
	if fate := e.fate(r); fate != "" {
		e.notify(fmt.Sprintf("[yellow]rule #%d is %s — press D to review or unstage[-]", r.Handle, fate))
		return
	}
	c := r.Chain
	e.editorMode = modeEdit
	e.editorTarget = editorTarget{
		family: c.Table.Family,
		table:  c.Table.Name,
		chain:  c.Name,
		handle: r.Handle,
		ruleID: r.ID,
	}
	e.editorTitle.SetText(fmt.Sprintf(
		"[::b]Edit rule[::-]   %s %s %s   handle %d",
		c.Table.Family, esc(c.Table.Name), esc(c.Name), r.Handle))
	body, comment, _ := e.stagedText(r)
	e.loadEditor(r, body, comment)
}

// loadEditor puts the text of r, or what it was changed to, in the editor.
func (e *Explorer) loadEditor(r *model.Rule, body, comment string) {
	e.editorComment.SetText(comment)

	// The form knows a handful of clauses and regenerates the whole body
	// from them, so opening it on a rule it can't express would quietly
	// drop or invert the rest (`ip saddr != X drop` → `ip saddr X drop`).
	// Offer it only if it reproduces this rule; otherwise edit the text.
	if !r.HasUnknownExpr && formCanExpress(r, body) {
		e.formFields = formFieldsFromRule(r)
		e.editorForm.Clear(true)
		// Rebuild the form to apply the new field values — tview.Form
		// has no "load from struct" API; we reconstruct from the
		// updated formFields. buildEditorForm reads e.formFields if
		// non-nil instead of starting from zero.
		*e.editorForm = *e.buildEditorForm()
		e.showFormView()
	} else {
		e.resetForm()
		e.showRawView()
	}
	// Last, because building the form writes its own text to the body.
	e.editorBody.SetText(body, true)
	if r.HasUnknownExpr {
		e.setStatus("[yellow]this rule has clauses nft-tui can't decode, shown as " + esc("<…>") +
			" — replace them by hand; nft rejects them as they are[-]")
	}

	e.refreshEditorPreview()
	e.pages.ShowPage("editor")
	if e.editorView == viewRaw {
		e.app.SetFocus(e.editorBody)
	} else {
		e.app.SetFocus(e.editorForm)
	}
}

// closeEditor hides the editor page and returns focus to the tree.
func (e *Explorer) closeEditor() {
	e.pages.HidePage("editor")
	e.app.SetFocus(e.tree)
}

// refreshEditorPreview rebuilds the preview pane based on the current
// text-area + comment contents.
func (e *Explorer) refreshEditorPreview() {
	op := e.currentEditorOp()
	if op == nil {
		e.editorPreview.SetText("[gray](empty — type a rule body to preview)[-]")
		return
	}
	e.editorPreview.SetText(escLines(op.NFT()))
}

// currentEditorOp builds the staged.Op the editor would produce right
// now. Returns nil if the body is empty.
func (e *Explorer) currentEditorOp() staged.Op {
	body := strings.TrimSpace(e.editorBody.GetText())
	if body == "" {
		return nil
	}
	comment := strings.TrimSpace(e.editorComment.GetText())
	switch e.editorMode {
	case modeAdd:
		return &staged.AddRule{
			Family:  e.editorTarget.family,
			Table:   e.editorTarget.table,
			Chain:   e.editorTarget.chain,
			Body:    body,
			Comment: comment,
		}
	case modeEdit:
		return &staged.ReplaceRule{
			Family:  e.editorTarget.family,
			Table:   e.editorTarget.table,
			Chain:   e.editorTarget.chain,
			Handle:  e.editorTarget.handle,
			RuleID:  e.editorTarget.ruleID,
			Body:    body,
			Comment: comment,
		}
	case modeInsert:
		return &staged.InsertRule{
			Family:   e.editorTarget.family,
			Table:    e.editorTarget.table,
			Chain:    e.editorTarget.chain,
			Position: e.editorTarget.position,
			RuleID:   e.editorTarget.ruleID,
			After:    e.editorTarget.after,
			Body:     body,
			Comment:  comment,
		}
	}
	return nil
}

// openEditorInsert opens the editor in modeInsert anchored on r. The
// `after` flag selects between `insert rule … position H` (before)
// and `add rule … position H` (after).
//
// It returns false if that isn't possible.
func (e *Explorer) openEditorInsert(r *model.Rule, after bool) bool {
	if !e.canWrite() {
		return false
	}
	if _, moved, ok := e.stagedOrder(r.Chain); !ok || moved[r] {
		// It would end up where r used to be.
		e.notify(fmt.Sprintf("[yellow]rule #%d is staged to move — commit that first, or pick a rule that stays[-]", r.Handle))
		return false
	}
	c := r.Chain
	e.editorMode = modeInsert
	e.editorTarget = editorTarget{
		family:   c.Table.Family,
		table:    c.Table.Name,
		chain:    c.Name,
		position: r.Handle,
		ruleID:   r.ID,
		after:    after,
	}
	rel := "before"
	if after {
		rel = "after"
	}
	e.editorTitle.SetText(fmt.Sprintf(
		"[::b]Insert rule %s handle %d[::-]   %s %s %s",
		rel, r.Handle, c.Table.Family, esc(c.Table.Name), esc(c.Name)))
	e.editorBody.SetText("", true)
	e.editorComment.SetText("")
	e.resetForm()
	e.showFormView()
	e.refreshEditorPreview()
	e.pages.ShowPage("editor")
	e.app.SetFocus(e.editorForm)
	return true
}

// showFormView and showRawView force the editor into one of the two
// view modes without going through the F8 toggle (used by the open*
// helpers to set the default on each open).
func (e *Explorer) showFormView() {
	e.editorView = viewForm
	e.editorViews.ResizeItem(e.editorBody, 0, 0)
	e.editorViews.ResizeItem(e.editorForm, 0, 3)
}

func (e *Explorer) showRawView() {
	e.editorView = viewRaw
	e.editorViews.ResizeItem(e.editorForm, 0, 0)
	e.editorViews.ResizeItem(e.editorBody, 0, 3)
}

// stageFromEditor appends the current editor contents to the staged list
// and closes the editor. The bool is reserved for Phase 3.2's "stage and
// jump to diff" affordance.
func (e *Explorer) stageFromEditor(_ bool) {
	op := e.currentEditorOp()
	if op == nil {
		e.setStatus("[yellow]editor: rule body is empty — nothing to stage[-]")
		return
	}
	if r, ok := op.(*staged.ReplaceRule); ok {
		e.stageReplace(r)
	} else {
		e.stage(op)
	}
	e.closeEditor()
	e.refreshDetail()
	e.refreshStatusBar(e.rs.FetchedAt)
	e.setStatus(fmt.Sprintf(
		"staged %s (total: %d) — D to review, F3 dry-run, F2 commit",
		esc(op.Describe()), e.staged.Len()))
}

// splitCommentFromNFT finds a trailing ` comment "X"` token in raw nft
// text and returns the body without it plus the unquoted comment. If no
// trailing comment is present, returns the whole text and "".
func splitCommentFromNFT(s string) (body, comment string) {
	i := strings.LastIndex(s, ` comment "`)
	if i < 0 {
		return s, ""
	}
	rest := s[i+len(` comment "`):]
	end := strings.LastIndex(rest, `"`)
	if end < 0 {
		return s, ""
	}
	return s[:i], rest[:end]
}
