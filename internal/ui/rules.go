package ui

import (
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/gdamore/tcell/v2"

	"github.com/dobrevit/nft-tui/internal/model"
	"github.com/dobrevit/nft-tui/internal/nft"
	"github.com/dobrevit/nft-tui/internal/staged"
)

// Moving, copying and disabling rules, and switching their counters.
//
// There is at most one staged text per rule: later edits of a rule build on
// earlier ones and take their place. It is in a ReplaceRule, or, if the rule
// is staged to move, in its chain's MoveRules.

func picked(r *model.Rule) staged.PickedRule {
	return staged.PickedRule{Handle: r.Handle, ID: r.ID}
}

// ruleText returns what r says: the body, and the comment.
func ruleText(r *model.Rule) (body, comment string) {
	body, comment = splitCommentFromNFT(r.NFT)
	if r.Comment != "" {
		comment = r.Comment
	}
	return body, comment
}

// stagedText returns what r will say once the staged changes are applied.
// changed is false if that is what it says now.
func (e *Explorer) stagedText(r *model.Rule) (body, comment string, changed bool) {
	body, comment = ruleText(r)
	was, wasComment, found := body, comment, false
	for _, op := range e.staged.Ops() {
		switch op := op.(type) {
		case *staged.ReplaceRule:
			if ofChain(op, r.Chain) && op.Rules()[0] == picked(r) {
				body, comment, found = op.Body, op.Comment, true
			}
		case *staged.MoveRules:
			if !ofChain(op, r.Chain) {
				continue
			}
			for i := range op.Moves {
				m := &op.Moves[i]
				if m.Rule == picked(r) {
					body, comment, found = m.Body, m.Comment, true
				}
			}
		}
	}
	return body, comment, found && (normaliseBody(body) != normaliseBody(was) || comment != wasComment)
}

func ofChain(op staged.Op, c *model.Chain) bool {
	family, table, chain := op.Target()
	return chainRef(c) == staged.ChainRef{Family: family, Table: table, Chain: chain}
}

// stagedMoves returns the staged reordering of c, or nil.
func (e *Explorer) stagedMoves(c *model.Chain) *staged.MoveRules {
	for _, op := range e.staged.Ops() {
		if op, ok := op.(*staged.MoveRules); ok && ofChain(op, c) {
			return op
		}
	}
	return nil
}

// stagedOrder returns the rules of c in the order they will have, and which
// of them are moved for that. ok is false if a rule that is to be moved, or
// one it is to be next to, is no longer there.
func (e *Explorer) stagedOrder(c *model.Chain) (order []*model.Rule, moved map[*model.Rule]bool, ok bool) {
	op := e.stagedMoves(c)
	moved = map[*model.Rule]bool{}
	order = slices.Clone(c.Rules)
	if op == nil {
		return order, moved, true
	}
	index := func(p staged.PickedRule) int {
		return slices.IndexFunc(order, func(r *model.Rule) bool { return picked(r) == p })
	}
	for i := range op.Moves {
		m := &op.Moves[i]
		from := index(m.Rule)
		if from < 0 {
			return slices.Clone(c.Rules), nil, false
		}
		r := order[from]
		order = slices.Delete(order, from, from+1)
		to := index(m.To)
		if to < 0 {
			return slices.Clone(c.Rules), nil, false
		}
		if m.After {
			to++
		}
		order = slices.Insert(order, to, r)
		moved[r] = true
	}
	return order, moved, true
}

// fate says what will happen to r, apart from moving and changing it: ""
// if nothing.
func (e *Explorer) fate(r *model.Rule) string {
	for _, op := range e.staged.Ops() {
		switch op := op.(type) {
		case *staged.DeleteRule:
			if ofChain(op, r.Chain) && op.Rules()[0] == picked(r) {
				return "staged for deletion"
			}
		case staged.ContentsOp:
			family, table, chain := op.Target()
			if family == r.Chain.Table.Family && table == r.Chain.Table.Name && (chain == "" || chain == r.Chain.Name) {
				return "staged for deletion with the rest of its " + map[bool]string{true: "table", false: "chain"}[chain == ""]
			}
		}
	}
	return ""
}

// ruleToChange returns the selected rule if it can be rewritten without
// the operator looking over the text. Otherwise it says why not.
func (e *Explorer) ruleToChange() *model.Rule {
	if !e.canWrite() {
		return nil
	}
	r := e.selectedRule()
	switch {
	case r == nil:
		e.notify("[yellow]no rule selected[-]")
	case e.fate(r) != "":
		e.notify(fmt.Sprintf("[yellow]rule #%d is %s — press D to review or unstage[-]", r.Handle, e.fate(r)))
	case r.HasUnknownExpr:
		// Writing it again would fail, or lose what we can't show.
		e.notify(fmt.Sprintf("[yellow]rule #%d has clauses nft-tui can't decode, so it can't be rewritten[-]", r.Handle))
	default:
		return r
	}
	return nil
}

// moveRule moves the selected rule up (-1) or down (1) by one.
func (e *Explorer) moveRule(by int) {
	r := e.ruleToChange()
	if r == nil {
		return
	}
	if e.filter != "" || e.ruleSort != ruleSortNatural || e.ruleSortReverse {
		e.notify("[yellow]rules are filtered or sorted — clear that first to see where the rule goes[-]")
		return
	}
	for _, op := range e.staged.Ops() {
		if op, ok := op.(*staged.InsertRule); ok && ofChain(op, r.Chain) && op.Rules()[0] == picked(r) {
			e.notify(fmt.Sprintf("[yellow]a staged rule goes next to #%d — commit or unstage that first[-]", r.Handle))
			return
		}
	}
	order, moved, ok := e.stagedOrder(r.Chain)
	if !ok {
		e.notify("[yellow]rules changed since you moved some here — press D to unstage that[-]")
		return
	}
	from := slices.Index(order, r)
	to := from + by
	if to < 0 || to >= len(order) {
		e.notify(fmt.Sprintf("[yellow]rule #%d is %s already[-]", r.Handle, map[bool]string{true: "first", false: "last"}[to < 0]))
		return
	}
	order[from], order[to] = order[to], order[from]
	moved[r] = true
	e.stageOrder(r.Chain, order, moved)
	e.showChain(r.Chain)
	if e.stagedMoves(r.Chain) == nil {
		e.notify("the rules are back in their original order")
		return
	}
	e.notify(fmt.Sprintf("staged: rule #%d is now number %d of %d (%d staged) — D to review, F3 dry-run, F2 commit",
		r.Handle, to+1, len(order), e.staged.Len()))
}

// stageOrder replaces the staged reordering of c.
func (e *Explorer) stageOrder(c *model.Chain, order []*model.Rule, moved map[*model.Rule]bool) {
	// Rules that ended up where they were relative to those that never
	// moved don't have to be touched.
	at := make(map[*model.Rule]int, len(c.Rules))
	for i, r := range c.Rules {
		at[r] = i
	}
	inPlace := func(x *model.Rule) bool {
		last := -1
		for _, r := range order {
			if moved[r] && r != x {
				continue
			}
			if at[r] < last {
				return false
			}
			last = at[r]
		}
		return true
	}
	var edited []*staged.ReplaceRule
	for _, r := range order {
		if !moved[r] {
			continue
		}
		if inPlace(r) {
			delete(moved, r)
			if body, comment, changed := e.stagedText(r); changed {
				edited = append(edited, replaceOp(r, body, comment))
			}
		}
	}

	move := func(r, to *model.Rule, after bool) staged.Move {
		body, comment, changed := e.stagedText(r)
		if !changed {
			body, comment = ruleText(r) // with current counters
		}
		return staged.Move{Rule: picked(r), Body: body, Comment: comment, To: picked(to), After: after}
	}
	op := &staged.MoveRules{ChainRef: chainRef(c)}
	var pending []*model.Rule // since anchor, or since the start
	var anchor *model.Rule
	flush := func(next *model.Rule) {
		if anchor == nil {
			for _, r := range pending {
				op.Moves = append(op.Moves, move(r, next, false))
			}
		} else {
			for _, r := range slices.Backward(pending) {
				op.Moves = append(op.Moves, move(r, anchor, true))
			}
		}
		pending, anchor = nil, next
	}
	for _, r := range order {
		if moved[r] {
			pending = append(pending, r)
		} else {
			flush(r)
		}
	}
	if len(pending) > 0 {
		flush(nil)
	}

	for _, old := range e.staged.Ops() {
		switch old := old.(type) {
		case *staged.MoveRules:
			if ofChain(old, c) {
				e.staged.Remove(old)
			}
		case *staged.ReplaceRule: // its text is in op now
			if ofChain(old, c) && slices.ContainsFunc(op.Moves, func(m staged.Move) bool { return m.Rule == old.Rules()[0] }) {
				e.staged.Remove(old)
			}
		}
	}
	for _, r := range edited {
		e.stageReplace(r)
	}
	if len(op.Moves) > 0 {
		e.staged.Append(op)
	}
	e.dryRun = dryRunNotRun
}

func replaceOp(r *model.Rule, body, comment string) *staged.ReplaceRule {
	return &staged.ReplaceRule{
		Family: r.Chain.Table.Family, Table: r.Chain.Table.Name, Chain: r.Chain.Name,
		Handle: r.Handle, RuleID: r.ID, Body: body, Comment: comment,
	}
}

// stageReplace stages op instead of any earlier text for that rule.
func (e *Explorer) stageReplace(op *staged.ReplaceRule) {
	e.dryRun = dryRunNotRun
	for _, old := range e.staged.Ops() {
		switch old := old.(type) {
		case *staged.ReplaceRule:
			if old.ChainOf() == op.ChainOf() && old.Rules()[0] == op.Rules()[0] {
				e.staged.Remove(old)
			}
		case *staged.MoveRules:
			i := slices.IndexFunc(old.Moves, func(m staged.Move) bool { return m.Rule == op.Rules()[0] })
			if old.ChainRef != op.ChainOf() || i < 0 {
				continue
			}
			moves := slices.Clone(old.Moves)
			moves[i].Body, moves[i].Comment = op.Body, op.Comment
			e.staged.Remove(old)
			e.staged.Append(&staged.MoveRules{ChainRef: old.ChainRef, Moves: moves})
			return
		}
	}
	e.staged.Append(op)
}

// forgetChanges unstages what would happen to r before it is deleted.
func (e *Explorer) forgetChanges(r *model.Rule) {
	for _, old := range e.staged.Ops() {
		switch old := old.(type) {
		case *staged.ReplaceRule:
			if ofChain(old, r.Chain) && old.Rules()[0] == picked(r) {
				e.staged.Remove(old)
			}
		case *staged.MoveRules:
			if !ofChain(old, r.Chain) {
				continue
			}
			moves := slices.DeleteFunc(slices.Clone(old.Moves), func(m staged.Move) bool { return m.Rule == picked(r) })
			if len(moves) == len(old.Moves) {
				continue
			}
			e.staged.Remove(old)
			if len(moves) > 0 {
				e.staged.Append(&staged.MoveRules{ChainRef: old.ChainRef, Moves: moves})
			}
		}
	}
}

// changeRule stages the selected rule with its body rewritten by f. Doing
// that a second time takes the first one back.
func (e *Explorer) changeRule(f func(body, was string) (text, done string, err error)) {
	r := e.ruleToChange()
	if r == nil {
		return
	}
	body, comment, _ := e.stagedText(r)
	was, wasComment := ruleText(r)
	body, done, err := f(body, was)
	if err != nil {
		e.notify("[yellow]" + esc(err.Error()) + "[-]")
		return
	}
	if normaliseBody(body) == normaliseBody(was) && comment == wasComment {
		body = was // with the counter it has
	}
	e.stageReplace(replaceOp(r, body, comment))
	if _, _, changed := e.stagedText(r); !changed {
		for _, op := range e.staged.Ops() {
			if op, ok := op.(*staged.ReplaceRule); ok && ofChain(op, r.Chain) && op.Rules()[0] == picked(r) {
				e.staged.Remove(op)
			}
		}
	}
	e.refreshDetail()
	e.notify(fmt.Sprintf("rule #%d: %s (%d staged) — D to review, F3 dry-run, F2 commit", r.Handle, done, e.staged.Len()))
}

// toggleRule disables the selected rule, or enables it again.
func (e *Explorer) toggleRule() {
	e.changeRule(func(body, _ string) (text, done string, err error) {
		if on, off := strings.CutPrefix(body, model.OffMark+" "); off {
			return on, "will be enabled", nil
		}
		return model.OffMark + " " + body, "will be disabled", nil
	})
}

// toggleCounter gives the selected rule a counter, or removes it.
func (e *Explorer) toggleCounter() {
	e.changeRule(func(body, was string) (text, done string, err error) {
		text, on, err := switchCounter(body)
		if on {
			// If it had one that is staged for removal, put back that.
			mark := ""
			if strings.HasPrefix(body, model.OffMark+" ") {
				mark = model.OffMark + " "
			}
			was = strings.TrimPrefix(was, model.OffMark+" ")
			if without, had, err := switchCounter(was); err == nil && !had && mark+without == body {
				return mark + was, "will keep its counter", nil
			}
			return text, "will get a counter", err
		}
		return text, "will lose its counter", err
	})
}

// verdictWords start a statement after which nft allows no other.
var verdictWords = []string{
	"accept", "drop", "continue", "return", "jump", "goto", "reject", "masquerade", "redirect", "snat", "dnat", "queue", "fwd",
}

// switchCounter removes the counter from a rule's body, or puts one in
// front of its verdict. on tells which.
func switchCounter(body string) (text string, on bool, err error) {
	var (
		out     []string
		depth   int
		removed bool
		verdict = -1
		words   = nft.Words(body)
	)
	for i := 0; i < len(words); i++ {
		w := words[i]
		if strings.Contains(w, `"`) || depth > 0 || strings.ContainsAny(w, "{}") {
			if !strings.Contains(w, `"`) {
				depth += strings.Count(w, "{") - strings.Count(w, "}")
			}
			out = append(out, w)
			continue
		}
		next := ""
		if i+1 < len(words) {
			next = words[i+1]
		}
		switch {
		case w == "counter" && next == "name":
			return "", false, errors.New("this rule uses a named counter — press e to change that")
		case w == "counter":
			removed = true
			if next == "packets" && i+4 < len(words) && words[i+3] == "bytes" {
				i += 4
			}
			continue
		case w == "vmap":
			err = errors.New("this rule looks up its verdict in a map — press e to put a counter where you need it")
		case verdict < 0 && slices.Contains(verdictWords, w):
			// But not `icmp type redirect` or `ct status dnat`.
			if i == 0 || !slices.Contains([]string{"type", "code", "status", "!="}, words[i-1]) {
				verdict = len(out)
			}
		}
		out = append(out, w)
	}
	if removed {
		if len(out) == 0 {
			return "", false, errors.New("there is nothing in this rule but its counter — press d to delete it")
		}
		return strings.Join(out, " "), false, nil
	}
	if err != nil {
		return "", true, err
	}
	if verdict < 0 {
		verdict = len(out)
	}
	return strings.Join(slices.Insert(out, verdict, "counter"), " "), true, nil
}

// copyRule remembers r for putRule. The copy counts from zero.
func (e *Explorer) copyRule(r *model.Rule) {
	c := *r
	c.Counter = model.Counter{Present: r.Counter.Present}
	c.NFT, c.Comment = ruleText(r)
	c.NFT = resetCounters(c.NFT)
	e.copied = &c
}

// resetCounters removes the values from the counters in a rule's body.
func resetCounters(body string) string {
	words := nft.Words(body)
	var out []string
	for i := 0; i < len(words); i++ {
		out = append(out, words[i])
		if words[i] == "counter" && i+4 < len(words) && words[i+1] == "packets" && words[i+3] == "bytes" {
			i += 4
		}
	}
	return strings.Join(out, " ")
}

// putRule opens the editor with the rule copied last, to go after the
// selected one.
func (e *Explorer) putRule() {
	switch r := e.selectedRule(); {
	case !e.canWrite():
		return
	case e.copied == nil:
		e.notify("[yellow]nothing to put here — press y on a rule to copy it first[-]")
		return
	case e.currentChain == nil:
		e.notify("[yellow]select the chain to put the copied rule in[-]")
		return
	case r == nil:
		e.openEditorAdd(e.currentChain)
	case !e.openEditorInsert(r, true):
		return
	}
	e.loadEditor(e.copied, e.copied.NFT, e.copied.Comment)
}

// rowMark returns how to mark r in the list: what precedes its first
// column, and the colour. ok is false if there is nothing to tell.
func (e *Explorer) rowMark(r *model.Rule, moved map[*model.Rule]bool) (mark string, color tcell.Color, ok bool) {
	body, _, changed := e.stagedText(r)
	off := strings.HasPrefix(body, model.OffMark)
	switch {
	case e.fate(r) != "":
		return "- ", tcell.ColorRed, true
	case moved[r]:
		return "↕ ", tcell.ColorYellow, true
	case changed:
		return "~ ", tcell.ColorYellow, true
	case off:
		return "off ", tcell.ColorGray, true
	}
	return "", 0, false
}
