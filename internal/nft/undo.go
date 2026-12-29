package nft

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/dobrevit/nft-tui/internal/model"
	"github.com/dobrevit/nft-tui/internal/staged"
)

// Undoing a commit means staging the opposite changes, not putting back
// the old tables: other programs may have changed those since, and none of
// that may be lost.
//
// The opposite changes are worked out when the commit is made, from the
// ruleset just before and just after, and saved next to its script.

// Undo is what takes back one commit.
type Undo struct {
	Ops []staged.Op
	// Texts says what the rules are that Ops refers to, by ruleName. Rules
	// get new handles when a table is reloaded, or when they are deleted
	// and that is undone; then this is how to find them again. It has ""
	// for a rule that wasn't the only one of its kind.
	Texts map[string]string
	// Held is what the rules were in the chain or table that a ContentsOp
	// deletes, by its index in Ops.
	Held map[int][]string
}

// ErrNoUndo means that a commit can't be undone. What wraps it says why.
var ErrNoUndo = errors.New("can't be undone")

func noUndo(format string, args ...any) error {
	return fmt.Errorf("%w: "+format, append([]any{ErrNoUndo}, args...)...)
}

func ruleName(c staged.ChainRef, handle uint64) string { return fmt.Sprintf("%s %d", c, handle) }

func refOf(c *model.Chain) staged.ChainRef {
	return staged.ChainRef{Family: c.Table.Family, Table: c.Table.Name, Chain: c.Name}
}

// says returns what r says, without the values of counters.
func says(r *model.Rule) string {
	text := WithoutCounts(r.NFT)
	if r.HasUnknownExpr { // it says something else, too
		text += fmt.Sprintf(" [%x]", r.ID.Sum)
	}
	return text
}

// WithoutCounts removes the values from the counters in a rule.
func WithoutCounts(rule string) string {
	words := Words(rule)
	out := make([]string, 0, len(words))
	for i := 0; i < len(words); i++ {
		out = append(out, words[i])
		if hasCounts(words[i:]) {
			i += 4
		}
	}
	return strings.Join(out, " ")
}

func hasCounts(words []string) bool {
	return len(words) > 4 && words[0] == "counter" && words[1] == "packets" && words[3] == "bytes"
}

// withCountsOf returns body with the values that r's counter has, if that
// is clear.
func withCountsOf(body string, r *model.Rule) string {
	counter := func(text string) (at int, words []string) {
		at, words = -1, Words(text)
		for i := range words {
			if hasCounts(words[i:]) {
				if at >= 0 {
					return -1, words
				}
				at = i
			}
		}
		return at, words
	}
	to, words := counter(body)
	from, live := counter(r.NFT)
	if to < 0 || from < 0 {
		return body
	}
	copy(words[to:to+5], live[from:from+5])
	return strings.Join(words, " ")
}

// bodyOf returns r's text without the comment.
func bodyOf(r *model.Rule) string {
	return strings.TrimSuffix(r.NFT, ` comment "`+r.Comment+`"`)
}

func findTable(rs *model.Ruleset, ref tableRef) *model.Table {
	for _, t := range rs.Tables {
		if t.Family == ref.family && t.Name == ref.name {
			return t
		}
	}
	return nil
}

func findChain(t *model.Table, name string) *model.Chain {
	for _, c := range t.Chains {
		if c.Name == name {
			return c
		}
	}
	return nil
}

func findSet(t *model.Table, name string) *model.Set {
	for _, s := range t.Sets {
		if s.Name == name && !s.Anonymous {
			return s
		}
	}
	return nil
}

// objectName identifies a table, chain or set.
func objectName(t tableRef, kind, name string) string {
	return fmt.Sprintf("%s %s %s %s", kind, t.family, t.name, name)
}

// listDeleted returns nft's listing of whatever ops delete as a whole.
func (c *Committer) listDeleted(ctx context.Context, ops []staged.Op) (map[string]string, error) {
	out := map[string]string{}
	for _, op := range ops {
		family, table, chain := op.Target()
		t, kind, name := tableRef{family, table}, "", ""
		switch op := op.(type) {
		case *staged.DeleteTable:
			kind = "table"
		case *staged.DeleteChain:
			kind, name = "chain", chain
		case *staged.DeleteSet:
			kind, name = "set", op.Set
			if op.IsMap {
				kind = "map"
			}
		default:
			continue
		}
		args := []string{"-a", "list", kind, string(family), table}
		if name != "" {
			args = append(args, name)
		}
		text, err := c.output(ctx, args...)
		if err != nil {
			return nil, err
		}
		out[objectName(t, kind, name)] = string(text)
	}
	return out, nil
}

var (
	quoted       = regexp.MustCompile(`"[^"]*"`)
	listComment  = regexp.MustCompile(`\s*# (count|handle) \d+$`)
	directive    = regexp.MustCompile(`\b(include|define|redefine|undefine)\b`)
	notInListing = "\"'`$\\#"
)

// declaration turns a listing from `nft -a list` into text that is safe to
// give back to nft: without handles, and for a chain without rules. Names
// and comments in it may have been chosen to pass for something else, so
// it is refused unless it is laid out like nft does it: one block, with one
// object in it unless it is a whole table, and nothing after the brace that
// ends a block.
func declaration(listing, kind string) (string, error) {
	var (
		out   []string
		depth int
		ended int // blocks in the table
		lines = strings.Split(strings.TrimRight(listing, "\n"), "\n")
	)
	for i, line := range lines {
		if text, _, ok := cutHandle(line); ok && kind == "chain" && depth == 2 && !strings.HasSuffix(text, "{") {
			continue // a rule
		}
		line = listComment.ReplaceAllString(line, "")
		rest := quoted.ReplaceAllString(line, "")
		if plain := strings.ReplaceAll(line, "\t", " "); plain != model.Printable(plain) {
			return "", noUndo("nft lists it with control characters")
		}
		text := strings.TrimSpace(rest)
		isType := strings.HasPrefix(text, "type ")
		if strings.ContainsAny(rest, notInListing) || directive.MatchString(rest) ||
			strings.Contains(rest, ";") && !isType ||
			kind == "chain" && depth == 2 && text != "}" && !isType && text != "comment" {
			return "", noUndo("nft can't read back its listing: %s", strings.TrimSpace(line))
		}
		if i > 0 && depth == 0 {
			return "", noUndo("nft's listing has more in it than expected")
		}
		for _, r := range rest {
			switch r {
			case '{':
				depth++
			case '}':
				depth--
				if depth < 2 && text != "}" {
					return "", noUndo("nft's listing doesn't add up")
				}
				if depth == 1 {
					ended++
				}
			}
		}
		if i == 0 && depth != 1 {
			return "", noUndo("nft's listing doesn't start with a table")
		}
		out = append(out, line)
	}
	if depth != 0 || kind != "table" && ended != 1 {
		return "", noUndo("nft's listing doesn't add up")
	}
	return strings.Join(out, "\n"), nil
}

// undoer collects the ops that take back a commit, by when to run them:
// what others refer to is created first and deleted last.
type undoer struct {
	Undo
	tables, chains, sets, elements, rules, policies, flushes, delSets, delChains, delTables []staged.Op
	held                                                                                    map[staged.Op][]string
}

// computeUndo returns what takes back ops, given the ruleset before and
// after, and listings of what was deleted.
func computeUndo(ops []staged.Op, before, after *model.Ruleset, listings map[string]string) (*Undo, error) {
	tables, ok := touchedTables(ops)
	if !ok {
		return nil, noUndo("a rule in it may contain further statements")
	}
	u := &undoer{Undo: Undo{Texts: map[string]string{}, Held: map[int][]string{}}, held: map[staged.Op][]string{}}
	for _, ref := range tables {
		b, a := findTable(before, ref), findTable(after, ref)
		tref := staged.TableRef{Family: ref.family, Table: ref.name}
		switch {
		case b == nil && a == nil:
		case b == nil:
			op := &staged.DeleteTable{TableRef: tref, Seen: a.Digest()}
			u.held[op] = tableTexts(a)
			u.delTables = append(u.delTables, op)
		case a == nil:
			op, err := recreate(ref, "table", "", listings)
			if err != nil {
				return nil, err
			}
			u.tables = append(u.tables, op)
		default:
			if err := u.table(ops, ref, b, a, listings); err != nil {
				return nil, err
			}
		}
	}
	for _, group := range [][]staged.Op{
		u.tables, u.chains, u.sets, u.elements, u.rules, u.policies, u.flushes, u.delSets, u.delChains, u.delTables,
	} {
		u.Ops = append(u.Ops, group...)
	}
	for i, op := range u.Ops {
		if texts, ok := u.held[op]; ok {
			u.Held[i] = texts
		}
	}
	if len(u.Ops) == 0 {
		return nil, noUndo("it changed nothing")
	}
	if _, ok := touchedTables(u.Ops); !ok {
		return nil, noUndo("a rule from before it may contain further statements")
	}
	return &u.Undo, nil
}

func recreate(t tableRef, kind, name string, listings map[string]string) (staged.Op, error) {
	listing, ok := listings[objectName(t, kind, name)]
	if !ok {
		return nil, noUndo("%s %s vanished for another reason", kind, name)
	}
	text, err := declaration(listing, kind)
	if err != nil {
		return nil, err
	}
	return &staged.Recreate{TableRef: staged.TableRef{Family: t.family, Table: t.name}, Kind: kind, Name: name, Text: text}, nil
}

// table takes back what ops did inside a table that is still the same.
func (u *undoer) table(ops []staged.Op, ref tableRef, before, after *model.Table, listings map[string]string) error {
	// Only look where ops did something. Whatever else is different was
	// done by someone else at the same time.
	inChain := func(name string) bool {
		return slices.ContainsFunc(ops, func(op staged.Op) bool {
			family, table, chain := op.Target()
			_, whole := op.(*staged.FlushTable)
			return family == ref.family && table == ref.name && (chain == name || whole)
		})
	}
	inSet := func(name string) bool {
		return slices.ContainsFunc(ops, func(op staged.Op) bool {
			family, table, _ := op.Target()
			switch op := op.(type) {
			case staged.SetOp:
				return family == ref.family && table == ref.name && op.SetName() == name
			case *staged.Recreate:
				return family == ref.family && table == ref.name && op.Kind != "chain" && op.Name == name
			}
			return false
		})
	}

	for _, b := range before.Chains {
		if !inChain(b.Name) {
			continue
		}
		a := findChain(after, b.Name)
		if a != nil {
			if err := u.diffRules(b, a); err != nil {
				return err
			}
			if b.Policy != a.Policy {
				u.policies = append(u.policies, &staged.SetPolicy{ChainRef: refOf(b), Policy: b.Policy})
			}
			continue
		}
		op, err := recreate(ref, "chain", b.Name, listings)
		if err != nil {
			return err
		}
		u.chains = append(u.chains, op)
		for _, r := range b.Rules {
			if r.HasUnknownExpr {
				return noUndo("rule %s #%d can't be written again: nft-tui can't decode it", b.Name, r.Handle)
			}
			u.rules = append(u.rules, addRule(refOf(b), r))
		}
	}
	for _, a := range after.Chains {
		if !inChain(a.Name) || findChain(before, a.Name) != nil {
			continue
		}
		flush := &staged.FlushChain{ChainRef: refOf(a), Seen: a.Digest()}
		del := &staged.DeleteChain{ChainRef: refOf(a), Seen: a.Digest()}
		u.held[flush], u.held[del] = chainTexts(a), chainTexts(a)
		u.flushes, u.delChains = append(u.flushes, flush), append(u.delChains, del)
	}

	for _, b := range before.Sets {
		if b.Anonymous || !inSet(b.Name) {
			continue
		}
		if a := findSet(after, b.Name); a != nil {
			if err := u.diffElements(ref, b, a); err != nil {
				return err
			}
			continue
		}
		kind := "set"
		if b.IsMap {
			kind = "map"
		}
		op, err := recreate(ref, kind, b.Name, listings)
		if err != nil {
			return err
		}
		u.sets = append(u.sets, op)
	}
	for _, a := range after.Sets {
		if !a.Anonymous && inSet(a.Name) && findSet(before, a.Name) == nil {
			u.delSets = append(u.delSets, &staged.DeleteSet{SetRef: setRef(ref, a), IsMap: a.IsMap})
		}
	}
	return nil
}

func setRef(t tableRef, s *model.Set) staged.SetRef {
	return staged.SetRef{Family: t.family, Table: t.name, Set: s.Name}
}

func addRule(c staged.ChainRef, r *model.Rule) *staged.AddRule {
	return &staged.AddRule{Family: c.Family, Table: c.Table, Chain: c.Chain, Body: bodyOf(r), Comment: r.Comment}
}

func chainTexts(c *model.Chain) []string {
	out := make([]string, 0, len(c.Rules))
	for _, r := range c.Rules {
		out = append(out, says(r))
	}
	return out
}

func tableTexts(t *model.Table) []string {
	out := []string{}
	for _, s := range t.Sets {
		if !s.Anonymous {
			out = append(out, "set "+s.Name)
		}
	}
	for _, c := range t.Chains {
		out = append(out, "chain "+c.Name)
		out = append(out, chainTexts(c)...)
	}
	return out
}

// diffRules takes back what happened to the rules of a chain.
func (u *undoer) diffRules(before, after *model.Chain) error {
	ref := refOf(before)
	now := map[uint64]*model.Rule{}
	count := map[string]int{}
	for _, r := range after.Rules {
		now[r.Handle] = r
		count[says(r)]++
	}
	pick := func(r *model.Rule) staged.PickedRule {
		text := says(r)
		if count[text] > 1 {
			text = ""
		}
		u.Texts[ruleName(ref, r.Handle)] = text
		return staged.PickedRule{Handle: r.Handle, ID: r.ID}
	}

	var added, gone []*model.Rule
	for _, a := range after.Rules {
		if !slices.ContainsFunc(before.Rules, func(b *model.Rule) bool { return b.Handle == a.Handle }) {
			added = append(added, a)
		}
	}
	for _, b := range before.Rules {
		a := now[b.Handle]
		if a != nil && a.ID == b.ID {
			continue
		}
		if b.HasUnknownExpr {
			return noUndo("rule %s #%d can't be written again: nft-tui can't decode it", before.Name, b.Handle)
		}
		if a == nil {
			gone = append(gone, b)
			continue
		}
		p := pick(a)
		u.rules = append(u.rules, &staged.ReplaceRule{
			Family: ref.Family, Table: ref.Table, Chain: ref.Chain,
			Handle: p.Handle, RuleID: p.ID, Body: bodyOf(b), Comment: b.Comment,
		})
	}

	// If every rule that is gone turned up elsewhere, they were just moved.
	moved := map[*model.Rule]*model.Rule{}
	taken := map[*model.Rule]bool{}
	for _, b := range gone {
		for _, a := range added {
			if !taken[a] && says(a) == says(b) {
				moved[b], taken[a] = a, true
				break
			}
		}
	}
	if len(moved) != len(gone) {
		clear(moved)
		clear(taken)
	}

	// Rules go back next to one that is still there: after it, last one
	// first; or before the first such rule, in order.
	moves := &staged.MoveRules{ChainRef: ref}
	put := func(b, to *model.Rule, isAfter bool) {
		switch a := moved[b]; {
		case a != nil:
			moves.Moves = append(moves.Moves, staged.Move{
				Rule: pick(a), Body: bodyOf(b), Comment: b.Comment, To: pick(to), After: isAfter,
			})
		case to == nil:
			u.rules = append(u.rules, addRule(ref, b))
		default:
			p := pick(to)
			u.rules = append(u.rules, &staged.InsertRule{
				Family: ref.Family, Table: ref.Table, Chain: ref.Chain,
				Position: p.Handle, RuleID: p.ID, After: isAfter, Body: bodyOf(b), Comment: b.Comment,
			})
		}
	}
	var pending []*model.Rule
	var anchor *model.Rule
	flush := func(next *model.Rule) {
		if anchor == nil {
			for _, b := range pending {
				put(b, next, false)
			}
		} else {
			for _, b := range slices.Backward(pending) {
				put(b, anchor, true)
			}
		}
		pending, anchor = nil, next
	}
	for _, b := range before.Rules {
		if a := now[b.Handle]; a != nil {
			flush(a)
		} else {
			pending = append(pending, b)
		}
	}
	if len(pending) > 0 {
		if anchor == nil && len(moved) > 0 {
			return noUndo("no rule in %s is where it was", before.Name)
		}
		flush(nil)
	}
	if len(moves.Moves) > 0 {
		u.rules = append(u.rules, moves)
	}
	for _, a := range added {
		if !taken[a] {
			p := pick(a)
			u.rules = append(u.rules, &staged.DeleteRule{
				Family: ref.Family, Table: ref.Table, Chain: ref.Chain, Handle: p.Handle, RuleID: p.ID,
			})
		}
	}
	return nil
}

// diffElements takes back what happened to the elements of a set.
func (u *undoer) diffElements(t tableRef, before, after *model.Set) error {
	ref := setRef(t, before)
	index := func(s *model.Set) map[string]*model.SetElement {
		out := make(map[string]*model.SetElement, len(s.Elements))
		for i := range s.Elements {
			out[s.Elements[i].Key] = &s.Elements[i]
		}
		return out
	}
	was, now := index(before), index(after)
	add := &staged.AddElements{SetRef: ref}
	for i := range after.Elements {
		a := &after.Elements[i]
		b := was[a.Key]
		if b != nil && b.NFT() == a.NFT() {
			continue
		}
		if HasPlaceholder(a.Key + " " + a.Value) {
			return noUndo("nft-tui can't spell an element of %s", before.Name)
		}
		if b == nil {
			u.elements = append(u.elements, &staged.DeleteElement{SetRef: ref, Key: a.Key, Value: a.Value})
			continue
		}
		if HasPlaceholder(b.NFT()) {
			return noUndo("nft-tui can't spell an element of %s", before.Name)
		}
		u.elements = append(u.elements, &staged.ReplaceElement{SetRef: ref, Key: a.Key, Value: a.Value, New: b.NFT()})
	}
	for i := range before.Elements {
		b := &before.Elements[i]
		if now[b.Key] != nil {
			continue
		}
		if HasPlaceholder(b.NFT()) {
			return noUndo("nft-tui can't spell an element of %s", before.Name)
		}
		add.Elements = append(add.Elements, b.NFT())
	}
	if len(add.Elements) > 0 {
		u.elements = append(u.elements, add)
	}
	return nil
}

// --- applying it later -------------------------------------------------------

// Resolve returns the ops that undo the commit in the ruleset as it is now.
// It fails if something the commit did has been changed since.
func (u *Undo) Resolve(live *model.Ruleset) ([]staged.Op, error) {
	var out []staged.Op
	created := map[string]bool{} // by ops so far
	changed := map[*model.Rule]bool{}
	for i, op := range u.Ops {
		family, table, chain := op.Target()
		ref := tableRef{family, table}
		t := findTable(live, ref)
		if again, ok := op.(*staged.Recreate); ok {
			switch {
			case again.Kind == "table" && t != nil,
				again.Kind == "chain" && t != nil && findChain(t, again.Name) != nil,
				(again.Kind == "set" || again.Kind == "map") && t != nil && findSet(t, again.Name) != nil:
				return nil, noUndo("there is a %s %s again", again.Kind, strings.TrimSpace(table+" "+again.Name))
			case again.Kind != "table" && t == nil:
				return nil, noUndo("table %s is gone", table)
			}
			created[objectName(ref, "chain", again.Name)] = again.Kind == "chain"
			out = append(out, op)
			continue
		}
		if t == nil {
			return nil, noUndo("table %s is gone", table)
		}
		c := findChain(t, chain)
		if chain != "" && c == nil && !created[objectName(ref, "chain", chain)] {
			return nil, noUndo("chain %s is gone", chain)
		}
		var s *model.Set
		if op, ok := op.(staged.SetOp); ok {
			if s = findSet(t, op.SetName()); s == nil {
				return nil, noUndo("set %s is gone", op.SetName())
			}
		}

		find := func(p staged.PickedRule, changes bool) (*model.Rule, error) {
			r := u.find(c, p)
			if r == nil || changes && changed[r] {
				text := u.Texts[ruleName(refOf(c), p.Handle)]
				if text == "" {
					text = fmt.Sprintf("#%d", p.Handle)
				}
				return nil, noUndo("rule %q in %s was changed or removed since", text, chain)
			}
			changed[r] = changed[r] || changes
			return r, nil
		}
		var err error
		switch o := op.(type) {
		case *staged.DeleteRule:
			n := *o
			var r *model.Rule
			if r, err = find(o.Rules()[0], true); err == nil {
				n.Handle, n.RuleID = r.Handle, r.ID
			}
			op = &n
		case *staged.ReplaceRule:
			n := *o
			var r *model.Rule
			if r, err = find(o.Rules()[0], true); err == nil {
				n.Handle, n.RuleID, n.Body = r.Handle, r.ID, withCountsOf(o.Body, r)
			}
			op = &n
		case *staged.InsertRule:
			n := *o
			var r *model.Rule
			if r, err = find(o.Rules()[0], false); err == nil {
				n.Position, n.RuleID = r.Handle, r.ID
			}
			op = &n
		case *staged.MoveRules:
			n := &staged.MoveRules{ChainRef: o.ChainRef, Moves: slices.Clone(o.Moves)}
			for i := range n.Moves {
				m := &n.Moves[i]
				var r, to *model.Rule
				if r, err = find(m.Rule, true); err != nil {
					break
				}
				if to, err = find(m.To, false); err != nil {
					break
				}
				m.Rule = staged.PickedRule{Handle: r.Handle, ID: r.ID}
				m.To = staged.PickedRule{Handle: to.Handle, ID: to.ID}
				m.Body = withCountsOf(m.Body, r)
			}
			op = n
		case *staged.SetPolicy:
			if c.Policy == o.Policy {
				op = nil
			}
		case *staged.FlushChain:
			n := *o
			n.Seen, err = u.contents(i, o.Seen, c.Digest(), chainTexts(c), "chain "+chain)
			op = &n
		case *staged.DeleteChain:
			n := *o
			n.Seen, err = u.contents(i, o.Seen, c.Digest(), chainTexts(c), "chain "+chain)
			op = &n
		case *staged.DeleteTable:
			n := *o
			// The digest doesn't cover sets and empty chains.
			n.Seen, err = u.contents(i, [32]byte{}, t.Digest(), tableTexts(t), "table "+table)
			op = &n
		case *staged.DeleteElement:
			el := findElement(s, o.Key)
			switch {
			case el == nil:
				op = nil // someone else did it
			case el.Value != o.Value:
				err = noUndo("%s in %s maps to something else by now", o.Key, s.Name)
			}
		case *staged.ReplaceElement:
			if el := findElement(s, o.Key); el == nil || el.Value != o.Value {
				err = noUndo("%s in %s was changed or removed since", o.Key, s.Name)
			}
		case *staged.AddElements:
			n := &staged.AddElements{SetRef: o.SetRef}
			for _, el := range o.Elements {
				key, value, _ := strings.Cut(elementOptions.ReplaceAllString(el, "$3"), " : ")
				if old := findElement(s, key); old == nil {
					n.Elements = append(n.Elements, el)
				} else if old.Value != value {
					return nil, noUndo("%s in %s maps to something else by now", key, s.Name)
				}
			}
			if op = n; len(n.Elements) == 0 {
				op = nil
			}
		}
		if err != nil {
			return nil, err
		}
		if op != nil {
			out = append(out, op)
		}
	}
	if len(out) == 0 {
		return nil, noUndo("everything in it was taken back already")
	}
	// A rule that goes back elsewhere takes the counter of the one there now.
	for _, op := range out {
		if in, ok := op.(*staged.InsertRule); ok {
			for r, gone := range changed {
				if gone && refOf(r.Chain) == (staged.ChainRef{Family: in.Family, Table: in.Table, Chain: in.Chain}) &&
					bodyOf(r) != "" && WithoutCounts(bodyOf(r)) == WithoutCounts(in.Body) && r.Comment == in.Comment {
					in.Body = withCountsOf(in.Body, r)
				}
			}
		}
	}
	return out, nil
}

// find returns the rule in c that p refers to, or the only one that says
// the same if p has got another handle since.
func (u *Undo) find(c *model.Chain, p staged.PickedRule) *model.Rule {
	if c == nil {
		return nil
	}
	var same []*model.Rule
	text := u.Texts[ruleName(refOf(c), p.Handle)]
	for _, r := range c.Rules {
		if r.Handle == p.Handle && r.ID == p.ID && r.ID != (model.RuleID{}) {
			return r
		}
		if text != "" && says(r) == text {
			same = append(same, r)
		}
	}
	if len(same) != 1 {
		return nil
	}
	return same[0]
}

// contents checks that a chain or table still holds just the rules it did.
func (u *Undo) contents(i int, seen, live [32]byte, texts []string, what string) ([32]byte, error) {
	if seen != live && !slices.Equal(u.Held[i], texts) {
		return live, noUndo("something in %s was added, changed or removed since", what)
	}
	return live, nil
}

// elementOptions is what SetElement.NFT puts between key and value.
var elementOptions = regexp.MustCompile(`( timeout \w+)?( comment "[^"]*")?( : |$)`)

func findElement(s *model.Set, key string) *model.SetElement {
	for i := range s.Elements {
		if s.Elements[i].Key == key {
			return &s.Elements[i]
		}
	}
	return nil
}

// --- files -------------------------------------------------------------------

const undoVersion = 1

type undoFile struct {
	Version int
	Error   string // why there are no Ops
	Ops     json.RawMessage
	Texts   map[string]string
	Held    map[int][]string
}

// archiveName is what archive calls the script of a commit.
var archiveName = regexp.MustCompile(`^audit-[0-9.-]+\.nft$`)

func (c *Committer) undoPath(archive string) (string, error) {
	if c.AuditDir == "" || !archiveName.MatchString(archive) {
		return "", noUndo("there is no record of it")
	}
	return filepath.Join(c.AuditDir, strings.TrimSuffix(archive, ".nft")+".undo.json"), nil
}

// saveUndo records u, or why there is none, for the commit whose script is
// archive.
func (c *Committer) saveUndo(archive string, u *Undo, why error) error {
	path, err := c.undoPath(archive)
	if err != nil {
		return err
	}
	f := undoFile{Version: undoVersion}
	if why != nil {
		f.Error = strings.TrimPrefix(why.Error(), ErrNoUndo.Error()+": ")
	} else {
		if f.Ops, err = staged.MarshalOps(u.Ops); err != nil {
			return err
		}
		f.Texts, f.Held = u.Texts, u.Held
	}
	data, err := json.Marshal(f)
	if err != nil {
		return err
	}
	return writeFileAtomic(path, data)
}

// LoadUndo returns what undoes the commit whose script is archive.
func (c *Committer) LoadUndo(archive string) (*Undo, error) {
	path, err := c.undoPath(archive)
	if err != nil {
		return nil, err
	}
	data, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil, noUndo("nft-tui recorded nothing to undo it with")
	}
	if err != nil {
		return nil, err
	}
	var f undoFile
	if err := json.Unmarshal(data, &f); err != nil {
		return nil, noUndo("%s: %w", path, err)
	}
	switch {
	case f.Version != undoVersion:
		return nil, noUndo("it was recorded by another version of nft-tui")
	case f.Error != "":
		return nil, noUndo("%s", f.Error)
	}
	ops, err := staged.UnmarshalOps(f.Ops)
	if err != nil {
		return nil, noUndo("%s: %w", path, err)
	}
	return &Undo{Ops: ops, Texts: f.Texts, Held: f.Held}, nil
}

// recorder works out what undoes a commit while that is being made. None of
// its failures are failures of the commit.
type recorder struct {
	c        *Committer
	ops      []staged.Op
	before   *model.Ruleset
	listings map[string]string
	undo     *Undo
	err      error
	done     chan struct{}
}

// recordTimeout is how long a confirmed commit waits for its recorder.
const recordTimeout = 15 * time.Second

func (c *Committer) newRecorder(ctx context.Context, ops []staged.Op) *recorder {
	r := &recorder{c: c, ops: ops, done: make(chan struct{})}
	if c.AuditDir == "" {
		r.err = noUndo("there is no audit directory")
		return r
	}
	if r.listings, r.err = c.listDeleted(ctx, ops); r.err == nil {
		r.before, r.err = readRuleset()
	}
	return r
}

func readRuleset() (*model.Ruleset, error) {
	conn, err := NewConn()
	if err != nil {
		return nil, err
	}
	defer func() { _ = conn.Close() }()
	return conn.ListRuleset()
}

// committed must be called right after the commit, once.
func (r *recorder) committed() {
	go func() {
		defer close(r.done)
		if r.err != nil {
			return
		}
		after, err := readRuleset()
		if err != nil {
			r.err = err
			return
		}
		r.undo, r.err = computeUndo(r.ops, r.before, after, r.listings)
	}()
}

// save records the result for the commit whose script is archive. It
// returns why the commit can't be undone, if so.
func (r *recorder) save(archive string) error {
	select {
	case <-r.done:
	case <-time.After(recordTimeout):
		return noUndo("reading the ruleset took too long")
	}
	if err := r.c.saveUndo(archive, r.undo, r.err); err != nil {
		slog.Error("no undo record", "err", err.Error())
		return err
	}
	if r.err != nil {
		slog.Warn("commit can't be undone", "err", r.err.Error())
	}
	return r.err
}
