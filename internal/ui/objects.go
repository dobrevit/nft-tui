package ui

import (
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"

	"github.com/gdamore/tcell/v2"
	"github.com/rivo/tview"

	"github.com/dobrevit/nft-tui/internal/model"
	"github.com/dobrevit/nft-tui/internal/staged"
)

// Creating, deleting and flushing whole tables, chains and sets. The keys
// (n, X, F, P) act on what is selected in the tree, whichever pane has the
// focus; none of them doubles as a key for rules or elements.

// currentTableOf returns the table that is selected, or that holds what is.
func (e *Explorer) currentTableOf() *model.Table {
	switch {
	case e.currentChain != nil:
		return e.currentChain.Table
	case e.currentSet != nil:
		return e.currentSet.Table
	}
	return e.currentTable
}

func tableRef(t *model.Table) staged.TableRef {
	return staged.TableRef{Family: t.Family, Table: t.Name}
}

func chainRef(c *model.Chain) staged.ChainRef {
	return staged.ChainRef{Family: c.Table.Family, Table: c.Table.Name, Chain: c.Name}
}

// stageObject stages op unless it can't work or is staged already.
func (e *Explorer) stageObject(op staged.Op) {
	_, table, chain := op.Target()
	names := []string{table}
	if chain != "" {
		names = append(names, chain)
	}
	if s, ok := op.(staged.SetOp); ok {
		names = append(names, s.SetName())
	}
	for _, name := range names {
		if !model.ValidIdent(name) {
			e.notify(fmt.Sprintf("[yellow]nft can't refer to something called %s[-]", esc(fmt.Sprintf("%q", name))))
			return
		}
	}
	for _, other := range e.staged.Ops() {
		if other.NFT() == op.NFT() {
			e.notify("[yellow]already staged — press D to review or unstage[-]")
			return
		}
		if deletes(other, op) {
			e.notify(fmt.Sprintf("[yellow]already staged for deletion (%s) — press D to review or unstage[-]", esc(other.Describe())))
			return
		}
	}
	e.stage(op)
	e.notify(fmt.Sprintf("staged: %s (%d staged) — D to review, F3 dry-run, F2 commit", esc(op.Describe()), e.staged.Len()))
}

// deletes reports whether del removes the table, chain or set op acts on.
func deletes(del, op staged.Op) bool {
	family, table, chain := op.Target()
	set, isSet := op.(staged.SetOp)
	switch del := del.(type) {
	case *staged.DeleteTable:
		return del.Family == family && del.Table == table
	case *staged.DeleteChain:
		return del.ChainRef == staged.ChainRef{Family: family, Table: table, Chain: chain}
	case *staged.DeleteSet:
		return isSet && opSetKey(del) == opSetKey(set)
	}
	return false
}

func (e *Explorer) canWrite() bool {
	if !e.writeMode {
		e.notify("[yellow]read-only mode — start with --write to edit[-]")
	}
	return e.writeMode
}

// deleteObject stages the deletion of the selected table, chain or set.
func (e *Explorer) deleteObject() {
	if !e.canWrite() {
		return
	}
	var (
		op    staged.Op
		users []string
		name  string
	)
	switch c, s, t := e.currentChain, e.currentSet, e.currentTable; {
	case c != nil:
		op, name = &staged.DeleteChain{ChainRef: chainRef(c), Seen: c.Digest()}, c.Name
		users = e.usersOf(c.Table, func(words []string, i int) bool {
			return words[i] == c.Name && i > 0 && (words[i-1] == "jump" || words[i-1] == "goto")
		})
	case s != nil && s.Anonymous:
		e.notify("[yellow]this set is part of a rule — edit the rule instead[-]")
		return
	case s != nil:
		op, name = &staged.DeleteSet{SetRef: refTo(s), IsMap: s.IsMap}, s.Name
		users = e.usersOf(s.Table, func(words []string, i int) bool { return words[i] == "@"+s.Name })
	case t != nil:
		op = &staged.DeleteTable{TableRef: tableRef(t), Seen: t.Digest()}
	default:
		e.notify("[yellow]select a table, chain or set to delete[-]")
		return
	}
	// The kernel would only say "Device or resource busy".
	if len(users) > 0 {
		more := ""
		if len(users) > 3 {
			users, more = users[:3], fmt.Sprintf(" and %d more", len(users)-3)
		}
		e.notify(fmt.Sprintf("[yellow]%s is used by %s%s — delete that first[-]",
			esc(name), esc(strings.Join(users, ", ")), more))
		return
	}
	e.stageObject(op)
}

// flushObject stages the removal of all rules or elements in the selected
// table, chain or set.
func (e *Explorer) flushObject() {
	if !e.canWrite() {
		return
	}
	switch c, s, t := e.currentChain, e.currentSet, e.currentTable; {
	case c != nil:
		e.stageObject(&staged.FlushChain{ChainRef: chainRef(c), Seen: c.Digest()})
	case s != nil && s.Anonymous:
		e.notify("[yellow]this set is part of a rule — edit the rule instead[-]")
	case s != nil:
		e.stageObject(&staged.FlushSet{SetRef: refTo(s), IsMap: s.IsMap})
	case t != nil:
		e.stageObject(&staged.FlushTable{TableRef: tableRef(t), Seen: t.Digest()})
	default:
		e.notify("[yellow]select a table, chain or set to flush[-]")
	}
}

// togglePolicy stages switching the selected base chain between accept
// and drop.
func (e *Explorer) togglePolicy() {
	if !e.canWrite() {
		return
	}
	c := e.currentChain
	if c == nil || !c.IsBase {
		e.notify("[yellow]only base chains have a policy — select one[-]")
		return
	}
	policy := "drop"
	if c.Policy == "drop" {
		policy = "accept"
	}
	e.stageObject(&staged.SetPolicy{ChainRef: chainRef(c), Policy: policy})
}

var quotedString = regexp.MustCompile(`"[^"]*"`)

// usersOf lists the rules and map entries in t that match, except for
// those that will be gone by the time an op staged now is applied.
func (e *Explorer) usersOf(t *model.Table, match func(words []string, i int) bool) []string {
	uses := func(text string) bool {
		words := strings.FieldsFunc(quotedString.ReplaceAllString(text, `""`), func(r rune) bool { return r == ' ' || r == ',' })
		for i := range words {
			if match(words, i) {
				return true
			}
		}
		return false
	}
	ops := e.staged.Ops()
	// gone reports whether a staged op removes what the others describe.
	gone := func(test func(staged.Op) bool) bool { return slices.ContainsFunc(ops, test) }
	in := func(op staged.Op) bool {
		family, table, _ := op.Target()
		return family == t.Family && table == t.Name
	}

	var out []string
	for _, c := range t.Chains {
		if gone(func(op staged.Op) bool {
			_, _, chain := op.Target()
			_, ok := op.(staged.ContentsOp)
			return ok && in(op) && (chain == "" || chain == c.Name)
		}) {
			continue
		}
		for _, r := range c.Rules {
			text := r.NFT
			for _, op := range ops {
				ref, ok := op.(staged.RuleOp)
				if !ok || !in(op) {
					continue
				}
				if handle, _ := ref.Rule(); handle != r.Handle {
					continue
				}
				switch op := op.(type) {
				case *staged.DeleteRule:
					text = ""
				case *staged.ReplaceRule:
					text = op.Body
				}
			}
			if uses(text) {
				out = append(out, fmt.Sprintf("rule %s #%d", c.Name, r.Handle))
			}
		}
	}
	for _, s := range t.Sets {
		if !s.ValueIsVerdict || s.Anonymous { // anonymous ones are in the rule's text
			continue
		}
		for i := range s.Elements {
			el := &s.Elements[i]
			if uses(el.Value) && !gone(func(op staged.Op) bool {
				ref, ok := op.(staged.SetOp)
				if !ok || opSetKey(ref) != setKey(s) {
					return false
				}
				switch op := op.(type) {
				case *staged.FlushSet, *staged.DeleteSet:
					return true
				case staged.ElementOp:
					key, _ := op.Element()
					return key == el.Key
				}
				return false
			}) {
				out = append(out, fmt.Sprintf("map entry %s { %s }", s.Name, el.Key))
			}
		}
	}
	return out
}

// contentsOf returns the digest and a description of what op removes. ok
// is false if its table or chain is gone.
func (e *Explorer) contentsOf(op staged.ContentsOp) (digest [32]byte, what string, ok bool) {
	family, table, chain := op.Target()
	for _, t := range e.rs.Tables {
		if t.Family != family || t.Name != table {
			continue
		}
		if chain == "" {
			rules, sets := 0, 0
			for _, c := range t.Chains {
				rules += len(c.Rules)
			}
			for _, s := range t.Sets {
				if !s.Anonymous {
					sets++
				}
			}
			return t.Digest(), fmt.Sprintf("%d chains with %d rules, %d sets and maps", len(t.Chains), rules, sets), true
		}
		for _, c := range t.Chains {
			if c.Name == chain {
				return c.Digest(), fmt.Sprintf("%d rules", len(c.Rules)), true
			}
		}
	}
	return digest, "", false
}

// --- dialog to create something ----------------------------------------------

// Kinds of things the dialog creates; also its first page's buttons.
const (
	newChain     = "Chain"
	newBaseChain = "Base chain"
	newSet       = "Set"
	newMap       = "Map"
	newTable     = "Table"
)

// newObject holds the fields of the dialog.
type newObject struct {
	kind  string
	table *model.Table // nil when creating a table

	name, family                        string
	typ, hook, priority, device, policy string
	keyType, dataType, defaultTimeout   string
	interval, timeout                   bool
}

var families = []string{"inet", "ip", "ip6", "arp", "bridge", "netdev"}

// chainHooks lists the hooks nft knows for each family and chain type.
var chainHooks = map[string]map[string][]string{
	"inet": {
		"filter": {"input", "output", "forward", "prerouting", "postrouting", "ingress"},
		"nat":    {"prerouting", "postrouting", "input", "output"},
		"route":  {"output"},
	},
	"ip": {
		"filter": {"input", "output", "forward", "prerouting", "postrouting"},
		"nat":    {"prerouting", "postrouting", "input", "output"},
		"route":  {"output"},
	},
	"arp":    {"filter": {"input", "output"}},
	"bridge": {"filter": {"input", "output", "forward", "prerouting", "postrouting"}},
	"netdev": {"filter": {"ingress", "egress"}},
}

func hooksOf(family model.Family) map[string][]string {
	if family == model.FamilyIP6 {
		family = model.FamilyIP
	}
	return chainHooks[string(family)]
}

func (e *Explorer) buildObjectPages() (kinds, form tview.Primitive) {
	e.objKinds = tview.NewModal().SetDoneFunc(func(_ int, label string) {
		e.pages.HidePage("new-kind")
		if label == commitCancel || label == "" {
			e.app.SetFocus(e.tree)
			return
		}
		e.openObjectForm(label, e.obj.table)
	})

	e.objForm = tview.NewForm().SetItemPadding(0)
	e.objForm.SetBorder(true).SetTitleAlign(tview.AlignLeft)
	e.objHint = tview.NewTextView().SetDynamicColors(true).SetWordWrap(true)
	footer := tview.NewTextView().SetDynamicColors(true).
		SetText("[yellow]Tab[-] next field   [yellow]F5[-] stage   [yellow]F6[-] stage+diff   [yellow]Esc[-] cancel")
	inner := tview.NewFlex().SetDirection(tview.FlexRow).
		AddItem(e.objForm, 0, 1, true).
		AddItem(e.objHint, 4, 0, false).
		AddItem(footer, 1, 0, false)
	inner.SetBorder(true).SetTitle(" New ").SetTitleAlign(tview.AlignLeft)
	inner.SetInputCapture(func(ev *tcell.EventKey) *tcell.EventKey {
		switch ev.Key() {
		case tcell.KeyEsc:
			e.closeObjectForm()
		case tcell.KeyF5:
			e.stageNewObject()
		case tcell.KeyF6:
			if e.stageNewObject() {
				e.openDiff()
			}
		default:
			return ev
		}
		return nil
	})
	form = tview.NewFlex().
		AddItem(nil, 0, 1, false).
		AddItem(tview.NewFlex().SetDirection(tview.FlexRow).
			AddItem(nil, 0, 1, false).
			AddItem(inner, 17, 0, true).
			AddItem(nil, 0, 1, false), 0, 6, true).
		AddItem(nil, 0, 1, false)
	return e.objKinds, form
}

// openNewObject asks what to create. Without a table there is no choice.
func (e *Explorer) openNewObject() {
	if !e.canWrite() {
		return
	}
	t := e.currentTableOf()
	if t == nil {
		e.openObjectForm(newTable, nil)
		return
	}
	e.obj = &newObject{table: t} // the selection may change under the dialog
	e.objKinds.ClearButtons().
		AddButtons([]string{newChain, newBaseChain, newSet, newMap, newTable, commitCancel}).
		SetText(fmt.Sprintf("Create what?\n\nA base chain sees packets at a hook such as input; a plain chain only those sent to it by jump or goto.\n\nEverything but a table goes into %s.", esc(tableRef(t).String()))).
		SetFocus(0)
	e.pages.ShowPage("new-kind")
	e.app.SetFocus(e.objKinds)
}

func (e *Explorer) openObjectForm(kind string, t *model.Table) {
	o := &newObject{kind: kind, family: families[0], typ: "filter", policy: "accept"}
	e.obj = o
	title := " New table "
	if kind != newTable {
		o.table = t
		title = fmt.Sprintf(" New %s in %s ", strings.ToLower(kind), tableRef(o.table))
	}
	f := e.objForm.Clear(true)
	f.SetTitle(esc(title))
	text := func(label string, field *string, width int) {
		f.AddInputField(label, *field, width, nil, func(s string) { *field = strings.TrimSpace(s); e.refreshObjectHint() })
	}
	choice := func(label string, field *string, options []string) {
		*field = options[0]
		f.AddDropDown(label, options, 0, func(s string, _ int) { *field = s; e.refreshObjectHint() })
	}
	check := func(label string, field *bool) {
		f.AddCheckbox(label, *field, func(on bool) { *field = on; e.refreshObjectHint() })
	}

	if kind == newTable {
		choice("family", &o.family, families)
	}
	text("name", &o.name, 0)
	switch kind {
	case newBaseChain:
		hooks := hooksOf(o.table.Family)
		var types []string
		for _, t := range []string{"filter", "nat", "route"} {
			if hooks[t] != nil {
				types = append(types, t)
			}
		}
		choice("type", &o.typ, types)
		choice("hook", &o.hook, hooks["filter"]) // has all of them
		if slices.Contains(hooks["filter"], "ingress") {
			text("device (ingress/egress)", &o.device, 16)
		}
		text("priority (blank: default)", &o.priority, 16)
		choice("policy", &o.policy, []string{"accept", "drop"})
	case newSet, newMap:
		o.keyType = "ipv4_addr"
		text("key type", &o.keyType, 0)
		if kind == newMap {
			o.dataType = "verdict"
			text("value type", &o.dataType, 0)
		}
		check("ranges (flags interval)", &o.interval)
		check("elements expire (flags timeout)", &o.timeout)
		text("default timeout, e.g. 1h", &o.defaultTimeout, 10)
	}
	e.refreshObjectHint()
	e.pages.ShowPage("new")
	e.app.SetFocus(f.SetFocus(0))
}

func (e *Explorer) closeObjectForm() {
	e.pages.HidePage("new")
	e.app.SetFocus(e.tree)
}

func (e *Explorer) refreshObjectHint() {
	op, err := e.obj.op(e.rs)
	switch {
	case errors.Is(err, errNoName):
		e.objHint.SetText("[gray]" + err.Error() + "[-]")
	case err != nil:
		e.objHint.SetText("[red]" + esc(err.Error()) + "[-]")
	default:
		text := "[green]" + esc(op.NFT()) + "[-]"
		if c, ok := op.(*staged.CreateChain); ok && c.Policy == "drop" {
			text += "\n[yellow]Until it has rules, this chain drops everything.[-]"
		}
		e.objHint.SetText(text)
	}
}

func (e *Explorer) stageNewObject() bool {
	op, err := e.obj.op(e.rs)
	if err != nil {
		e.objHint.SetText("[red]" + esc(err.Error()) + "[-]")
		return false
	}
	e.closeObjectForm()
	e.stageObject(op)
	return true
}

var (
	errNoName = errors.New("enter a name")

	priorityRE = regexp.MustCompile(`^(-?\d+|[a-z]+( [+-] \d+)?)$`)
	typeRE     = regexp.MustCompile(`^[a-z][a-z0-9_]*( \. [a-z][a-z0-9_]*)*$`)
	durationRE = regexp.MustCompile(`^(\d+(d|h|m|s|ms))+$`)
	deviceRE   = regexp.MustCompile(`^[\w.@+-]{1,15}$`)
)

// op builds the staged op, or says what is missing.
func (o *newObject) op(rs *model.Ruleset) (staged.Op, error) {
	if o.name == "" {
		return nil, errNoName
	}
	if !model.ValidIdent(o.name) {
		return nil, fmt.Errorf("%q can't be a name: use letters, digits, _ - . and start with a letter", o.name)
	}
	if o.kind == newTable {
		ref := staged.TableRef{Family: model.Family(o.family), Table: o.name}
		for _, t := range rs.Tables {
			if tableRef(t) == ref {
				return nil, fmt.Errorf("there is a table %s already", ref)
			}
		}
		return &staged.CreateTable{TableRef: ref}, nil
	}

	if o.kind == newSet || o.kind == newMap {
		return o.setOp()
	}
	for _, c := range o.table.Chains {
		if c.Name == o.name {
			return nil, fmt.Errorf("there is a chain %s already", o.name)
		}
	}
	op := &staged.CreateChain{ChainRef: staged.ChainRef{Family: o.table.Family, Table: o.table.Name, Chain: o.name}}
	if o.kind == newChain {
		return op, nil
	}
	op.Type, op.Hook, op.Device, op.Priority, op.Policy = o.typ, o.hook, o.device, o.priority, o.policy
	onDevice := o.hook == "ingress" || o.hook == "egress"
	switch hooks := hooksOf(o.table.Family)[o.typ]; {
	case !slices.Contains(hooks, o.hook):
		return nil, fmt.Errorf("type %s has no hook %s, only %s", o.typ, o.hook, strings.Join(hooks, ", "))
	case onDevice && !deviceRE.MatchString(o.device):
		return nil, fmt.Errorf("hook %s needs a device, such as eth0", o.hook)
	case !onDevice && o.device != "":
		return nil, fmt.Errorf("hook %s takes no device", o.hook)
	}
	if op.Priority == "" {
		op.Priority = defaultPriority(o.typ, o.hook)
	}
	if !priorityRE.MatchString(op.Priority) {
		return nil, errors.New("priority: write a number, or a name such as filter, dstnat or filter + 10")
	}
	return op, nil
}

func (o *newObject) setOp() (staged.Op, error) {
	for _, s := range o.table.Sets {
		if s.Name == o.name {
			return nil, fmt.Errorf("there is a set or map %s already", o.name)
		}
	}
	for _, t := range []string{o.keyType, o.dataType} {
		if t != "" && !typeRE.MatchString(t) {
			return nil, fmt.Errorf("%q is not a type: write for example ipv4_addr, or ipv4_addr . inet_service", t)
		}
	}
	switch {
	case o.keyType == "":
		return nil, errors.New("enter a key type, such as ipv4_addr, ipv6_addr, inet_service or ifname")
	case o.kind == newMap && o.dataType == "":
		return nil, errors.New("enter a value type, such as verdict, ipv4_addr or mark")
	case o.defaultTimeout != "" && !durationRE.MatchString(o.defaultTimeout):
		return nil, errors.New("timeout: write for example 30m, 1h or 1d12h")
	}
	return &staged.CreateSet{
		SetRef:  staged.SetRef{Family: o.table.Family, Table: o.table.Name, Set: o.name},
		KeyType: o.keyType, DataType: o.dataType,
		Interval: o.interval, Timeout: o.timeout || o.defaultTimeout != "", DefaultTimeout: o.defaultTimeout,
	}, nil
}

func defaultPriority(typ, hook string) string {
	switch {
	case typ == "route":
		return "mangle"
	case typ != "nat":
		return "filter"
	case hook == "prerouting" || hook == "output":
		return "dstnat"
	}
	return "srcnat"
}
