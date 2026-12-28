package ui

import (
	"slices"
	"strings"
	"testing"

	"github.com/gdamore/tcell/v2"
	"github.com/rivo/tview"

	"github.com/dobrevit/nft-tui/internal/model"
	"github.com/dobrevit/nft-tui/internal/staged"
)

func setRuleset(keys ...string) *model.Ruleset {
	tb := &model.Table{Family: model.FamilyINet, Name: "t"}
	ch := &model.Chain{Table: tb, Name: "c"}
	ch.Rules = []*model.Rule{{Chain: ch, Handle: 7, NFT: "accept"}}
	tb.Chains = []*model.Chain{ch}
	s := &model.Set{Table: tb, Name: "banned", KeyType: "ipv4_addr"}
	for _, k := range keys {
		s.Elements = append(s.Elements, model.SetElement{Key: k})
	}
	tb.Sets = []*model.Set{s, {
		Table: tb, Name: "ports", KeyType: "inet_service", DataType: "verdict", IsMap: true,
		Elements: []model.SetElement{{Key: "22", Value: "accept"}, {Key: "23", Value: "<unsafe-name:x>"}},
	}, {
		Table: tb, Name: "__set0", KeyType: "inet_service", Anonymous: true, Elements: []model.SetElement{{Key: "1"}},
	}}
	return &model.Ruleset{Tables: []*model.Table{tb}}
}

// setExplorer shows set number i of setRuleset.
func setExplorer(i int) *Explorer {
	e, _ := testExplorer(true)
	e.rebuildPreservingSelection(setRuleset("10.0.0.1", "10.0.0.2", "10.0.0.3"))
	show(e, e.nodeBySet[e.rs.Tables[0].Sets[i]])
	return e
}

// show selects a tree node. The tree reports that when it is drawn.
func show(e *Explorer, node *tview.TreeNode) {
	e.tree.SetCurrentNode(node)
	draw(e)
}

func draw(e *Explorer) {
	screen := tcell.NewSimulationScreen("")
	if err := screen.Init(); err != nil {
		panic(err)
	}
	defer screen.Fini()
	e.root.SetRect(0, 0, 80, 24)
	e.root.Draw(screen)
}

func press(e *Explorer, keys string) {
	for _, r := range keys {
		e.handleKey(tcell.NewEventKey(tcell.KeyRune, r, tcell.ModNone))
	}
}

func script(e *Explorer) string { return e.staged.NFT() }

func TestDeleteElements(t *testing.T) {
	e := setExplorer(0)
	press(e, "dd")
	want := "delete element inet t banned { 10.0.0.1 }\ndelete element inet t banned { 10.0.0.2 }"
	if got := script(e); got != want {
		t.Fatalf("got %q, want %q", got, want)
	}
	e.setTable.Select(1, 0)
	press(e, "de")
	if got := e.staged.Len(); got != 2 {
		t.Errorf("staged twice: %q", script(e))
	}
	if name, _ := e.pages.GetFrontPage(); name != "main" {
		t.Errorf("a deleted element was opened for editing")
	}
	if got := e.setTable.GetCell(1, 0).Text; !strings.Contains(got, "- 10.0.0.1") {
		t.Errorf("staged delete not marked: %q", got)
	}
}

func TestAddElements(t *testing.T) {
	e := setExplorer(0)
	press(e, "a")
	e.elemInput.SetText("# from abuse desk\n10.0.0.3\n1.2.3.4, 5.6.7.8 comment \"a, b\"\n\n", true)
	if !e.stageElements() {
		t.Fatal(e.elemHint.GetText(true))
	}
	if got, want := script(e), `add element inet t banned { 1.2.3.4, 5.6.7.8 comment "a, b" }`; got != want {
		t.Errorf("got %q, want %q", got, want)
	}
	press(e, "a")
	for _, bad := range []string{"", "10.0.0.1", "10.0.0.1 comment \"x\"", "10.0.0.l"} {
		e.elemInput.SetText(bad, true)
		if e.stageElements() {
			t.Errorf("staged %q: %s", bad, script(e))
		}
	}
	// What is staged for deletion can be added again.
	e.closeElementPage()
	e.setTable.Select(1, 0)
	press(e, "da")
	e.elemInput.SetText("10.0.0.1 comment \"x\"", true)
	if !e.stageElements() {
		t.Error(e.elemHint.GetText(true))
	}
}

func TestReplaceElement(t *testing.T) {
	e := setExplorer(1)
	press(e, "e")
	if got := e.elemInput.GetText(); got != "22 : accept" {
		t.Fatalf("dialog has %q", got)
	}
	if e.stageElements() {
		t.Error("staged an unchanged element")
	}
	e.elemInput.SetText("22 : drop", true)
	e.stageElements()
	if got, want := script(e), "delete element inet t ports { 22 }\nadd element inet t ports { 22 : drop }"; got != want {
		t.Errorf("got %q, want %q", got, want)
	}
	if s := e.renderDiffSummary(e.staged.Ops()); !strings.Contains(s, "- 22 : accept") || strings.Contains(s, staleElementMark) {
		t.Errorf("diff:\n%s", s)
	}
	// Someone else changes the entry.
	rs := setRuleset()
	rs.Tables[0].Sets[1].Elements[0].Value = "jump x"
	e.dryRun = dryRunPass
	e.applyRuleset(rs)
	if s := e.renderDiffSummary(e.staged.Ops()); !strings.Contains(s, staleElementMark) || e.dryRun != dryRunNotRun {
		t.Errorf("not marked as stale (dry-run %v):\n%s", e.dryRun, s)
	}
	// Why a dry-run failed stays on screen.
	e.dryRun, e.dryRunErr = dryRunFail, "because"
	e.refreshDryRunStatus()
	e.applyRuleset(rs)
	if got := e.diffStatus.GetText(true); !strings.Contains(got, "because") {
		t.Errorf("a refresh replaced the error by %q", got)
	}
}

func TestUneditableElements(t *testing.T) {
	e := setExplorer(1)
	e.setTable.Select(2, 0) // has a placeholder
	press(e, "de")
	show(e, e.nodeBySet[e.rs.Tables[0].Sets[2]]) // anonymous
	press(e, "ade")
	show(e, e.nodeBySet[e.rs.Tables[0].Sets[0]])
	e.writeMode = false
	press(e, "ade")
	if name, _ := e.pages.GetFrontPage(); name != "main" || e.staged.Len() != 0 {
		t.Errorf("page %s, staged %q", name, script(e))
	}
}

// With a set on screen, keys must not act on the chain shown before it.
func TestSetKeysDontReachHiddenRules(t *testing.T) {
	e := setExplorer(0)
	show(e, e.nodeByChain[e.rs.Tables[0].Chains[0]])
	e.rules.Select(1, 0)
	if e.selectedRule() == nil {
		t.Fatal("no rule selected to begin with")
	}
	for _, ref := range e.tree.GetRoot().GetChildren() { // the table
		show(e, ref)
	}
	press(e, "d")
	show(e, e.nodeBySet[e.rs.Tables[0].Sets[0]])
	press(e, "doO")
	for _, op := range e.staged.Ops() {
		if _, ok := op.(staged.RuleOp); ok {
			t.Errorf("staged %s", op.Describe())
		}
	}
}

func TestSetViewFollowsKernel(t *testing.T) {
	e := setExplorer(0)
	e.setTable.Select(2, 0)
	keys := func() (out []string) {
		for _, el := range e.elements.elements {
			out = append(out, el.Key)
		}
		return out
	}
	for _, next := range [][]string{
		{"1.1.1.1", "10.0.0.1", "10.0.0.2"}, // only elements changed
		{"10.0.0.2", "2.2.2.2"},
	} {
		e.applyRuleset(setRuleset(next...))
		draw(e)
		if got := keys(); !slices.Equal(got, next) {
			t.Fatalf("shows %v, want %v", got, next)
		}
		if el := e.selectedElement(); el == nil || el.Key != "10.0.0.2" {
			t.Errorf("selection moved to %+v", el)
		}
	}
	rs := setRuleset("1.1.1.1", "10.0.0.2")
	rs.Tables[0].Chains = append(rs.Tables[0].Chains, &model.Chain{Table: rs.Tables[0], Name: "new"})
	e.applyRuleset(rs)
	draw(e)
	if len(e.rs.Tables[0].Chains) != 2 || e.currentSet != rs.Tables[0].Sets[0] {
		t.Error("an empty chain was missed, or the shown set was lost")
	}
	if el := e.selectedElement(); el == nil || el.Key != "10.0.0.2" {
		t.Errorf("selection lost in the rebuild: %+v", el)
	}
	e.filter = "9.9"
	e.refreshDetail()
	if len(keys()) != 0 || !strings.Contains(e.setTable.GetCell(1, 0).Text, "no matches") {
		t.Errorf("filter: %v", keys())
	}
	rs = setRuleset()
	rs.Tables[0].Sets = nil
	e.applyRuleset(rs)
	if got := e.info.GetText(true); !strings.Contains(got, "set inet t › banned no longer exists") {
		t.Errorf("info says %q", got)
	}
	press(e, "ade")
	if e.staged.Len() != 0 {
		t.Error("staged an edit to a set that is gone")
	}
}

func TestParseElements(t *testing.T) {
	v4 := &model.Set{KeyType: "ipv4_addr"}
	nets := &model.Set{KeyType: "ipv4_addr", Flags: model.SetFlags{Interval: true}}
	timed := &model.Set{KeyType: "ipv4_addr", Flags: model.SetFlags{Timeout: true}}
	v6 := &model.Set{KeyType: "ipv6_addr", Flags: model.SetFlags{Interval: true}}
	concat := &model.Set{KeyType: "ipv4_addr . inet_service", Flags: model.SetFlags{Interval: true}}
	names := &model.Set{KeyType: "ifname"}
	v6map := &model.Set{KeyType: "ipv6_addr", DataType: "verdict", IsMap: true, Flags: model.SetFlags{Timeout: true}}
	for _, tc := range []struct {
		set  *model.Set
		in   string
		keys string // "" = must be refused
	}{
		{v4, "1.2.3.4", "1.2.3.4"},
		{v4, " 1.2.3.4 ,\n 1.2.3.5,", "1.2.3.4|1.2.3.5"},
		{v4, "1.2.3.4, 1.2.3.4", "1.2.3.4"},
		{v4, "1.2.3.4/32", "1.2.3.4"},
		{v4, `1.2.3.4 comment "a : b, {c}"`, "1.2.3.4"},
		{v4, "localhost", ""},
		{v4, "10.0.0.l", ""},
		{v4, "::1", ""},
		{v4, "1.2.3.0/24", ""},
		{v4, "1.2.3.4 timeout 1h", ""},
		{v4, "1.2.3.4 : accept", ""},
		{v4, "1.2.3.4 }; flush ruleset; add element ip t s { 1.1.1.1", ""},
		{v4, `1.2.3.4 comment "x`, ""},
		{timed, "1.2.3.4 timeout 1h", "1.2.3.4"},
		{nets, "10.1.2.3/8", "10.0.0.0/8"},
		{nets, "10.0.0.1-10.0.0.9", "10.0.0.1-10.0.0.9"},
		{nets, "10.0.0.9-10.0.0.1", ""},
		{nets, "10.0.0.1-foo", ""},
		{v6, "2001:DB8::/32", "2001:db8::/32"},
		{v6, "fe80::1%eth0", ""},
		{concat, "10.0.0.0/8 . 22-25", "10.0.0.0/8 . 22-25"},
		{concat, "10.0.0.1", ""},
		{concat, "db1 . 22", ""},
		{names, `"eth0", "a,b"`, `"eth0"|"a,b"`},
		{v6map, `::1 timeout 5m comment "k" : accept`, "::1"},
		{v6map, "::1", ""},
		{v6map, `::1 : accept comment "k"`, ""},
		{v6map, "::1 : jump a timeout 1h", ""},
		{v6map, "::1 :", ""},
	} {
		got, err := parseElements(tc.in, tc.set)
		var keys []string
		for _, el := range got {
			keys = append(keys, el.key)
		}
		if (err == nil) != (tc.keys != "") || err == nil && strings.Join(keys, "|") != tc.keys {
			t.Errorf("%s: %q: got %q, %v; want %q", tc.set.KeyType, tc.in, keys, err, tc.keys)
		}
	}
}
