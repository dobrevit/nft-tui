package ui

import (
	"strings"
	"testing"
	"time"

	"github.com/gdamore/tcell/v2"
	"github.com/rivo/tview"

	"github.com/dobrevit/nft-tui/internal/model"
	"github.com/dobrevit/nft-tui/internal/staged"
)

// objectRuleset has a base chain "in" that jumps to "sub" and uses @banned,
// and a map entry that jumps to "sub2".
func objectRuleset() *model.Ruleset {
	tb := &model.Table{Family: model.FamilyINet, Name: "t"}
	in := &model.Chain{Table: tb, Name: "in", IsBase: true, Type: "filter", Hook: "input", Policy: "accept"}
	in.Rules = []*model.Rule{
		{Chain: in, Handle: 7, ID: model.RuleID{Sum: [32]byte{7}}, NFT: "tcp dport 22 jump sub"},
		{Chain: in, Handle: 8, ID: model.RuleID{Sum: [32]byte{8}}, NFT: "ip saddr @banned drop"},
		{Chain: in, Handle: 9, ID: model.RuleID{Sum: [32]byte{9}}, NFT: `log prefix "goto free @free " accept`},
	}
	tb.Chains = []*model.Chain{in, {Table: tb, Name: "sub"}, {Table: tb, Name: "sub2"}, {Table: tb, Name: "free"}}
	tb.Sets = []*model.Set{
		{Table: tb, Name: "banned", KeyType: "ipv4_addr", Elements: []model.SetElement{{Key: "10.0.0.1"}}},
		{Table: tb, Name: "free", KeyType: "ipv4_addr"},
		{Table: tb, Name: "svc", KeyType: "inet_service", DataType: "verdict", IsMap: true, ValueIsVerdict: true,
			Elements: []model.SetElement{{Key: "80", Value: "jump sub2"}}},
		{Table: tb, Name: "__set0", KeyType: "inet_service", Anonymous: true},
	}
	return &model.Ruleset{Tables: []*model.Table{tb}}
}

func objectExplorer(write bool) *Explorer {
	e, _ := testExplorer(write)
	e.rebuildPreservingSelection(objectRuleset())
	return e
}

func (e *Explorer) testTable() *model.Table { return e.rs.Tables[0] }

func showChainNamed(t *testing.T, e *Explorer, name string) {
	t.Helper()
	for _, c := range e.testTable().Chains {
		if c.Name == name {
			show(e, e.nodeByChain[c])
			if e.currentChain != c {
				t.Fatalf("chain %s is not selected", name)
			}
			return
		}
	}
	t.Fatalf("no chain %s", name)
}

func showSetNamed(t *testing.T, e *Explorer, name string) {
	t.Helper()
	for _, s := range e.testTable().Sets {
		if s.Name == name && e.nodeBySet[s] != nil {
			show(e, e.nodeBySet[s])
			return
		}
	}
	t.Fatalf("no set %s", name)
}

func TestObjectKeys(t *testing.T) {
	table := func(_ *testing.T, e *Explorer) { show(e, e.nodeByTable[e.testTable()]) }
	chain := func(name string) func(*testing.T, *Explorer) {
		return func(t *testing.T, e *Explorer) { showChainNamed(t, e, name) }
	}
	set := func(name string) func(*testing.T, *Explorer) {
		return func(t *testing.T, e *Explorer) { showSetNamed(t, e, name) }
	}
	for _, tc := range []struct {
		name   string
		pick   func(*testing.T, *Explorer)
		keys   string
		want   string // script
		status string
	}{
		{"delete table", table, "X", "delete table inet t", ""},
		{"flush table", table, "F", "flush table inet t", ""},
		{"table has no policy", table, "P", "", "only base chains"},
		{"delete chain", chain("free"), "X", "flush chain inet t free\ndelete chain inet t free", ""},
		{"delete base chain", chain("in"), "X", "flush chain inet t in\ndelete chain inet t in", ""},
		{"twice", chain("free"), "FF", "flush chain inet t free", "already staged"},
		{"chain in use by a rule", chain("sub"), "X", "", "rule in #7"},
		{"chain in use by a map", chain("sub2"), "X", "", "map entry svc { 80 }"},
		{"flush chain in use", chain("sub"), "F", "flush chain inet t sub", ""},
		{"policy", chain("in"), "P", "add chain inet t in { policy drop; }", ""},
		{"no policy", chain("sub"), "P", "", "only base chains"},
		{"delete set", set("free"), "X", "delete set inet t free", ""},
		{"set in use", set("banned"), "X", "", "rule in #8"},
		{"flush set", set("banned"), "F", "flush set inet t banned", ""},
		{"flush map", set("svc"), "F", "flush map inet t svc", ""},
		{"policy of a deleted chain", chain("in"), "XPF", "flush chain inet t in\ndelete chain inet t in", "already staged for deletion"},
		{"flush a deleted set", set("free"), "XF", "delete set inet t free", "already staged for deletion"},
		{"flush a deleted table", table, "XF", "delete table inet t", "already staged for deletion"},
		{"delete map", set("svc"), "X", "delete map inet t svc", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := objectExplorer(true)
			tc.pick(t, e)
			press(e, tc.keys)
			if got := script(e); got != tc.want {
				t.Errorf("staged %q, want %q", got, tc.want)
			}
			e.refreshStatusBar(time.Now()) // doesn't wipe the message
			if got := e.status.GetText(true); !strings.Contains(got, tc.status) {
				t.Errorf("status %q lacks %q", got, tc.status)
			}

			e = objectExplorer(false)
			tc.pick(t, e)
			press(e, tc.keys+"n")
			if name, _ := e.pages.GetFrontPage(); e.staged.Len() != 0 || name != "main" {
				t.Errorf("read-only mode staged %q, page %s", script(e), name)
			}
		})
	}
}

// What is staged for deletion doesn't keep a chain or set in use.
func TestDeleteAfterItsUsers(t *testing.T) {
	e := objectExplorer(true)
	showChainNamed(t, e, "in")
	e.rules.Select(1, 0)
	press(e, "d")
	showChainNamed(t, e, "sub")
	press(e, "X")
	showSetNamed(t, e, "svc")
	press(e, "d")
	showChainNamed(t, e, "sub2")
	press(e, "X")
	if got := e.staged.Len(); got != 4 {
		t.Errorf("staged %d ops:\n%s\n%s", got, script(e), e.status.GetText(true))
	}

	e = objectExplorer(true)
	showChainNamed(t, e, "in")
	press(e, "F")
	showSetNamed(t, e, "banned")
	press(e, "X")
	if got := e.staged.Len(); got != 2 {
		t.Errorf("staged %d ops:\n%s\n%s", got, script(e), e.status.GetText(true))
	}
}

func TestUnspellableNames(t *testing.T) {
	e := objectExplorer(true)
	rs := objectRuleset()
	rs.Tables[0].Chains[3].Name = "x; flush ruleset"
	e.rebuildPreservingSelection(rs)
	show(e, e.nodeByChain[rs.Tables[0].Chains[3]])
	press(e, "XF")
	if e.staged.Len() != 0 {
		t.Errorf("staged %q", script(e))
	}
}

func TestStaleContents(t *testing.T) {
	for _, keys := range []string{"X", "F"} {
		for _, whole := range []bool{false, true} {
			e := objectExplorer(true)
			if whole {
				show(e, e.nodeByTable[e.testTable()])
			} else {
				showChainNamed(t, e, "in")
			}
			press(e, keys)
			// Only a counter moved.
			rs := objectRuleset()
			rs.Tables[0].Chains[0].Rules[0].Counter = model.Counter{Packets: 5}
			e.applyRuleset(rs)
			if s := e.renderDiffSummary(e.staged.Ops()); strings.Contains(s, staleContentsMark) || !strings.Contains(s, "3 rules") {
				t.Errorf("diff:\n%s", s)
			}
			rs = objectRuleset()
			c := rs.Tables[0].Chains[0]
			c.Rules = append(c.Rules, &model.Rule{Chain: c, Handle: 10, NFT: "accept"})
			e.dryRun = dryRunPass
			e.applyRuleset(rs)
			if s := e.renderDiffSummary(e.staged.Ops()); !strings.Contains(s, staleContentsMark) || e.dryRun != dryRunNotRun {
				t.Errorf("not marked as stale (dry-run %v):\n%s", e.dryRun, s)
			}
		}
	}
}

func TestNewObjectDialog(t *testing.T) {
	e := objectExplorer(true)
	showChainNamed(t, e, "in")
	press(e, "n")
	if name, _ := e.pages.GetFrontPage(); name != "new-kind" {
		t.Fatalf("page %s", name)
	}
	table := e.testTable()
	// The table goes away while the dialog asks.
	e.applyRuleset(&model.Ruleset{})
	e.app.GetFocus().InputHandler()(tcell.NewEventKey(tcell.KeyEnter, 0, tcell.ModNone), func(p tview.Primitive) { e.app.SetFocus(p) })
	if name, _ := e.pages.GetFrontPage(); name != "new" || e.obj.kind != newChain || e.obj.table != table {
		t.Fatalf("page %s, dialog %+v", name, e.obj)
	}
	for _, kind := range []string{newChain, newBaseChain, newSet, newMap, newTable} {
		e.openObjectForm(kind, table)
		draw(e)
		if e.stageNewObject() {
			t.Errorf("%s: staged without a name", kind)
		}
		e.obj.name = "x"
		if !e.stageNewObject() {
			t.Errorf("%s: %s", kind, e.objHint.GetText(true))
		}
		if name, _ := e.pages.GetFrontPage(); name != "main" {
			t.Errorf("%s: page %s", kind, name)
		}
	}
	want := `create chain inet t x
create chain inet t x { type filter hook input priority filter; policy accept; }
create set inet t x { type ipv4_addr; }
create map inet t x { type ipv4_addr : verdict; }
create table inet x`
	if got := script(e); got != want {
		t.Errorf("got\n%s\nwant\n%s", got, want)
	}
	if s := e.renderDiffSummary(e.staged.Ops()); !strings.Contains(s, "hook input priority filter; policy accept;\n") {
		t.Errorf("diff:\n%s", s)
	}
}

func TestNewObjectOp(t *testing.T) {
	rs := objectRuleset()
	inet := rs.Tables[0]
	netdev := &model.Table{Family: model.FamilyNetdev, Name: "n"}
	base := func(t *model.Table, typ, hook, device, priority string) newObject {
		return newObject{kind: newBaseChain, table: t, name: "x", typ: typ, hook: hook, device: device, priority: priority, policy: "drop"}
	}
	for _, tc := range []struct {
		o    newObject
		want string // empty: refused
	}{
		{newObject{kind: newTable, family: "ip", name: "t"}, "create table ip t"},
		{newObject{kind: newTable, family: "inet", name: "t"}, ""},
		{newObject{kind: newTable, family: "ip", name: "a b"}, ""},
		{newObject{kind: newChain, table: inet, name: "sub"}, ""},
		{newObject{kind: newChain, table: inet, name: "x{}"}, ""},
		{base(inet, "nat", "postrouting", "", ""), "create chain inet t x { type nat hook postrouting priority srcnat; policy drop; }"},
		{base(inet, "nat", "output", "", "-100"), "create chain inet t x { type nat hook output priority -100; policy drop; }"},
		{base(inet, "filter", "input", "", "filter + 10"), "create chain inet t x { type filter hook input priority filter + 10; policy drop; }"},
		{base(netdev, "filter", "ingress", "eth0.1", ""), `create chain netdev n x { type filter hook ingress device "eth0.1" priority filter; policy drop; }`},
		{base(inet, "nat", "forward", "", ""), ""},
		{base(inet, "route", "input", "", ""), ""},
		{base(inet, "filter", "input", "", "0; policy drop"), ""},
		{base(inet, "filter", "input", "eth0", ""), ""},
		{base(netdev, "filter", "ingress", "", ""), ""},
		{base(netdev, "filter", "ingress", `a" x`, ""), ""},
		{newObject{kind: newSet, table: inet, name: "banned", keyType: "mark"}, ""},
		{newObject{kind: newSet, table: inet, name: "x"}, ""},
		{newObject{kind: newSet, table: inet, name: "x", keyType: "mark; }"}, ""},
		{newObject{kind: newMap, table: inet, name: "x", keyType: "mark"}, ""},
		{newObject{kind: newSet, table: inet, name: "x", keyType: "mark", defaultTimeout: "1 hour"}, ""},
		{newObject{kind: newSet, table: inet, name: "x", keyType: "ipv4_addr . inet_service", interval: true, defaultTimeout: "1d12h"},
			"create set inet t x { type ipv4_addr . inet_service; flags interval,timeout; timeout 1d12h; }"},
	} {
		op, err := tc.o.op(rs)
		got := ""
		if err == nil {
			got = op.NFT()
		}
		if got != tc.want {
			t.Errorf("%+v:\n got %q (%v)\nwant %q", tc.o, got, err, tc.want)
		}
	}
}

// After a flush the same elements can be added again.
func TestAddAfterFlush(t *testing.T) {
	e := objectExplorer(true)
	showSetNamed(t, e, "banned")
	press(e, "Fa")
	e.elemInput.SetText("10.0.0.1", true)
	if !e.stageElements() {
		t.Error(e.elemHint.GetText(true))
	}
	if _, ok := e.staged.Ops()[0].(*staged.FlushSet); !ok || e.staged.Len() != 2 {
		t.Errorf("staged %q", script(e))
	}
}
