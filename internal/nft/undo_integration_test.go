//go:build integration

package nft

import (
	"context"
	"errors"
	"fmt"
	"math/rand/v2"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/dobrevit/nft-tui/internal/model"
	"github.com/dobrevit/nft-tui/internal/staged"
)

const undoRules = `flush ruleset
table inet m {
	comment "a table; really"
	set s { type ipv4_addr; flags interval; comment "x { y"; elements = { 10.0.0.0/8 comment "ten", 192.0.2.1 }; }
	map v { type inet_service : verdict; elements = { 22 : jump sub, 23 : drop }; }
	set free { type ipv4_addr; flags timeout; timeout 1h; size 99; }
	chain sub {
		tcp dport 2 counter packets 3 bytes 4 accept comment "two; #1"
		tcp dport { 3, 33 } drop
	}
	chain in {
		type filter hook input priority filter + 5; policy drop;
		comment "base"
		tcp dport 1 counter packets 5 bytes 6 accept
		ip saddr @s accept
		tcp dport vmap @v
		tcp dport 4 accept
	}
	chain unused {
		ct state established accept
		log prefix "a \; b" drop
	}
}
table ip other {
	chain c { tcp dport 1 accept; }
}
`

// stateless is the ruleset without what traffic and time change. Chains and
// sets are listed in the order they were created in, which means nothing, so
// they are sorted.
func stateless(t *testing.T) string {
	t.Helper()
	list := regexp.MustCompile(` expires \w+`).ReplaceAllString(nftList(t, "ruleset"), "")
	tables := strings.SplitAfter(list, "\n}\n")
	for i, table := range tables {
		blocks := strings.SplitAfter(strings.TrimSuffix(table, "}\n"), "\n\t}\n")
		for j := range blocks {
			blocks[j] = strings.TrimLeft(blocks[j], "\n")
		}
		if head, first, ok := strings.Cut(blocks[0], " {\n"); ok {
			comment := ""
			if strings.HasPrefix(first, "\tcomment") {
				comment, first, _ = strings.Cut(first, "\n")
			}
			blocks[0] = strings.TrimLeft(first, "\n")
			slices.Sort(blocks)
			tables[i] = head + " {\n" + comment + "\n" + strings.Join(blocks, "") + "}\n"
		}
	}
	slices.Sort(tables)
	return strings.Join(tables, "")
}

func live(t *testing.T) *model.Ruleset {
	t.Helper()
	rs, err := readRuleset()
	if err != nil {
		t.Fatal(err)
	}
	return rs
}

// keep makes a guarded commit and confirms it. It returns its script's name.
func keep(t *testing.T, c *Committer, undoes string, ops ...staged.Op) string {
	t.Helper()
	g := c.GuardedUndo(ops, undoes, c.RollbackPath(), time.Hour)
	select {
	case <-g.Armed():
	case <-g.Done():
		t.Fatalf("not committed: %v", g.Result().Err)
	}
	g.Confirm()
	wait(t, g.Done(), "done")
	r := g.Result()
	if r.Outcome != GuardConfirmed || r.NoUndo != nil {
		t.Fatalf("result %+v", r)
	}
	return filepath.Base(r.AuditPath)
}

// undoIt commits what undoes the commit with that script.
func undoIt(t *testing.T, c *Committer, file string) string {
	t.Helper()
	u, err := c.LoadUndo(file)
	if err != nil {
		t.Fatal(err)
	}
	ops, err := u.Resolve(live(t))
	if err != nil {
		t.Fatalf("%v\nin\n%s", err, nftList(t, "ruleset"))
	}
	return keep(t, c, file, ops...)
}

func undoOps(t *testing.T) map[string]func() []staged.Op {
	table := staged.TableRef{Family: model.FamilyINet, Table: "m"}
	chain := func(name string) staged.ChainRef {
		return staged.ChainRef{Family: model.FamilyINet, Table: "m", Chain: name}
	}
	set := func(name string) staged.SetRef {
		return staged.SetRef{Family: model.FamilyINet, Table: "m", Set: name}
	}
	at := func(chainName string, i int) *model.Rule {
		tb := findTable(live(t), tableRef{model.FamilyINet, "m"})
		return findChain(tb, chainName).Rules[i]
	}
	pick := func(chain string, i int) staged.PickedRule {
		r := at(chain, i)
		return staged.PickedRule{Handle: r.Handle, ID: r.ID}
	}
	del := func(name string, i int) staged.Op {
		p := pick(name, i)
		return &staged.DeleteRule{Family: model.FamilyINet, Table: "m", Chain: name, Handle: p.Handle, RuleID: p.ID}
	}
	insert := func(name string, i int, after bool, body string) staged.Op {
		p := pick(name, i)
		return &staged.InsertRule{Family: model.FamilyINet, Table: "m", Chain: name, Position: p.Handle, RuleID: p.ID, After: after, Body: body}
	}
	replace := func(name string, i int, body, comment string) staged.Op {
		p := pick(name, i)
		return &staged.ReplaceRule{Family: model.FamilyINet, Table: "m", Chain: name, Handle: p.Handle, RuleID: p.ID, Body: body, Comment: comment}
	}
	move := func(name string, i, to int, after bool) staged.Move {
		r := at(name, i)
		return staged.Move{Rule: pick(name, i), Body: bodyOf(r), Comment: r.Comment, To: pick(name, to), After: after}
	}
	return map[string]func() []staged.Op{
		"add rule": func() []staged.Op {
			return []staged.Op{&staged.AddRule{Family: model.FamilyINet, Table: "m", Chain: "in", Body: "tcp dport 9 accept", Comment: "a; b"}}
		},
		"insert rules": func() []staged.Op {
			return []staged.Op{insert("in", 0, false, "tcp dport 7 accept"), insert("in", 2, true, "tcp dport 8 accept")}
		},
		"delete rules": func() []staged.Op {
			return []staged.Op{del("in", 0), del("in", 1), del("in", 3), del("sub", 0)}
		},
		"delete all rules": func() []staged.Op { return []staged.Op{del("sub", 0), del("sub", 1)} },
		"replace rules": func() []staged.Op {
			return []staged.Op{replace("in", 0, "tcp dport 1 drop", ""), replace("sub", 1, "drop", "why")}
		},
		"move rules": func() []staged.Op {
			return []staged.Op{&staged.MoveRules{ChainRef: chain("in"), Moves: []staged.Move{move("in", 1, 3, true), move("in", 0, 3, true)}}}
		},
		"move and delete": func() []staged.Op {
			return []staged.Op{&staged.MoveRules{ChainRef: chain("in"), Moves: []staged.Move{move("in", 0, 2, true)}}, del("in", 1)}
		},
		"flush chain": func() []staged.Op {
			return []staged.Op{&staged.FlushChain{ChainRef: chain("sub"), Seen: liveDigest(t, "sub")}}
		},
		"flush table":  func() []staged.Op { return []staged.Op{&staged.FlushTable{TableRef: table, Seen: liveDigest(t, "")}} },
		"delete table": func() []staged.Op { return []staged.Op{&staged.DeleteTable{TableRef: table, Seen: liveDigest(t, "")}} },
		"delete chain": func() []staged.Op {
			return []staged.Op{&staged.DeleteChain{ChainRef: chain("unused"), Seen: liveDigest(t, "unused")}}
		},
		"delete base chain": func() []staged.Op {
			return []staged.Op{&staged.DeleteChain{ChainRef: chain("in"), Seen: liveDigest(t, "in")}}
		},
		"delete chain, map and set together": func() []staged.Op {
			return []staged.Op{
				&staged.DeleteChain{ChainRef: chain("in"), Seen: liveDigest(t, "in")},
				&staged.DeleteSet{SetRef: set("v"), IsMap: true}, &staged.DeleteSet{SetRef: set("s")},
				&staged.DeleteChain{ChainRef: chain("sub"), Seen: liveDigest(t, "sub")},
			}
		},
		"create table and chain": func() []staged.Op {
			return []staged.Op{
				&staged.CreateTable{TableRef: staged.TableRef{Family: model.FamilyIP, Table: "new"}},
				&staged.CreateChain{ChainRef: staged.ChainRef{Family: model.FamilyIP, Table: "new", Chain: "c"}},
			}
		},
		"create chain, map and rule": func() []staged.Op {
			return []staged.Op{
				&staged.CreateChain{ChainRef: chain("x")},
				&staged.CreateSet{SetRef: set("y"), KeyType: "mark", DataType: "verdict"},
				&staged.AddElements{SetRef: set("y"), Elements: []string{"1 : jump x"}},
				&staged.AddRule{Family: model.FamilyINet, Table: "m", Chain: "in", Body: "meta mark vmap @y"},
				&staged.AddRule{Family: model.FamilyINet, Table: "m", Chain: "in", Body: "jump x"},
			}
		},
		"policy":     func() []staged.Op { return []staged.Op{&staged.SetPolicy{ChainRef: chain("in"), Policy: "accept"}} },
		"delete set": func() []staged.Op { return []staged.Op{&staged.DeleteSet{SetRef: set("free")}} },
		"flush set and map": func() []staged.Op {
			return []staged.Op{&staged.FlushSet{SetRef: set("s")}, &staged.FlushSet{SetRef: set("v"), IsMap: true}}
		},
		"elements": func() []staged.Op {
			return []staged.Op{
				&staged.AddElements{SetRef: set("s"), Elements: []string{"172.16.0.0/12", "1.2.3.4 comment \"n; m\""}},
				&staged.DeleteElement{SetRef: set("s"), Key: "192.0.2.1"},
				&staged.ReplaceElement{SetRef: set("s"), Key: "10.0.0.0/8", New: "10.0.0.0/8 comment \"other\""},
				&staged.ReplaceElement{SetRef: set("v"), Key: "22", Value: "jump sub", New: "22 : accept"},
				&staged.DeleteElement{SetRef: set("v"), Key: "23", Value: "drop"},
			}
		},
	}
}

// Undoing a commit gives the ruleset before it, and undoing that the one
// after it. Changes by others stay.
func TestIntegration_Undo(t *testing.T) {
	for name, ops := range undoOps(t) {
		t.Run(name, func(t *testing.T) {
			loadRuleset(t, undoRules)
			c := &Committer{AuditDir: t.TempDir()}
			before := stateless(t)
			file := keep(t, c, "", ops()...)
			after := stateless(t)
			if after == before {
				t.Fatal("the commit did nothing")
			}
			undo := undoIt(t, c, file)
			if got := stateless(t); got != before {
				t.Errorf("undone:\n%s\nbefore:\n%s", got, before)
			}
			redo := undoIt(t, c, undo)
			if got := stateless(t); got != after {
				t.Errorf("redone:\n%s\nwant:\n%s", got, after)
			}

			h, err := c.History()
			if err != nil || len(h) != 3 || h[0].File != redo || h[0].Undone || !h[1].Undone || h[2].Undone || h[1].Undoes != file {
				t.Errorf("history: %v %+v", err, h)
			}

			mustNFT(t, "add rule ip other c tcp dport 99 drop")
			undoIt(t, c, redo)
			if got := stateless(t); strings.Replace(got, "\t\ttcp dport 99 drop\n", "", 1) != before || !strings.Contains(got, "dport 99") {
				t.Errorf("undone after someone else's change:\n%s", got)
			}
		})
	}
}

// Many commits, undone one by one in reverse. Rules get new handles on the
// way, and once the table is reloaded.
func TestIntegration_UndoAll(t *testing.T) {
	// Those that need rules others remove come first.
	first := []string{"move rules", "replace rules", "insert rules"}
	then := []string{"add rule", "delete rules", "elements", "policy", "delete chain", "delete set", "move and delete"}
	for seed := range uint64(3) {
		rnd := rand.New(rand.NewPCG(seed, 1))
		for _, names := range [][]string{first, then} {
			rnd.Shuffle(len(names), func(i, j int) { names[i], names[j] = names[j], names[i] })
		}
		names := append(slices.Concat(first, then), "flush chain", "flush table")
		loadRuleset(t, undoRules)
		c := &Committer{AuditDir: t.TempDir()}
		all := undoOps(t)
		var states, files []string
		for _, name := range names {
			states = append(states, stateless(t))
			files = append(files, keep(t, c, "", all[name]()...))
		}
		loadRuleset(t, "flush ruleset\n"+nftList(t, "ruleset")) // as after a reboot
		for i := len(files) - 1; i >= 0; i-- {
			undoIt(t, c, files[i])
			if got := stateless(t); got != states[i] {
				t.Fatalf("%q: undone %s:\n%s\nwant:\n%s", names, names[i], got, states[i])
			}
		}
	}
}

func TestIntegration_UndoRefused(t *testing.T) {
	rule := func(text string) string { // handle
		return fmt.Sprint(extractHandle(nftHandles(t), text))
	}
	for name, tc := range map[string]struct {
		commit string // of undoOps
		change func()
	}{
		"new rule was edited":    {"add rule", func() { mustNFT(t, "replace rule inet m in handle "+rule("dport 9 ")+" tcp dport 9 drop") }},
		"new rule was deleted":   {"add rule", func() { mustNFT(t, "delete rule inet m in handle "+rule("dport 9 ")) }},
		"edited again":           {"replace rules", func() { mustNFT(t, "replace rule inet m in handle "+rule("dport 1 drop")+" tcp dport 5 drop") }},
		"neighbour is gone":      {"delete rules", func() { mustNFT(t, "flush chain inet m in") }},
		"chain was filled":       {"create chain, map and rule", func() { mustNFT(t, "add rule inet m x drop") }},
		"table was filled":       {"create table and chain", func() { mustNFT(t, "add rule ip new c drop") }},
		"chain exists again":     {"delete chain", func() { mustNFT(t, "add chain inet m unused") }},
		"table exists again":     {"delete table", func() { mustNFT(t, "add table inet m") }},
		"set exists again":       {"delete set", func() { mustNFT(t, "add set inet m free { type mark; }") }},
		"map entry was replaced": {"elements", func() { mustNFT(t, "delete element inet m v { 22 }; add element inet m v { 22 : drop }") }},
		"table is gone":          {"add rule", func() { mustNFT(t, "delete table inet m") }},
	} {
		t.Run(name, func(t *testing.T) {
			loadRuleset(t, undoRules)
			c := &Committer{AuditDir: t.TempDir()}
			file := keep(t, c, "", undoOps(t)[tc.commit]()...)
			tc.change()
			u, err := c.LoadUndo(file)
			if err != nil {
				t.Fatal(err)
			}
			if ops, err := u.Resolve(live(t)); !errors.Is(err, ErrNoUndo) {
				t.Errorf("err %v, ops %+v", err, ops)
			}
		})
	}
}

// Others' bans and counts since the commit survive undoing it.
func TestIntegration_UndoKeepsWhatHappenedSince(t *testing.T) {
	loadRuleset(t, undoRules)
	c := &Committer{AuditDir: t.TempDir()}
	replaced := keep(t, c, "", undoOps(t)["replace rules"]()...)
	r := findChain(findTable(live(t), tableRef{model.FamilyINet, "m"}), "in").Rules[0]
	moved := keep(t, c, "", &staged.ReplaceRule{
		Family: model.FamilyINet, Table: "m", Chain: "in", Handle: r.Handle, RuleID: r.ID, Body: "tcp dport 1 counter packets 1 bytes 1 drop",
	})
	elements := keep(t, c, "", undoOps(t)["elements"]()...)
	mustNFT(t, "add element inet m s { 203.0.113.0/24 }; delete element inet m s { 1.2.3.4 }")
	undoIt(t, c, elements)
	if got := stateless(t); !strings.Contains(got, "203.0.113.0/24") || strings.Contains(got, "172.16") || !strings.Contains(got, `"ten"`) {
		t.Errorf("set after undo:\n%s", got)
	}
	undoIt(t, c, moved)
	// The rule counted on in the meantime.
	h := extractHandle(nftHandles(t), "dport 1 drop")
	mustNFT(t, fmt.Sprintf("replace rule inet m in handle %d tcp dport 1 drop", h))
	undoIt(t, c, replaced)
	if got := stateless(t); !strings.Contains(got, "tcp dport 1 counter packets 5 bytes 6 accept") {
		t.Errorf("rules after undo:\n%s", got)
	}

	moveFile := keep(t, c, "", undoOps(t)["move rules"]()...)
	h = extractHandle(nftHandles(t), "dport 1 counter")
	mustNFT(t, fmt.Sprintf("replace rule inet m in handle %d tcp dport 1 counter packets 500 bytes 600 accept", h))
	undoIt(t, c, moveFile)
	if got := chainText(t, "in"); !strings.Contains(got, "policy drop;\n\t\ttcp dport 1 counter packets 500 bytes 600 accept\n") {
		t.Errorf("counter after undoing the move:\n%s", got)
	}
}

func chainText(t *testing.T, name string) string {
	t.Helper()
	return nftList(t, "chain", "inet", "m", name)
}

// A commit that is rolled back leaves nothing to undo.
func TestIntegration_NoUndoAfterRollback(t *testing.T) {
	loadRuleset(t, undoRules)
	c := &Committer{AuditDir: t.TempDir()}
	g := c.GuardedCommit(undoOps(t)["add rule"](), c.RollbackPath(), time.Hour)
	wait(t, g.Armed(), "armed")
	g.Cancel()
	wait(t, g.Done(), "done")
	h, err := c.History()
	if err != nil || len(h) != 1 || !h[0].RolledBack {
		t.Fatalf("history: %v %+v", err, h)
	}
	if _, err := c.LoadUndo(h[0].File); !errors.Is(err, ErrNoUndo) {
		t.Errorf("err %v", err)
	}
}

// Whoever names things can't smuggle anything into a listing we feed back.
func TestIntegration_RecreateIsNFTsOwnText(t *testing.T) {
	loadRuleset(t, undoRules)
	c := &Committer{}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	out, err := c.output(ctx, "-a", "list", "chain", "inet", "m", "in")
	if err != nil {
		t.Fatal(err)
	}
	got, err := declaration(string(out), "chain")
	want := "table inet m {\n\tchain in {\n\t\tcomment \"base\"\n\t\ttype filter hook input priority filter + 5; policy drop;\n\t}\n}"
	if err != nil || got != want {
		t.Errorf("%v\n%s", err, got)
	}
}
