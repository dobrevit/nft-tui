package nft

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/dobrevit/nft-tui/internal/model"
	"github.com/dobrevit/nft-tui/internal/staged"
)

func TestDeclaration(t *testing.T) {
	const good = "table inet t { # handle 1\n\tset s { # handle 2\n\t\ttype ipv4_addr\n\t\tsize 9\t# count 2\n\t\tcomment \"a; include { # b\"\n\t\telements = { 1.1.1.1,\n\t\t\t     2.2.2.2 }\n\t}\n}\n"
	const want = "table inet t {\n\tset s {\n\t\ttype ipv4_addr\n\t\tsize 9\n\t\tcomment \"a; include { # b\"\n\t\telements = { 1.1.1.1,\n\t\t\t     2.2.2.2 }\n\t}\n}"
	if got, err := declaration(good, "set"); err != nil || got != want {
		t.Errorf("%v\n%s", err, got)
	}
	for name, comment := range map[string]string{
		"ends the block":   "x\"\n\t}\n}\nflush ruleset\ntable inet t {\n\tset s {\n\t\tcomment \"y",
		"one line":         `x" } } flush ruleset; table inet t { set s { comment "y`,
		"includes a file":  "x\"\n\t\tinclude \"/etc/shadow\"\n\t\tcomment \"y",
		"uses a variable":  `x" $y "z`,
		"odd quote":        `x"`,
		"escape sequence":  "x\x1b[2J",
		"carriage return":  "x\ry",
		"starts a comment": `x" # "y`,
		"another set":      "x\"\n\t}\n\tset evil {\n\t\tcomment \"y",
		"set on one line":  `x" } set evil { comment "y`,
	} {
		listing := strings.Replace(good, "a; include { # b", comment, 1)
		if got, err := declaration(listing, "set"); !errors.Is(err, ErrNoUndo) {
			t.Errorf("%s: %v\n%s", name, err, got)
		}
	}
}

func TestChainDeclaration(t *testing.T) {
	const good = "table ip t { # handle 1\n\tchain c { # handle 2\n\t\ttype filter hook input priority filter; policy drop;\n" +
		"\t\tcomment \"a\"\n\t\ttcp dport 1 accept comment \"x\" # handle 3\n\t}\n}\n"
	const want = "table ip t {\n\tchain c {\n\t\ttype filter hook input priority filter; policy drop;\n\t\tcomment \"a\"\n\t}\n}"
	if got, err := declaration(good, "chain"); err != nil || got != want {
		t.Errorf("%v\n%s", err, got)
	}
	bad := strings.Replace(good, `"x"`, "\"x\"\n\t\ttcp dport 9 accept comment \"y\"", 1)
	if got, err := declaration(bad, "chain"); !errors.Is(err, ErrNoUndo) {
		t.Errorf("a rule stayed: %v\n%s", err, got)
	}
}

func TestElementOptions(t *testing.T) {
	for _, el := range []model.SetElement{
		{Key: "1"}, {Key: "1", Value: "2"}, {Key: "1", Value: `"eth0"`, Comment: "a : b timeout c", Timeout: 90 * 1e9},
		{Key: `"x"`, Value: `"y"`, Comment: "z"}, {Key: "1.1.1.1 . 22", Timeout: 1e9}, {Key: "1", Comment: ` comment `},
	} {
		key, value, _ := strings.Cut(elementOptions.ReplaceAllString(el.NFT(), "$3"), " : ")
		if key != el.Key || value != el.Value {
			t.Errorf("%s: %q %q", el.NFT(), key, value)
		}
	}
}

// Text that is part of a rule must not become a statement in the undo.
func TestNoUndoWithHiddenStatements(t *testing.T) {
	tb := func(rules ...*model.Rule) *model.Ruleset {
		t := &model.Table{Family: "ip", Name: "t"}
		t.Chains = []*model.Chain{{Table: t, Name: "c", Rules: rules}}
		for _, r := range rules {
			r.Chain = t.Chains[0]
		}
		return &model.Ruleset{Tables: []*model.Table{t}}
	}
	ops := []staged.Op{&staged.DeleteRule{Family: "ip", Table: "t", Chain: "c", Handle: 1}}
	for text, ok := range map[string]bool{
		`log prefix "a; b"`:                                 true,
		`log prefix "a"; flush ruleset; log prefix "b"`:     false,
		"log prefix \"a\"\nflush ruleset\nlog prefix \"b\"": false,
	} {
		if u, err := computeUndo(ops, tb(&model.Rule{Handle: 1, NFT: text}), tb(), nil); (err == nil) != ok {
			t.Errorf("%s: %v %+v", text, err, u)
		}
	}
	move := &staged.MoveRules{ChainRef: staged.ChainRef{Family: "ip", Table: "t", Chain: "c"}, Moves: []staged.Move{{Body: "drop", Comment: "a; b"}}}
	if _, ok := touchedTables([]staged.Op{move}); !ok {
		t.Error("a comment passes for a statement")
	}
}

func TestTouchedTablesQuotes(t *testing.T) {
	for body, want := range map[string]bool{
		`log prefix "a; b" drop`:       true,
		"drop; flush ruleset":          false,
		"drop\nflush ruleset":          false,
		`log prefix "a" ; flush x "b"`: false,
		`log prefix "a`:                false,
	} {
		_, ok := touchedTables([]staged.Op{&staged.AddRule{Family: "ip", Table: "t", Chain: "c", Body: body}})
		if ok != want {
			t.Errorf("%q: %v", body, ok)
		}
	}
}

// One of several rules that say the same can't be found again by its text.
func TestUndoTwins(t *testing.T) {
	chain := func(rules ...uint64) *model.Ruleset {
		tb := &model.Table{Family: "ip", Name: "t"}
		c := &model.Chain{Table: tb, Name: "c"}
		tb.Chains = []*model.Chain{c}
		for _, h := range rules {
			c.Rules = append(c.Rules, &model.Rule{Chain: c, Handle: h, NFT: "drop", ID: model.RuleID{Table: 1, Sum: [32]byte{1}}})
		}
		return &model.Ruleset{Tables: []*model.Table{tb}}
	}
	add := []staged.Op{&staged.AddRule{Family: "ip", Table: "t", Chain: "c", Body: "drop"}}
	u, err := computeUndo(add, chain(1), chain(1, 2), nil)
	if err != nil {
		t.Fatal(err)
	}
	if ops, err := u.Resolve(chain(1, 2)); err != nil || ops[0].NFT() != "delete rule ip t c handle 2" {
		t.Errorf("%v %v", err, ops)
	}
	if ops, err := u.Resolve(chain(1)); !errors.Is(err, ErrNoUndo) {
		t.Errorf("would delete the wrong one: %v", ops[0].NFT())
	}
	// Without one, it can.
	if u, err = computeUndo(add, chain(), chain(2), nil); err != nil {
		t.Fatal(err)
	}
	if ops, err := u.Resolve(chain(9)); err != nil || ops[0].NFT() != "delete rule ip t c handle 9" {
		t.Errorf("%v %v", err, ops)
	}
	if _, err := u.Resolve(chain(8, 9)); !errors.Is(err, ErrNoUndo) {
		t.Errorf("picked one of two: %v", err)
	}
}

func TestNoUndoForUnknownRules(t *testing.T) {
	rs := func(rules ...*model.Rule) *model.Ruleset {
		tb := &model.Table{Family: "ip", Name: "t"}
		c := &model.Chain{Table: tb, Name: "c", Rules: rules}
		for _, r := range rules {
			r.Chain = c
		}
		tb.Chains = []*model.Chain{c}
		return &model.Ruleset{Tables: []*model.Table{tb}}
	}
	ops := []staged.Op{&staged.DeleteRule{Family: "ip", Table: "t", Chain: "c", Handle: 1}}
	if u, err := computeUndo(ops, rs(&model.Rule{Handle: 1, NFT: "<expr:x> drop", HasUnknownExpr: true}), rs(), nil); !errors.Is(err, ErrNoUndo) {
		t.Errorf("got %+v", u)
	}
}

// Deleting a table that a commit created must not delete what others put
// into it since.
func TestUndoCreatedTable(t *testing.T) {
	rs := func(set, chain string) *model.Ruleset {
		tb := &model.Table{Family: "ip", Name: "t"}
		if set != "" {
			tb.Sets = []*model.Set{{Table: tb, Name: set}}
		}
		if chain != "" {
			tb.Chains = []*model.Chain{{Table: tb, Name: chain}}
		}
		return &model.Ruleset{Tables: []*model.Table{tb}}
	}
	u, err := computeUndo([]staged.Op{&staged.CreateTable{TableRef: staged.TableRef{Family: "ip", Table: "t"}}}, &model.Ruleset{}, rs("", ""), nil)
	if err != nil {
		t.Fatal(err)
	}
	if ops, err := u.Resolve(rs("", "")); err != nil || len(ops) != 1 {
		t.Errorf("%v %v", err, ops)
	}
	for _, now := range []*model.Ruleset{rs("s", ""), rs("", "c")} {
		if ops, err := u.Resolve(now); !errors.Is(err, ErrNoUndo) {
			t.Errorf("%v %v", err, ops)
		}
	}
}

func TestParseHistory(t *testing.T) {
	const log = "accept\n\n" + // the end of an entry that was cut off
		"# 2026-01-01T10:00:00Z  uid=0 (root)  action=commit  ops=1  file=audit-1.nft\nadd rule x\n\n" +
		"# 2026-01-01T10:01:00Z  uid=0 (root)  action=rollback  file=/x/rollback-1.nft\n\n" +
		"# 2026-01-01T11:00:00Z  uid=0 (root)  sudo_user=ann  action=commit  ops=2  file=audit-2.nft  saved=rollback-2.nft\nadd rule y\n# not a header\n\n" +
		"# 2026-01-01T12:00:00Z  uid=0  action=restore  file=/x/a b.nft  saved=rollback-3.nft\n\n" +
		"# 2026-01-01T13:00:00Z  uid=0  action=commit  ops=2  file=audit-4.nft  saved=rollback-4.nft  undoes=audit-2.nft\nz\n\n" +
		"# 2026-01-01T14:00:00Z  uid=0  action=commit  ops=2  file=audit-5.nft  saved=rollback-5.nft  undoes=audit-4.nft\nz\n\n" +
		"# 2026-01-01T15:00:00Z  uid=0  action=commit  ops=2  file=audit-6.nft  saved=rollback-6.nft  undoes=audit-2.nft\nz\n\n" +
		"# 2026-01-01T15:01:00Z  uid=0  action=rollback  file=/x/rollback-6.nft\n\n"
	h := parseHistory(log)
	if len(h) != 6 {
		t.Fatalf("%d entries: %+v", len(h), h)
	}
	got := ""
	for _, e := range h {
		state := "-"
		if e.RolledBack {
			state = "r"
		}
		if e.Undone {
			state = "u"
		}
		got += state
	}
	// From the latest: rolled back; redo; undo, undone; restore; undone
	// but for the redo; rolled back.
	if got != "r-u--r" {
		t.Errorf("states %q", got)
	}
	if e := h[4]; e.SudoUser != "ann" || e.User != "root" || e.Ops != 2 || e.Body != "add rule y\n# not a header" || e.At.Hour() != 11 {
		t.Errorf("entry %+v", e)
	}
	if h[3].File != "/x/a b.nft" || h[3].Action != "restore" {
		t.Errorf("entry %+v", h[3])
	}
}

func TestUndoFiles(t *testing.T) {
	c := &Committer{AuditDir: t.TempDir()}
	want := &Undo{
		Ops:   []staged.Op{&staged.FlushChain{ChainRef: staged.ChainRef{Family: "ip", Table: "t", Chain: "c"}}},
		Texts: map[string]string{"ip t c 7": "drop"}, Held: map[int][]string{0: {"drop"}},
	}
	if err := c.saveUndo("audit-1.nft", want, nil); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(c.AuditDir, "audit-1.undo.json")
	if fi, err := os.Stat(path); err != nil || fi.Mode().Perm() != 0o600 {
		t.Errorf("%v %v", err, fi)
	}
	got, err := c.LoadUndo("audit-1.nft")
	if err != nil || got.Ops[0].NFT() != "flush chain ip t c" || got.Texts["ip t c 7"] != "drop" || got.Held[0][0] != "drop" {
		t.Errorf("%v %+v", err, got)
	}
	if err := c.saveUndo("audit-2.nft", nil, noUndo("because")); err != nil {
		t.Fatal(err)
	}
	if _, err := c.LoadUndo("audit-2.nft"); !errors.Is(err, ErrNoUndo) || err.Error() != "can't be undone: because" {
		t.Errorf("%v", err)
	}
	if err := os.WriteFile(filepath.Join(c.AuditDir, "audit-3.undo.json"), []byte(`{"Version":99}`), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"audit-3.nft", "audit-4.nft", "", "../audit-1.nft", "/etc/passwd"} {
		if _, err := c.LoadUndo(name); !errors.Is(err, ErrNoUndo) {
			t.Errorf("%q: %v", name, err)
		}
	}
}

func TestTableDeclaration(t *testing.T) {
	const good = "table ip t { # handle 1\n\tset s { # handle 2\n\t\ttype mark\n\t\tcomment \"a\"\n\t}\n\n\tchain c { # handle 3\n\t\tdrop comment \"b\" # handle 4\n\t}\n}\n"
	if got, err := declaration(good, "table"); err != nil || strings.Contains(got, "handle") {
		t.Errorf("%v\n%s", err, got)
	}
	for old, evil := range map[string]string{
		`"a"`: `"x" } chain evil { } set y { comment "y"`,
		`"b"`: `"x"; accept comment "y"`,
	} {
		if got, err := declaration(strings.Replace(good, old, evil, 1), "table"); !errors.Is(err, ErrNoUndo) {
			t.Errorf("%s: %v\n%s", evil, err, got)
		}
	}
}

// What someone else changed elsewhere during the commit isn't undone.
func TestUndoOnlyWhatTheCommitDid(t *testing.T) {
	rs := func(rule, element string) *model.Ruleset {
		tb := &model.Table{Family: "ip", Name: "t"}
		for _, name := range []string{"c", "other"} {
			c := &model.Chain{Table: tb, Name: name}
			if rule != "" {
				c.Rules = []*model.Rule{{Chain: c, Handle: 5, NFT: rule, ID: model.RuleID{Table: 1}}}
			}
			tb.Chains = append(tb.Chains, c)
			s := &model.Set{Table: tb, Name: name}
			if element != "" {
				s.Elements = []model.SetElement{{Key: element}}
			}
			tb.Sets = append(tb.Sets, s)
		}
		return &model.Ruleset{Tables: []*model.Table{tb}}
	}
	ops := []staged.Op{
		&staged.AddRule{Family: "ip", Table: "t", Chain: "c", Body: "drop"},
		&staged.AddElements{SetRef: staged.SetRef{Family: "ip", Table: "t", Set: "c"}, Elements: []string{"1"}},
	}
	u, err := computeUndo(ops, rs("", ""), rs("drop", "1"), nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(u.Ops) != 2 {
		t.Errorf("%d ops: %+v", len(u.Ops), u.Ops)
	}
	for _, op := range u.Ops {
		if strings.Contains(op.NFT(), "other") {
			t.Errorf("undoes %s", op.NFT())
		}
	}
}

func TestResolve(t *testing.T) {
	rs := func(counts, value string) *model.Ruleset {
		tb := &model.Table{Family: "ip", Name: "t"}
		c := &model.Chain{Table: tb, Name: "c"}
		c.Rules = []*model.Rule{{Chain: c, Handle: 5, NFT: "counter " + counts + " drop", ID: model.RuleID{Table: 1}}}
		tb.Chains = []*model.Chain{c}
		tb.Sets = []*model.Set{{Table: tb, Name: "m", IsMap: true, Elements: []model.SetElement{{Key: "1", Value: value}}}}
		return &model.Ruleset{Tables: []*model.Table{tb}}
	}
	u := &Undo{Ops: []staged.Op{&staged.ReplaceRule{
		Family: "ip", Table: "t", Chain: "c", Handle: 5, RuleID: model.RuleID{Table: 1}, Body: "counter packets 1 bytes 2 accept",
	}}}
	ops, err := u.Resolve(rs("packets 30 bytes 40", "2"))
	if err != nil || !strings.HasSuffix(ops[0].NFT(), "counter packets 30 bytes 40 accept") {
		t.Errorf("%v %v", err, ops)
	}
	u = &Undo{Ops: []staged.Op{&staged.DeleteElement{SetRef: staged.SetRef{Family: "ip", Table: "t", Set: "m"}, Key: "1", Value: "2"}}}
	if ops, err := u.Resolve(rs("", "2")); err != nil || len(ops) != 1 {
		t.Errorf("%v %v", err, ops)
	}
	if ops, err := u.Resolve(rs("", "3")); !errors.Is(err, ErrNoUndo) || !strings.Contains(err.Error(), "something else") {
		t.Errorf("deletes another mapping: %v %v", err, ops)
	}
}

// A save isn't what a rollback rolls back.
func TestHistoryWithSaves(t *testing.T) {
	h := parseHistory("# 2026-01-01T10:00:00Z  uid=0  action=commit  ops=1  file=audit-1.nft  saved=rollback-1.nft\nx\n\n" +
		"# 2026-01-01T10:00:01Z  uid=0  action=save  file=/etc/nftables.conf\n\n" +
		"# 2026-01-01T10:01:00Z  uid=0  action=rollback  file=/x/rollback-1.nft\n\n")
	if len(h) != 2 || h[0].Action != "save" || h[0].RolledBack || !h[1].RolledBack {
		t.Errorf("%+v", h)
	}
}
