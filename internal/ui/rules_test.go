package ui

import (
	"fmt"
	"math/rand/v2"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/dobrevit/nft-tui/internal/model"
	"github.com/dobrevit/nft-tui/internal/staged"
)

// ruleList is a table with chain "c", whose rules have handles from 1, and
// an empty chain "d".
func ruleList(bodies ...string) *model.Ruleset {
	tb := &model.Table{Family: model.FamilyINet, Name: "t"}
	c := &model.Chain{Table: tb, Name: "c"}
	for i, body := range bodies {
		c.Rules = append(c.Rules, &model.Rule{
			Chain: c, Handle: uint64(i + 1), NFT: body,
			ID: model.RuleID{Table: 1, Sum: [32]byte{byte(i + 1)}},
		})
	}
	tb.Chains = []*model.Chain{c, {Table: tb, Name: "d"}}
	return &model.Ruleset{Tables: []*model.Table{tb}}
}

func rulesExplorer(t *testing.T, bodies ...string) *Explorer {
	t.Helper()
	e, _ := testExplorer(true)
	e.rebuildPreservingSelection(ruleList(bodies...))
	showChainNamed(t, e, "c")
	e.rules.Select(1, 0)
	return e
}

func shown(e *Explorer) string {
	var out []string
	for _, r := range e.displayedRules {
		out = append(out, fmt.Sprint(r.Handle))
	}
	return strings.Join(out, " ")
}

func TestMoveRule(t *testing.T) {
	e := rulesExplorer(t, "tcp dport 1 counter packets 5 bytes 6 accept", "drop", `accept comment "x"`, "return")
	press(e, "J")
	want := "delete rule inet t c handle 1\nadd rule inet t c position 2 tcp dport 1 counter packets 5 bytes 6 accept"
	if got := script(e); got != want {
		t.Errorf("got\n%s\nwant\n%s", got, want)
	}
	press(e, "J") // the cursor went along
	want = "delete rule inet t c handle 1\nadd rule inet t c position 3 tcp dport 1 counter packets 5 bytes 6 accept"
	if got := script(e); got != want || shown(e) != "2 3 1 4" {
		t.Errorf("shows %s, got\n%s\nwant\n%s", shown(e), got, want)
	}
	if got := e.rules.GetCell(3, 0).Text; got != "↕ 1" {
		t.Errorf("not marked: %q", got)
	}
	press(e, "KK")
	if e.staged.Len() != 0 || shown(e) != "1 2 3 4" {
		t.Errorf("moved back, but staged %q", script(e))
	}
	press(e, "K")
	if e.staged.Len() != 0 || !strings.Contains(e.status.GetText(true), "first already") {
		t.Errorf("staged %q, status %q", script(e), e.status.GetText(true))
	}
	// To the start.
	e.rules.Select(3, 0)
	press(e, "KK")
	if got, want := script(e), "delete rule inet t c handle 3\ninsert rule inet t c position 1 accept comment \"x\""; got != want {
		t.Errorf("got\n%s\nwant\n%s", got, want)
	}
	if s := e.renderDiffSummary(e.staged.Ops()); !strings.Contains(s, "#3 to before #1 (tcp dport 1") || strings.Contains(s, staleMark) {
		t.Errorf("diff:\n%s", s)
	}
}

var statement = regexp.MustCompile(`^(delete|add|insert|replace) rule inet t c (?:handle|position) (\d+) ?(.*)$`)

// apply runs a script on the bodies of the rules in chain c, as nft and
// the kernel do. TestIntegration_MoveRules checks that they do.
func apply(t *testing.T, rules []*model.Rule, script string) []string {
	t.Helper()
	type rule struct {
		handle int
		body   string
		gone   bool // still marks its place until the end
	}
	var list []rule
	for _, r := range rules {
		list = append(list, rule{handle: int(r.Handle), body: r.NFT})
	}
	for _, line := range strings.Split(script, "\n") {
		if line == "" {
			continue
		}
		m := statement.FindStringSubmatch(line)
		if m == nil {
			t.Fatalf("bad statement %q", line)
		}
		handle, _ := strconv.Atoi(m[2])
		i := slices.IndexFunc(list, func(r rule) bool { return r.handle == handle })
		if i < 0 || list[i].gone && m[1] != "add" && m[1] != "insert" {
			t.Fatalf("%q: no such rule", line)
		}
		switch m[1] {
		case "delete":
			list[i].gone = true
		case "replace":
			list[i].body = m[3]
		case "add":
			list = slices.Insert(list, i+1, rule{body: m[3]})
		case "insert":
			list = slices.Insert(list, i, rule{body: m[3]})
		}
	}
	var out []string
	for _, r := range list {
		if !r.gone {
			out = append(out, r.body)
		}
	}
	return out
}

// Whatever is pressed, the list shows what was asked for, and the script
// produces it.
func TestScriptMatchesKeys(t *testing.T) {
	const n = 6
	type rule struct {
		handle             int
		off, counter, dead bool
	}
	text := func(r *rule) string {
		s := fmt.Sprintf("tcp dport %d accept", r.handle)
		if r.counter {
			s = fmt.Sprintf("tcp dport %d counter accept", r.handle)
		}
		if r.off {
			s = model.OffMark + " " + s
		}
		return s
	}
	for seed := range uint64(150) {
		rnd := rand.New(rand.NewPCG(seed, 0))
		var (
			want   []*rule
			bodies []string
		)
		for i := range n {
			want = append(want, &rule{handle: i + 1})
			bodies = append(bodies, text(want[i]))
		}
		e := rulesExplorer(t, bodies...)
		c := e.currentChain
		keys := ""
		for range 1 + rnd.IntN(25) {
			row, key := rnd.IntN(n), "JJJKKKKtCd"[rnd.IntN(10)]
			if key == 'd' && rnd.IntN(3) > 0 {
				continue
			}
			keys += fmt.Sprintf("%d%c ", row+1, key)
			e.rules.Select(row+1, 0)
			press(e, string(key))

			if r := want[row]; !r.dead {
				to := row
				switch key {
				case 'J':
					to = min(row+1, n-1)
				case 'K':
					to = max(row-1, 0)
				case 't':
					r.off = !r.off
				case 'C':
					r.counter = !r.counter
				case 'd':
					r.dead = true
				}
				want[row], want[to] = want[to], want[row]
			}
			var texts, live, listed []string
			for _, r := range want {
				if !r.dead {
					texts = append(texts, text(r))
					live = append(live, fmt.Sprint(r.handle))
				}
			}
			for _, r := range e.displayedRules {
				if e.fate(r) == "" {
					listed = append(listed, fmt.Sprint(r.Handle))
				}
			}
			if got := apply(t, c.Rules, script(e)); !slices.Equal(got, texts) || !slices.Equal(listed, live) {
				t.Fatalf("after %s\nlist %q\nwant %q\ngot  %q\nwant %q\n%s", keys, listed, live, got, texts, script(e))
			}
			if key == 'd' { // a deleted rule is listed where it was
				byHandle := map[int]*rule{}
				for _, r := range want {
					byHandle[r.handle] = r
				}
				for i, r := range e.displayedRules {
					want[i] = byHandle[int(r.Handle)]
				}
			}
			// Every rule is written once at most.
			for h := 1; h <= n; h++ {
				re := regexp.MustCompile(fmt.Sprintf(`(?m)^(delete|replace) .* handle %d\b`, h))
				if len(re.FindAllString(script(e), -1)) > 1 {
					t.Fatalf("after %s: rule %d changed twice\n%s", keys, h, script(e))
				}
			}
		}
	}
}

func TestMoveRefusals(t *testing.T) {
	status := func(e *Explorer) string { return e.status.GetText(true) }
	for name, tc := range map[string]struct {
		keys, status string
		setup        func(*Explorer)
	}{
		"filtered":       {"J", "filtered or sorted", func(e *Explorer) { e.filter = "drop"; e.showChain(e.currentChain) }},
		"sorted":         {"J", "filtered or sorted", func(e *Explorer) { e.ruleSort = ruleSortByBytes }},
		"undecodable":    {"J", "can't decode", func(e *Explorer) { e.currentChain.Rules[0].HasUnknownExpr = true }},
		"off undecoded":  {"t", "can't decode", func(e *Explorer) { e.currentChain.Rules[0].HasUnknownExpr = true }},
		"read-only":      {"JKtCp", "read-only", func(e *Explorer) { e.writeMode = false }},
		"empty chain":    {"JKtC", "no rule selected", func(e *Explorer) { showChainNamed(t, e, "d") }},
		"nothing copied": {"p", "press y", func(*Explorer) {}},
	} {
		t.Run(name, func(t *testing.T) {
			e := rulesExplorer(t, "drop", "drop")
			tc.setup(e)
			for _, key := range tc.keys {
				press(e, string(key))
				if page, _ := e.pages.GetFrontPage(); e.staged.Len() != 0 || page != "main" || !strings.Contains(status(e), tc.status) {
					t.Errorf("%c: staged %q, page %s, status %q", key, script(e), page, status(e))
				}
			}
		})
	}

	e := rulesExplorer(t, "accept", "drop", "return")
	press(e, "dJtCed")
	if got := script(e); got != "delete rule inet t c handle 1" {
		t.Errorf("changed a rule that is to be deleted: %q", got)
	}
	// A new rule can't go next to one that moves, nor the other way round.
	e.staged.Clear()
	press(e, "Jo")
	if page, _ := e.pages.GetFrontPage(); page != "main" {
		t.Error("offered to insert next to a moved rule")
	}
	e.staged.Clear()
	e.refreshDetail()
	e.rules.Select(1, 0)
	press(e, "o")
	e.editorBody.SetText("continue", true)
	e.stageFromEditor(false)
	press(e, "J")
	if e.staged.Len() != 1 || !strings.Contains(status(e), "goes next to #1") {
		t.Errorf("staged %q, status %q", script(e), status(e))
	}
}

func TestStaleMove(t *testing.T) {
	for _, gone := range []int{0, 1} { // the rule that moves, and its new neighbour
		e := rulesExplorer(t, "accept", "drop", "return")
		press(e, "J")
		rs := ruleList("accept", "drop", "return")
		rs.Tables[0].Chains[0].Rules[gone].ID.Sum = [32]byte{99}
		e.dryRun = dryRunPass
		e.applyRuleset(rs)
		draw(e)
		if s := e.renderDiffSummary(e.staged.Ops()); !strings.Contains(s, staleMark) || e.dryRun != dryRunNotRun {
			t.Errorf("not stale: %v\n%s", e.dryRun, s)
		}
		if shown(e) != "1 2 3" {
			t.Errorf("list shows %s", shown(e))
		}
		before := script(e)
		press(e, "J")
		if script(e) != before {
			t.Errorf("added to a stale move: %q", script(e))
		}
	}
}

func TestToggleRule(t *testing.T) {
	e := rulesExplorer(t, `ip saddr { 1.1.1.1, 2.2.2.2 } counter packets 5 bytes 6 drop comment "x"`, "accept")
	press(e, "t")
	want := `replace rule inet t c handle 1 iifname "nft-tui:off" ip saddr { 1.1.1.1, 2.2.2.2 } counter packets 5 bytes 6 drop comment "x"`
	if got := script(e); got != want {
		t.Errorf("got\n%s\nwant\n%s", got, want)
	}
	// Editing it builds on that, and moving takes all of it along.
	press(e, "e")
	if got := e.editorBody.GetText(); !strings.HasPrefix(got, model.OffMark) {
		t.Errorf("editor has %q", got)
	}
	e.editorComment.SetText("y")
	e.stageFromEditor(false)
	press(e, "J")
	want = "delete rule inet t c handle 1\nadd rule inet t c position 2 " + strings.TrimSuffix(strings.SplitN(want, "handle 1 ", 2)[1], `"x"`) + `"y"`
	if got := script(e); got != want {
		t.Errorf("got\n%s\nwant\n%s", got, want)
	}
	press(e, "Kt")
	if got := script(e); !strings.HasPrefix(got, "replace rule inet t c handle 1 ip saddr") || !strings.HasSuffix(got, `"y"`) || e.staged.Len() != 1 {
		t.Errorf("got %q", got)
	}

	// Already disabled in the kernel.
	e = rulesExplorer(t, model.OffMark+" drop")
	if got := e.rules.GetCell(1, 0).Text; got != "off 1" {
		t.Errorf("not marked: %q", got)
	}
	press(e, "t")
	if got := script(e); got != "replace rule inet t c handle 1 drop" {
		t.Errorf("got %q", got)
	}
	press(e, "t")
	if e.staged.Len() != 0 {
		t.Errorf("staged %q", script(e))
	}
}

func TestSwitchCounter(t *testing.T) {
	for _, tc := range []struct{ body, want string }{
		{"tcp dport 22 accept", "tcp dport 22 counter accept"},
		{"tcp dport 22 counter packets 1 bytes 2 accept", "tcp dport 22 accept"},
		{"counter packets 1 bytes 2 tcp dport 22", "tcp dport 22"},
		{"tcp dport 22 counter", "tcp dport 22"},
		{"meta mark set 0x1", "meta mark set 0x1 counter"},
		{"oifname \"eth0\" masquerade random", "oifname \"eth0\" counter masquerade random"},
		{"ct status dnat accept", "ct status dnat counter accept"},
		{"icmp type redirect drop", "icmp type redirect counter drop"},
		{"tcp dport 80 dnat ip to 10.0.0.1:80", "tcp dport 80 counter dnat ip to 10.0.0.1:80"},
		{`log prefix "counter drop " drop`, `log prefix "counter drop " counter drop`},
		{"update @s { ip saddr counter } accept", "update @s { ip saddr counter } counter accept"},
		{"icmp type { redirect, echo-request } jump x", "icmp type { redirect, echo-request } counter jump x"},
		{`counter name "x" accept`, ""},
		{"tcp dport vmap { 22 : accept }", ""},
		{"counter packets 1 bytes 2 tcp dport vmap { 22 : accept }", "tcp dport vmap { 22 : accept }"},
		{"counter packets 1 bytes 2", ""},
	} {
		if got, _, err := switchCounter(tc.body); got != tc.want || (err != nil) != (tc.want == "") {
			t.Errorf("%s:\ngot  %q (%v)\nwant %q", tc.body, got, err, tc.want)
		}
	}
}

// Off and on again leaves the counter where it was, with its values.
func TestCounterTwice(t *testing.T) {
	const body = "counter packets 1 bytes 2 tcp dport 22 accept"
	for _, was := range []string{body, model.OffMark + " " + body} {
		e := rulesExplorer(t, was)
		press(e, "CC")
		if e.staged.Len() != 0 {
			t.Errorf("staged %q", script(e))
		}
		press(e, "CtC")
		if got := script(e); !strings.HasSuffix(got, body) || e.staged.Len() != 1 {
			t.Errorf("got %q", got)
		}
	}
}

func TestCopyRule(t *testing.T) {
	e := rulesExplorer(t, `tcp dport 1 counter packets 5 bytes 6 accept comment "x"`, "drop")
	press(e, "y")
	e.rules.Select(2, 0)
	press(e, "p")
	e.stageFromEditor(false)
	if got, want := script(e), `add rule inet t c position 2 tcp dport 1 counter accept comment "x"`; got != want {
		t.Errorf("got  %s\nwant %s", got, want)
	}
	e.staged.Clear()
	showChainNamed(t, e, "d")
	press(e, "p")
	e.stageFromEditor(false)
	if got, want := script(e), `add rule inet t d tcp dport 1 counter accept comment "x"`; got != want {
		t.Errorf("got  %s\nwant %s", got, want)
	}
}

// A form edit keeps the counter's values.
func TestFormKeepsCounter(t *testing.T) {
	e := rulesExplorer(t, "tcp dport 1 counter packets 5 bytes 6 accept")
	r := e.currentChain.Rules[0]
	r.Proto, r.DPort, r.Verdict, r.Counter = "tcp", "1", "accept", model.Counter{Present: true, Packets: 5, Bytes: 6}
	press(e, "e")
	if e.editorView != viewForm {
		t.Fatal("not in the form")
	}
	e.formFields.dport = "2"
	e.editorBody.SetText(e.formFields.regenerateBody(), true)
	e.stageFromEditor(false)
	if got, want := script(e), "replace rule inet t c handle 1 tcp dport 2 counter packets 5 bytes 6 accept"; got != want {
		t.Errorf("got  %s\nwant %s", got, want)
	}
}

// Traffic since the last rebuild is in the text that is written back.
func TestTextFollowsCounter(t *testing.T) {
	e := rulesExplorer(t, "counter packets 5 bytes 6 accept", "drop")
	e.applyRuleset(ruleList("counter packets 50 bytes 60 accept", "drop"))
	press(e, "J")
	if got := script(e); !strings.Contains(got, "packets 50 bytes 60") {
		t.Errorf("got %s", got)
	}
}

// The cursor stays on its rule when others come and go.
func TestCursorFollowsRule(t *testing.T) {
	e := rulesExplorer(t, "accept", "drop", "return")
	e.rules.Select(3, 0)
	rs := ruleList("accept", "drop", "return")
	c := rs.Tables[0].Chains[0]
	c.Rules = c.Rules[1:]
	e.applyRuleset(rs)
	draw(e)
	if r := e.selectedRule(); r == nil || r.Handle != 3 {
		t.Errorf("selected %+v", r)
	}
}

func TestSearchJumpSelectsRule(t *testing.T) {
	e := rulesExplorer(t, "accept", "drop", "return")
	showChainNamed(t, e, "d")
	r := e.rs.Tables[0].Chains[0].Rules[1]
	e.jumpToChain(r.Chain)
	e.selectRule(r)
	draw(e)
	if got := e.selectedRule(); got != r {
		t.Errorf("selected %+v", got)
	}
}

func TestDiffShowsMovedAndEdited(t *testing.T) {
	e := rulesExplorer(t, "accept", "drop")
	press(e, "tJ")
	s := e.renderDiffSummary(e.staged.Ops())
	if e.staged.Len() != 1 || !strings.Contains(s, "- accept") || !strings.Contains(s, "+ iifname") {
		t.Errorf("diff:\n%s", s)
	}
	if _, ok := e.staged.Ops()[0].(*staged.MoveRules); !ok {
		t.Errorf("staged %T", e.staged.Ops()[0])
	}
}
