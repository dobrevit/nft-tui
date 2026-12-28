package ui

import (
	"strings"
	"testing"

	"github.com/gdamore/tcell/v2"
	"github.com/rivo/tview"

	"github.com/dobrevit/nft-tui/internal/model"
	"github.com/dobrevit/nft-tui/internal/staged"
)

func checksExplorer(t *testing.T) *Explorer {
	t.Helper()
	e := rulesExplorer(t, "tcp dport 1 accept", `tcp dport 1 log prefix "[red]" drop`, "tcp dport 2 counter packets 0 bytes 0 accept", "tcp dport 3 accept")
	tb := e.rs.Tables[0]
	tb.Chains[0].IsBase = true
	tb.Chains[0].Rules[2].Counter.Present = true
	tb.Sets = []*model.Set{{Table: tb, Name: "s", KeyType: "ipv4_addr"}}
	e.refreshTree()
	return e
}

func checkCells(e *Explorer) string {
	return cells(e.checks.table, func(r, c int) string { return e.checks.table.GetCell(r, c).Text }, 0, 1, 2)
}

// checkKey sends a key to whatever has the focus on the page.
func checkKey(e *Explorer, key tcell.Key, r rune) {
	e.root.InputHandler()(tcell.NewEventKey(key, r, tcell.ModNone), func(p tview.Primitive) { e.app.SetFocus(p) })
}

func TestChecksPage(t *testing.T) {
	e := checksExplorer(t)
	press(e, "L")
	draw(e)
	all := "never runs|inet t › c #2|tcp dport 1 log prefix \"[red[]\" drop\nunused chain|inet t › d|0 rule(s)\nunused set|inet t @s|0 element(s)"
	noHits := "\nno hits|inet t › c #3|tcp dport 2 counter accept"
	if got := checkCells(e); got != all+noHits {
		t.Errorf("got\n%s\nwant\n%s", got, all+noHits)
	}
	if got := e.checks.table.GetTitle(); got != " never runs: 1, unused chain: 1, unused set: 1, no hits: 1 " {
		t.Errorf("title %q", got)
	}
	if got := e.checks.detail.GetText(true); !strings.Contains(got, "Rule #1 comes first and accepts every packet") ||
		!strings.Contains(got, "#1 tcp dport 1 accept\n#2 tcp dport 1 log prefix \"[red]\" drop") {
		t.Errorf("detail\n%s", got)
	}
	if got := e.checks.hint.GetText(true); !strings.HasPrefix(got, "3 rule(s) have no counter") {
		t.Errorf("hint %q", got)
	}
	checkKey(e, tcell.KeyRune, ' ')
	if got := checkCells(e); got != all {
		t.Errorf("got\n%s", got)
	}

	// b goes to the reason, Enter to the rule, also if a filter hides it.
	e.filter = "dport 3"
	checkKey(e, tcell.KeyRune, 'b')
	if r := e.selectedRule(); front(e) != "main" || r == nil || r.Handle != 1 || e.filter != "" {
		t.Errorf("on %q, rule %+v", front(e), r)
	}
	press(e, "L")
	checkKey(e, tcell.KeyEnter, 0)
	if r := e.selectedRule(); front(e) != "main" || r == nil || r.Handle != 2 {
		t.Errorf("on %q, rule %+v", front(e), r)
	}

	// Sets and chains, in a table that is collapsed.
	press(e, "L")
	e.checks.table.Select(3, 0)
	checkKey(e, tcell.KeyRune, 'b') // no reason to go to
	if front(e) != "checks" {
		t.Errorf("on %q", front(e))
	}
	node := e.nodeByTable[e.rs.Tables[0]]
	node.SetExpanded(false)
	checkKey(e, tcell.KeyEnter, 0)
	if front(e) != "main" || e.currentSet == nil || !node.IsExpanded() {
		t.Errorf("on %q, set %v", front(e), e.currentSet)
	}
	press(e, "L")
	e.checks.table.Select(2, 0)
	node.SetExpanded(false)
	checkKey(e, tcell.KeyEnter, 0)
	if front(e) != "main" || e.currentChain == nil || e.currentChain.Name != "d" || !node.IsExpanded() {
		t.Errorf("on %q, chain %v", front(e), e.currentChain)
	}
}

// Findings point into the ruleset, so they have to follow it.
func TestChecksFollowRuleset(t *testing.T) {
	e := checksExplorer(t)
	e.staged.Append(&staged.DeleteRule{Family: "inet", Table: "t", Chain: "c", Handle: 2})
	press(e, "L")
	if got := e.checks.hint.GetText(true); !strings.HasPrefix(got, "These are the live rules, without your 1 staged") {
		t.Errorf("hint %q", got)
	}
	e.checks.table.Select(2, 0)
	rs := ruleList("tcp dport 1 accept", "tcp dport 9 accept", "tcp dport 9 drop", "tcp dport 9 accept")
	rs.Tables[0].Chains[0].IsBase = true
	e.applyRuleset(rs)
	want := "never runs|inet t › c #3|tcp dport 9 drop\nredundant|inet t › c #4|tcp dport 9 accept\nunused chain|inet t › d|0 rule(s)"
	if got := checkCells(e); got != want {
		t.Errorf("got\n%s", got)
	}
	if row, _ := e.checks.table.GetSelection(); row != 3 {
		t.Errorf("the cursor left the chain for row %d", row)
	}
	checkKey(e, tcell.KeyEnter, 0)
	if e.currentChain != rs.Tables[0].Chains[1] {
		t.Error("went to the old ruleset")
	}

	// Nothing to find.
	rs = ruleList("accept")
	rs.Tables[0].Chains = rs.Tables[0].Chains[:1]
	rs.Tables[0].Chains[0].IsBase = true
	e.applyRuleset(rs)
	press(e, "L")
	if got := checkCells(e); !strings.Contains(got, "nothing found") || e.checks.detail.GetText(true) != "" {
		t.Errorf("got\n%s", got)
	}
	checkKey(e, tcell.KeyEnter, 0)
	if front(e) != "checks" {
		t.Errorf("on %q", front(e))
	}
	checkKey(e, tcell.KeyEsc, 0)
	if front(e) != "main" {
		t.Errorf("on %q", front(e))
	}
}

func TestChecksNameTheOwner(t *testing.T) {
	e := checksExplorer(t)
	e.rs.Tables[0].Name = "docker-bridges"
	press(e, "L")
	if got := e.checks.detail.GetText(true); !strings.Contains(got, "Docker manages this table") {
		t.Errorf("detail\n%s", got)
	}
}
