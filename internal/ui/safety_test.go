package ui

import (
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/gdamore/tcell/v2"
	"github.com/rivo/tview"

	"github.com/dobrevit/nft-tui/internal/model"
	"github.com/dobrevit/nft-tui/internal/nft"
	"github.com/dobrevit/nft-tui/internal/staged"
)

func testExplorer(writeMode bool) (*Explorer, *model.Chain) {
	tb := &model.Table{Family: model.FamilyINet, Name: "t"}
	ch := &model.Chain{Table: tb, Name: "c"}
	tb.Chains = []*model.Chain{ch}
	return NewExplorer(tview.NewApplication(), &model.Ruleset{Tables: []*model.Table{tb}},
		nil, 0, writeMode, &nft.Committer{}, 0), ch
}

func TestRestoreRequiresWriteMode(t *testing.T) {
	e, _ := testExplorer(false)
	e.requestRestore("/tmp/x.nft")
	if e.deadman != nil {
		t.Errorf("read-only mode opened the restore dialog (phase %v)", e.deadman.phase)
	}
	e, _ = testExplorer(true)
	e.requestRestore("/tmp/x.nft")
	if e.deadman == nil || e.deadman.phase != dmConfirm {
		t.Error("write mode should open the restore dialog")
	}
}

// Opening a rule and staging it untouched must stage the same rule,
// whichever view it opened in.
func TestEditUntouchedRuleIsIdentity(t *testing.T) {
	cases := []struct {
		rule model.Rule
		form bool
	}{
		{model.Rule{NFT: `iifname "eth0" tcp dport 22 counter packets 5 bytes 9 accept`, IIfName: "eth0", Proto: "tcp", DPort: "22", Verdict: "accept", Counter: model.Counter{Present: true}}, true},
		{model.Rule{NFT: `ct state established,related accept`, CTState: "{ established, related }", Verdict: "accept"}, true},
		{model.Rule{NFT: `ct state { new, established } accept`, CTState: "{ new, established }", Verdict: "accept"}, true},
		{model.Rule{NFT: `ct state new,untracked accept`, CTState: "{ new, untracked }", Verdict: "accept"}, false},
		{model.Rule{NFT: `ct state != established,related drop`, CTState: "!= { established, related }", Verdict: "drop"}, false},
		{model.Rule{NFT: `tcp dport 80 dnat to 10.0.0.2:8080`, Proto: "tcp", DPort: "80", Verdict: "dnat"}, false},
		{model.Rule{NFT: `ip saddr != 10.0.0.0/8 drop`, SAddr: "!= 10.0.0.0/8", Verdict: "drop"}, true},
		{model.Rule{NFT: `ip saddr @blocklist log prefix "x" drop`, Verdict: "drop"}, false},
		{model.Rule{NFT: `limit rate 10/second accept`, Verdict: "accept"}, false},
		{model.Rule{NFT: `meta l4proto tcp accept`, Verdict: "accept"}, false},
		{model.Rule{NFT: `tcp dport 22 jump other`, Proto: "tcp", DPort: "22", Verdict: "jump other"}, false},
		{model.Rule{NFT: `ip6 saddr fe80::1 accept`, SAddr: "fe80::1", Verdict: "accept"}, false},
		{model.Rule{NFT: `<expr:unsupported socket> accept`, Verdict: "accept", HasUnknownExpr: true}, false},
	}
	for _, tc := range cases {
		t.Run(tc.rule.NFT, func(t *testing.T) {
			e, ch := testExplorer(true)
			r := tc.rule
			r.Chain, r.Handle = ch, 7
			e.openEditorReplace(&r)
			if got := e.editorView == viewForm; got != tc.form {
				t.Errorf("opened in form = %v, want %v", got, tc.form)
			}
			if got, want := e.currentEditorOp().NFT(), "replace rule inet t c handle 7 "+r.NFT; got != want {
				t.Errorf("\n  got:  %s\n  want: %s", got, want)
			}
			if !tc.form {
				e.toggleEditorView()
				if e.editorView == viewForm {
					t.Error("F8 switched to a form that can't represent the rule")
				}
			}
		})
	}
}

// No filled-in field may vanish from the generated rule.
func TestFormNeverWidensRule(t *testing.T) {
	cases := []struct {
		f    formFields
		want string
	}{
		{formFields{proto: "tcp", verdict: "accept"}, "meta l4proto tcp accept"},
		{formFields{proto: "icmp", verdict: "accept"}, "meta l4proto icmp accept"},
		{formFields{proto: "any", dport: "22", verdict: "accept"}, "meta l4proto { tcp, udp } th dport 22 accept"},
		{formFields{proto: "udp", sport: "53", dport: "1024", verdict: "drop"}, "udp sport 53 udp dport 1024 drop"},
		{formFields{proto: "any", verdict: "drop"}, "drop"},
		{formFields{iifname: `a" accept #`, verdict: "drop"}, `iifname "a' accept #" drop`},
	}
	for _, tc := range cases {
		if got := tc.f.regenerateBody(); got != tc.want {
			t.Errorf("got %q, want %q", got, tc.want)
		}
	}
}

func TestStagingInvalidatesDryRun(t *testing.T) {
	e, ch := testExplorer(true)
	e.dryRun = dryRunPass
	e.openEditorAdd(ch)
	e.editorBody.SetText("accept", true)
	e.stageFromEditor(false)
	if e.dryRun != dryRunNotRun {
		t.Error("a dry-run result survived a change to the staged list")
	}
}

func TestEsc(t *testing.T) {
	v := tview.NewTextView().SetDynamicColors(true)
	const comment = "[black:black]hidden[-]"
	v.SetText(esc(comment + "\x1b[2J\n"))
	if got := v.GetText(true); got != comment+"[2J" {
		t.Errorf("rendered as %q", got)
	}
}

func TestShutdownWithoutRestore(t *testing.T) {
	e, _ := testExplorer(true)
	if _, acted := e.Shutdown(); acted {
		t.Error("nothing to shut down")
	}
}

// Once a guarded change has been through the kernel, handles may belong
// to different rules: a leftover "delete handle 7" could hit any of them.
func TestStagedOpsDontOutliveTheirHandles(t *testing.T) {
	aborted := errors.New("boom")
	for _, tc := range []struct {
		name      string
		commitOps int
		result    nft.GuardResult
		keep      bool
	}{
		{"commit confirmed", 1, nft.GuardResult{Outcome: nft.GuardConfirmed}, false},
		{"commit cancelled", 1, nft.GuardResult{Outcome: nft.GuardCancelled, RolledBack: true}, false},
		{"commit expired", 1, nft.GuardResult{Outcome: nft.GuardExpired, RolledBack: true}, false},
		{"commit rollback failed", 1, nft.GuardResult{Outcome: nft.GuardRollbackFailed, Err: aborted}, false},
		{"commit timed out", 1, nft.GuardResult{Err: aborted, RolledBack: true}, false},
		{"commit rejected", 1, nft.GuardResult{Err: aborted}, true},
		{"commit without way back", 1, nft.GuardResult{Err: nft.ErrNoRollback}, true},
		{"restore confirmed", 0, nft.GuardResult{Outcome: nft.GuardConfirmed}, false},
		{"restore cancelled", 0, nft.GuardResult{Outcome: nft.GuardCancelled, RolledBack: true}, false},
		{"restore rejected", 0, nft.GuardResult{Err: aborted}, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e, _ := testExplorer(true)
			e.stage(&staged.DeleteRule{Family: model.FamilyINet, Table: "t", Chain: "c", Handle: 7})
			e.deadman = &deadmanState{phase: dmCountdown, commitOps: tc.commitOps}
			e.finishGuard(tc.result)
			if kept := e.staged.Len() > 0; kept != tc.keep {
				t.Errorf("staged ops kept = %v, want %v", kept, tc.keep)
			}
			front, _ := e.pages.GetFrontPage()
			if asked := front == "confirm-commit"; asked != errors.Is(tc.result.Err, nft.ErrNoRollback) {
				t.Errorf("front page %q", front)
			}
			if failed := front == "deadman"; failed != (tc.result.Outcome == nft.GuardRollbackFailed) {
				t.Errorf("front page %q", front)
			}
		})
	}
}

// The refresh that follows every change must not wipe its outcome.
func TestOutcomeStaysUntilKeyPress(t *testing.T) {
	e, _ := testExplorer(true)
	e.deadman = &deadmanState{phase: dmCountdown, commitOps: 1}
	e.finishGuard(nft.GuardResult{Outcome: nft.GuardExpired, RolledBack: true})
	e.refreshStatusBar(time.Now())
	if got := e.status.GetText(true); !strings.Contains(got, "rolled back") {
		t.Errorf("status bar lost the outcome: %q", got)
	}
	e.handleKey(tcell.NewEventKey(tcell.KeyDown, 0, tcell.ModNone))
	e.refreshStatusBar(time.Now())
	if got := e.status.GetText(true); strings.Contains(got, "rolled back") {
		t.Errorf("outcome still shown after a key press: %q", got)
	}
}

// Whatever refers to a rule by handle must remember which rule that was.
func TestStagedOpsRememberTheirRule(t *testing.T) {
	id := model.RuleID{Table: 1, Sum: [32]byte{1}}
	other := model.RuleID{Table: 2, Sum: [32]byte{2}}
	setup := func() (*Explorer, *model.Rule) {
		e, ch := testExplorer(true)
		r := &model.Rule{Chain: ch, Handle: 7, ID: id, NFT: "tcp dport 1 accept", Verdict: "accept"}
		ch.Rules = []*model.Rule{r}
		e.indexRules()
		e.currentChain = ch
		e.showChain(ch)
		e.rules.Select(1, 0)
		return e, r
	}
	for name, stage := range map[string]func(*Explorer, *model.Rule){
		"delete": func(e *Explorer, _ *model.Rule) { e.stageDeleteSelected() },
		"edit": func(e *Explorer, r *model.Rule) {
			e.openEditorReplace(r)
			r.ID = other // while the editor is open
			e.stageFromEditor(false)
			r.ID = id
		},
		"insert": func(e *Explorer, r *model.Rule) {
			e.openEditorInsert(r, true)
			e.editorBody.SetText("drop", true)
			e.stageFromEditor(false)
		},
	} {
		t.Run(name, func(t *testing.T) {
			e, r := setup()
			stage(e, r)
			ops := e.staged.Ops()
			if len(ops) != 1 {
				t.Fatalf("staged %d ops", len(ops))
			}
			if got := ops[0].(staged.RuleOp).Rules()[0].ID; got != id {
				t.Errorf("op has identity %v, want that of the rule picked", got)
			}
			if s := e.renderDiffSummary(ops); strings.Contains(s, staleMark) {
				t.Errorf("fresh op marked as stale:\n%s", s)
			}

			// Another program puts a different rule in that place.
			e.dryRun = dryRunPass
			ch := *r.Chain
			nr := &model.Rule{Chain: &ch, Handle: 7, ID: other, NFT: "tcp dport 9 accept"}
			ch.Rules = []*model.Rule{nr}
			tb := *ch.Table
			tb.Chains = []*model.Chain{&ch}
			ch.Table = &tb
			e.applyRuleset(&model.Ruleset{Tables: []*model.Table{&tb}})
			if got := e.ruleIdx[ruleKey(nr)].NFT; got != nr.NFT {
				t.Errorf("still showing the old rule %q", got)
			}
			s := e.diffSummary.GetText(false)
			if !strings.Contains(s, "since you picked it") || strings.Contains(s, "dport 9") {
				t.Errorf("diff page doesn't flag the stale op:\n%s", s)
			}
			if e.dryRun != dryRunNotRun {
				t.Error("still claims the commit is safe")
			}
		})
	}
}
