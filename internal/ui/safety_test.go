package ui

import (
	"testing"

	"github.com/rivo/tview"

	"github.com/dobrevit/nft-tui/internal/model"
	"github.com/dobrevit/nft-tui/internal/nft"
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
