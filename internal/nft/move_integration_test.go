//go:build integration

package nft

import (
	"context"
	"errors"
	"os/exec"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/dobrevit/nft-tui/internal/model"
	"github.com/dobrevit/nft-tui/internal/staged"
)

const moveRules = `flush ruleset
table inet m {
	set s { type ipv4_addr; }
	chain c {
		tcp dport 1 counter packets 7 bytes 70 accept comment "one; two"
		tcp dport 2 accept
		tcp dport { 3, 33 } accept
		tcp dport 4 ip saddr @s accept
		tcp dport 5 accept
	}
}
`

func chainRules(t *testing.T) []string {
	t.Helper()
	var out []string
	for _, line := range strings.Split(nftList(t, "chain", "inet", "m", "c"), "\n") {
		if strings.HasPrefix(line, "\t\t") {
			out = append(out, strings.TrimSpace(line))
		}
	}
	return out
}

func TestIntegration_MoveRules(t *testing.T) {
	const (
		one   = `tcp dport 1 counter packets 7 bytes 70 accept comment "one; two"`
		two   = "tcp dport 2 accept"
		three = "tcp dport { 3, 33 } accept"
		four  = "tcp dport 4 ip saddr @s accept"
		five  = "tcp dport 5 accept"
	)
	ref := staged.ChainRef{Family: model.FamilyINet, Table: "m", Chain: "c"}
	type pick = func(port string) staged.PickedRule
	bodies := map[string]string{"1": one, "2": two, "3": three, "4": four, "5": five}
	move := func(p pick, port, to string, after bool) staged.Move {
		body, comment, _ := strings.Cut(bodies[port], ` comment "`)
		return staged.Move{Rule: p(port), Body: body, Comment: strings.TrimSuffix(comment, `"`), To: p(to), After: after}
	}
	del := func(p pick, port string) staged.Op {
		r := p(port)
		return &staged.DeleteRule{Family: ref.Family, Table: ref.Table, Chain: ref.Chain, Handle: r.Handle, RuleID: r.ID}
	}
	for name, tc := range map[string]struct {
		ops  func(p pick) []staged.Op
		want []string
	}{
		"down": {func(p pick) []staged.Op {
			return []staged.Op{&staged.MoveRules{ChainRef: ref, Moves: []staged.Move{move(p, "1", "3", true)}}}
		}, []string{two, three, one, four, five}},
		"to the start": {func(p pick) []staged.Op {
			return []staged.Op{&staged.MoveRules{ChainRef: ref, Moves: []staged.Move{move(p, "4", "1", false), move(p, "3", "1", false)}}}
		}, []string{four, three, one, two, five}},
		"several after one": {func(p pick) []staged.Op {
			return []staged.Op{&staged.MoveRules{ChainRef: ref, Moves: []staged.Move{move(p, "2", "5", true), move(p, "1", "5", true)}}}
		}, []string{three, four, five, one, two}},
		"next to a rule deleted before": {func(p pick) []staged.Op {
			return []staged.Op{del(p, "3"), &staged.MoveRules{ChainRef: ref, Moves: []staged.Move{move(p, "1", "3", true)}}}
		}, []string{two, one, four, five}},
		"next to a rule deleted after": {func(p pick) []staged.Op {
			return []staged.Op{&staged.MoveRules{ChainRef: ref, Moves: []staged.Move{move(p, "1", "3", false)}}, del(p, "3")}
		}, []string{two, one, four, five}},
		"next to a rule replaced before": {func(p pick) []staged.Op {
			r := p("3")
			return []staged.Op{
				&staged.ReplaceRule{Family: ref.Family, Table: ref.Table, Chain: ref.Chain, Handle: r.Handle, RuleID: r.ID, Body: "drop"},
				&staged.MoveRules{ChainRef: ref, Moves: []staged.Move{move(p, "1", "3", true), move(p, "5", "3", false)}},
			}
		}, []string{two, five, "drop", one, four}},
	} {
		t.Run(name, func(t *testing.T) {
			loadRuleset(t, moveRules)
			before := nftList(t, "ruleset")
			handles := nftHandles(t)
			ops := tc.ops(func(port string) staged.PickedRule {
				needle := "dport " + port + " "
				if port == "3" {
					needle = "dport { 3"
				}
				h := extractHandle(handles, needle)
				return staged.PickedRule{Handle: h, ID: liveID(t, model.FamilyINet, "m", h)}
			})
			c := &Committer{AuditDir: t.TempDir()}
			ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
			defer cancel()
			if err := c.DryRun(ctx, ops); err != nil {
				t.Fatal(err)
			}
			g := c.GuardedCommit(ops, c.RollbackPath(), time.Hour)
			wait(t, g.Armed(), "armed")
			if got := chainRules(t); !slices.Equal(got, tc.want) {
				t.Errorf("got\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(tc.want, "\n"))
			}
			g.Cancel()
			wait(t, g.Done(), "done")
			if got := nftList(t, "ruleset"); got != before {
				t.Errorf("after the rollback:\n%s", got)
			}
		})
	}
}

// Neither the rule that moves nor the one it goes next to may be another
// one by now.
func TestIntegration_StaleMove(t *testing.T) {
	for _, stale := range []string{"1", "2"} {
		loadRuleset(t, moveRules)
		pick := func(port string) staged.PickedRule {
			h := extractHandle(nftHandles(t), "dport "+port+" ")
			return staged.PickedRule{Handle: h, ID: liveID(t, model.FamilyINet, "m", h)}
		}
		one, two := pick("1"), pick("2")
		ops := []staged.Op{&staged.MoveRules{
			ChainRef: staged.ChainRef{Family: model.FamilyINet, Table: "m", Chain: "c"},
			Moves:    []staged.Move{{Rule: one, Body: "accept", To: two, After: true}},
		}}
		c := &Committer{AuditDir: t.TempDir()}
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer cancel()
		if err := c.DryRun(ctx, ops); err != nil {
			t.Fatal(err)
		}
		changed := map[string]uint64{"1": one.Handle, "2": two.Handle}[stale]
		mustNFT(t, "replace rule inet m c handle "+strconv.FormatUint(changed, 10)+" tcp dport 99 accept")
		before := nftHandles(t)
		var refused *StaleRuleError
		if _, err := c.Commit(ctx, ops); !errors.As(err, &refused) || strings.Count(err.Error(), "handle ") != 1 {
			t.Errorf("rule %s changed: %v", stale, err)
		}
		if after := nftHandles(t); after != before {
			t.Errorf("ruleset was changed:\n%s", after)
		}
	}
}

// A disabled rule matches nothing, reads back as disabled, and can be saved.
func TestIntegration_OffMark(t *testing.T) {
	if out, err := exec.Command("ip", "link", "set", "lo", "up").CombinedOutput(); err != nil {
		t.Skipf("no loopback: %s", out)
	}
	loadRuleset(t, "flush ruleset\ntable ip m {\n\tchain c {\n\t\ttype filter hook output priority 0;\n\t\t"+
		model.OffMark+" counter drop\n\t\tcounter accept\n\t}\n}\n")
	if out, err := exec.Command("ping", "-c1", "-W1", "127.0.0.1").CombinedOutput(); err != nil {
		t.Errorf("a disabled rule dropped a packet: %s", out)
	}
	list := nftList(t, "ruleset")
	if !strings.Contains(list, model.OffMark+" counter packets 0 bytes 0 drop") || strings.Count(list, "packets 0 ") != 1 {
		t.Errorf("ruleset:\n%s", list)
	}
	loadRuleset(t, "flush ruleset\n"+list)
	if got := nftList(t, "ruleset"); got != list {
		t.Errorf("reloaded:\n%s", got)
	}
	if err := exec.Command("ip", "link", "add", "nft-tui:off", "type", "dummy").Run(); err == nil {
		t.Error("an interface can have that name")
	}
}
