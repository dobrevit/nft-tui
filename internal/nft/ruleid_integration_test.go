//go:build integration

package nft

import (
	"context"
	"errors"
	"net"
	"os/exec"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/dobrevit/nft-tui/internal/model"
	"github.com/dobrevit/nft-tui/internal/staged"
)

func liveID(t *testing.T, family model.Family, table string, handle uint64) model.RuleID {
	t.Helper()
	live, err := dumpRules()
	if err != nil {
		t.Fatal(err)
	}
	r, ok := live[ruleKey{family, table, handle}]
	if !ok || r.id.Table == 0 {
		t.Fatalf("rule %d not identified: %+v", handle, r)
	}
	return r.id
}

func loadRuleset(t *testing.T, script string) {
	t.Helper()
	cmd := exec.Command("nft", "-f", "-")
	cmd.Stdin = strings.NewReader("flush ruleset\n" + script)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
}

const (
	rulesA = "table inet m {\n chain c {\n  tcp dport 1 accept\n  tcp dport 2 accept\n }\n}\n"
	rulesB = "table inet m {\n chain c {\n  tcp dport 9 accept\n  tcp dport 2 accept\n }\n}\n"
)

func TestIntegration_RuleIDIgnoresTraffic(t *testing.T) {
	if out, err := exec.Command("ip", "link", "set", "lo", "up").CombinedOutput(); err != nil {
		t.Skipf("can't bring up lo: %v %s", err, out)
	}
	loadRuleset(t, `table inet m {
 chain c {
  type filter hook output priority 0;
  udp dport 9 counter quota over 100 mbytes limit rate 5/second comment "x"
 }
}`)
	h := extractHandle(nftHandles(t), "udp dport 9")
	before := liveID(t, model.FamilyINet, "m", h)

	conn, err := net.Dial("udp", "127.0.0.1:9")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close() }()
	for range 20 {
		_, _ = conn.Write(make([]byte, 500)) // refused; the packet still counts
	}
	mustNFT(t, "add rule inet m c accept") // nor does a neighbour matter
	if strings.Contains(nftHandles(t), "packets 0 ") {
		t.Fatal("no traffic hit the rule; the test proves nothing")
	}
	if after := liveID(t, model.FamilyINet, "m", h); after != before {
		t.Error("traffic changed the rule's identity")
	}
}

func nftHandles(t *testing.T) string {
	t.Helper()
	out, err := exec.Command("nft", "-a", "list", "ruleset").CombinedOutput()
	if err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	return string(out)
}

// Every way a handle can come to mean another rule must stop dry-run and
// commit, for every op that uses one.
func TestIntegration_StaleRuleIsNeverTouched(t *testing.T) {
	changes := map[string]func(t *testing.T, h uint64){
		"reloaded with other rules": func(t *testing.T, _ uint64) { loadRuleset(t, rulesB) },
		"replaced in place": func(t *testing.T, h uint64) {
			mustNFT(t, "replace rule inet m c handle "+strconv.FormatUint(h, 10)+" tcp dport 9 accept")
		},
		"commented": func(t *testing.T, h uint64) {
			mustNFT(t, "replace rule inet m c handle "+strconv.FormatUint(h, 10)+` tcp dport 1 accept comment "keep"`)
		},
		"deleted": func(t *testing.T, h uint64) { mustNFT(t, "delete rule inet m c handle "+strconv.FormatUint(h, 10)) },
	}
	for name, change := range changes {
		t.Run(name, func(t *testing.T) {
			loadRuleset(t, rulesA)
			h := extractHandle(nftHandles(t), "dport 1 ")
			id := liveID(t, model.FamilyINet, "m", h)
			ops := []staged.Op{
				&staged.DeleteRule{Family: model.FamilyINet, Table: "m", Chain: "c", Handle: h, RuleID: id},
				&staged.ReplaceRule{Family: model.FamilyINet, Table: "m", Chain: "c", Handle: h, RuleID: id, Body: "drop"},
				&staged.InsertRule{Family: model.FamilyINet, Table: "m", Chain: "c", Position: h, RuleID: id, Body: "drop"},
			}
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			c := &Committer{AuditDir: t.TempDir()}
			if err := c.DryRun(ctx, ops[2:]); err != nil {
				t.Fatalf("refused before anything changed: %v", err)
			}

			change(t, h)
			before := nftHandles(t)
			if name != "deleted" && !strings.Contains(before, "accept # handle "+strconv.FormatUint(h, 10)+"\n") && !strings.Contains(before, `"keep" # handle `+strconv.FormatUint(h, 10)+"\n") {
				t.Fatalf("handle %d is gone, so this proves nothing:\n%s", h, before)
			}
			for _, op := range ops {
				var stale *StaleRuleError
				if err := c.DryRun(ctx, []staged.Op{op}); !errors.As(err, &stale) {
					t.Errorf("dry-run of %q: %v", op.NFT(), err)
				}
				if _, err := c.Commit(ctx, []staged.Op{op}); err == nil {
					t.Errorf("committed %q", op.NFT())
				}
			}
			g := c.GuardedCommit(ops[:1], c.RollbackPath(), time.Hour)
			wait(t, g.Done(), "done")
			if r := g.Result(); r.Outcome != GuardAborted || r.RolledBack {
				t.Errorf("guarded commit: %+v", r)
			}
			if after := nftHandles(t); after != before {
				t.Errorf("ruleset was changed:\n%s", after)
			}
		})
	}
}
