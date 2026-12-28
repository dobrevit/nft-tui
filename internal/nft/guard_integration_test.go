//go:build integration

package nft

import (
	"errors"
	"io"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"

	"github.com/dobrevit/nft-tui/internal/model"
	"github.com/dobrevit/nft-tui/internal/staged"
)

func nftList(t *testing.T, args ...string) string {
	t.Helper()
	out, err := exec.Command("nft", append([]string{"list"}, args...)...).CombinedOutput()
	if err != nil {
		t.Fatalf("nft list %v: %v\n%s", args, err, out)
	}
	return string(out)
}

func guardedAdd(t *testing.T, body string, window time.Duration) (*Guard, string) {
	t.Helper()
	c := &Committer{AuditDir: t.TempDir()}
	rollback := c.RollbackPath()
	return c.GuardedCommit([]staged.Op{&staged.AddRule{
		Family: model.FamilyINet, Table: "mine", Chain: "input", Body: body,
	}}, rollback, window), rollback
}

func guardBaseline(t *testing.T) string {
	t.Helper()
	mustNFT(t, "flush ruleset")
	mustNFT(t, "add table inet mine")
	mustNFT(t, "add set inet mine banned { type ipv4_addr; flags timeout; elements = { 192.0.2.1 }; }")
	mustNFT(t, "add chain inet mine input { type filter hook input priority 0; policy accept; }")
	mustNFT(t, "add rule inet mine input ip saddr @banned counter packets 7 bytes 420 drop")
	mustNFT(t, "add rule inet mine input tcp dport 22 accept")
	mustNFT(t, "add table ip other")
	return nftList(t, "table", "inet", "mine")
}

func TestIntegration_GuardedCommit(t *testing.T) {
	t.Run("confirmed", func(t *testing.T) {
		guardBaseline(t)
		g, _ := guardedAdd(t, "tcp dport 99 accept", time.Hour)
		wait(t, g.Armed(), "armed")
		g.Confirm()
		wait(t, g.Done(), "done")
		if r := g.Result(); r.Outcome != GuardConfirmed || r.AuditPath == "" || r.RolledBack {
			t.Errorf("result %+v", r)
		}
		if !strings.Contains(nftList(t, "ruleset"), "dport 99") {
			t.Error("confirmed rule is not live")
		}
	})

	t.Run("expires", func(t *testing.T) {
		before := guardBaseline(t)
		g, rollback := guardedAdd(t, "drop", 500*time.Millisecond)
		wait(t, g.Armed(), "armed")
		if nftList(t, "table", "inet", "mine") == before {
			t.Error("the commit was not live during the countdown")
		}
		// Another program changes its own table meanwhile.
		mustNFT(t, "add chain ip other theirs")
		wait(t, g.Done(), "done")
		if r := g.Result(); r.Outcome != GuardExpired || !r.RolledBack {
			t.Errorf("result %+v", r)
		}
		if after := nftList(t, "table", "inet", "mine"); after != before {
			t.Errorf("rollback isn't exact\n--- before\n%s\n--- after\n%s", before, after)
		}
		if !strings.Contains(nftList(t, "ruleset"), "chain theirs") {
			t.Error("rollback undid someone else's change to another table")
		}
		// The file on disk covers everything: `:r` flushes first.
		if body, err := os.ReadFile(rollback); err != nil || !strings.Contains(string(body), "table ip other") {
			t.Errorf("rollback file is not the full ruleset (%v):\n%s", err, body)
		}
	})

	t.Run("smuggled statement", func(t *testing.T) {
		guardBaseline(t)
		before := nftList(t, "ruleset")
		g, _ := guardedAdd(t, "accept; delete table ip other", 200*time.Millisecond)
		wait(t, g.Done(), "done")
		if after := nftList(t, "ruleset"); after != before {
			t.Errorf("not everything was put back: %+v\n%s", g.Result(), after)
		}
	})
}

// firewalld owns its table, which nobody else may recreate. That must
// not get in the way of commits to other tables, nor may we attempt a
// change that includes it.
func TestIntegration_GuardWithOwnedTable(t *testing.T) {
	before := guardBaseline(t)
	owner := exec.Command("nft", "-i")
	owner.Env = append(os.Environ(), "HOME=/dev/null") // no history file
	in, err := owner.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := owner.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = in.Close(); _ = owner.Wait() }()
	if _, err := io.WriteString(in, "add table inet theirs { flags owner; }\n"); err != nil {
		t.Fatal(err)
	}
	for i := 0; !strings.Contains(nftList(t, "tables"), "inet theirs"); i++ {
		if i == 50 {
			t.Skip("this nft/kernel doesn't support table owners")
		}
		time.Sleep(20 * time.Millisecond)
	}

	g, _ := guardedAdd(t, "drop", 200*time.Millisecond)
	wait(t, g.Done(), "done")
	if r := g.Result(); r.Outcome != GuardExpired {
		t.Errorf("commit next to an owned table: %+v", r)
	}
	if after := nftList(t, "table", "inet", "mine"); after != before {
		t.Errorf("not rolled back:\n%s", after)
	}

	// This one could touch anything, so it needs the full rollback.
	g, _ = guardedAdd(t, "drop; add table inet x", time.Hour)
	wait(t, g.Done(), "done")
	if r := g.Result(); r.Outcome != GuardAborted || !errors.Is(r.Err, ErrNoRollback) {
		t.Errorf("result %+v, want ErrNoRollback", r)
	}
	if after := nftList(t, "table", "inet", "mine"); after != before {
		t.Errorf("changed the ruleset without a way back:\n%s", after)
	}
}

func TestIntegration_FlowTables(t *testing.T) {
	mustNFT(t, "flush ruleset")
	mustNFT(t, "add table inet mine")
	mustNFT(t, "add table ip mine")
	mustNFT(t, "add flowtable inet mine ft { hook ingress priority 5; devices = { lo }; }")
	conn, err := NewConn()
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close() }()
	rs, err := conn.ListRuleset()
	if err != nil {
		t.Fatal(err)
	}
	for _, tb := range rs.Tables {
		if tb.Family != model.FamilyINet {
			if len(tb.FlowTables) != 0 {
				t.Errorf("%s %s: got another family's flowtable", tb.Family, tb.Name)
			}
			continue
		}
		if len(tb.FlowTables) != 1 {
			t.Fatalf("got %d flowtables, want 1", len(tb.FlowTables))
		}
		f := tb.FlowTables[0]
		if f.Name != "ft" || f.Hook != "ingress" || f.Priority != 5 || strings.Join(f.Devices, ",") != "lo" {
			t.Errorf("got %+v", f)
		}
	}
}
