//go:build integration

package nft

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/dobrevit/nft-tui/internal/model"
	"github.com/dobrevit/nft-tui/internal/staged"
)

const objectRules = `flush ruleset
table inet m {
	set s { type ipv4_addr; elements = { 192.0.2.1 }; }
	map v { type inet_service : verdict; elements = { 22 : accept }; }
	chain in { type filter hook input priority 0; policy accept; tcp dport 1 counter accept; }
	chain sub { tcp dport 2 accept; tcp dport 3 drop; }
}
`

func liveDigest(t *testing.T, chain string) [32]byte {
	t.Helper()
	rules, err := dumpRules()
	if err != nil {
		t.Fatal(err)
	}
	sums := map[uint64][32]byte{}
	for key, r := range rules {
		if key.table == "m" && (chain == "" || r.chain == chain) {
			sums[key.handle] = r.id.Sum
		}
	}
	return model.RulesDigest(sums)
}

func TestIntegration_ObjectOps(t *testing.T) {
	m := staged.TableRef{Family: model.FamilyINet, Table: "m"}
	chain := func(name string) staged.ChainRef {
		return staged.ChainRef{Family: model.FamilyINet, Table: "m", Chain: name}
	}
	set := func(name string) staged.SetRef {
		return staged.SetRef{Family: model.FamilyINet, Table: "m", Set: name}
	}
	for name, tc := range map[string]struct {
		ops        func() []staged.Op
		has, hasNo string // in the ruleset afterwards
	}{
		"create table": {func() []staged.Op {
			return []staged.Op{&staged.CreateTable{TableRef: staged.TableRef{Family: model.FamilyIP, Table: "new"}}}
		}, "table ip new", ""},
		"create table and fill it": {func() []staged.Op {
			return []staged.Op{
				&staged.CreateTable{TableRef: staged.TableRef{Family: model.FamilyIP, Table: "new"}},
				&staged.CreateChain{ChainRef: staged.ChainRef{Family: model.FamilyIP, Table: "new", Chain: "c"}},
			}
		}, "chain c", ""},
		"delete table": {func() []staged.Op {
			return []staged.Op{&staged.DeleteTable{TableRef: m, Seen: liveDigest(t, "")}}
		}, "", "table inet m"},
		"flush table": {func() []staged.Op {
			return []staged.Op{&staged.FlushTable{TableRef: m, Seen: liveDigest(t, "")}}
		}, "chain sub", "dport"},
		"create base chain": {func() []staged.Op {
			return []staged.Op{&staged.CreateChain{ChainRef: chain("x"), Type: "nat", Hook: "postrouting", Priority: "srcnat", Policy: "accept"}}
		}, "type nat hook postrouting priority srcnat; policy accept;", ""},
		"create device chain": {func() []staged.Op {
			return []staged.Op{&staged.CreateChain{ChainRef: chain("x"), Type: "filter", Hook: "ingress", Device: "lo", Priority: "filter + 1", Policy: "accept"}}
		}, `device "lo"`, ""},
		"delete chain": {func() []staged.Op {
			return []staged.Op{&staged.DeleteChain{ChainRef: chain("sub"), Seen: liveDigest(t, "sub")}}
		}, "chain in", "chain sub"},
		"flush chain": {func() []staged.Op {
			return []staged.Op{&staged.FlushChain{ChainRef: chain("sub"), Seen: liveDigest(t, "sub")}}
		}, "tcp dport 1 ", "tcp dport 2"},
		"policy": {func() []staged.Op {
			return []staged.Op{&staged.SetPolicy{ChainRef: chain("in"), Policy: "drop"}}
		}, "policy drop", ""},
		"create set": {func() []staged.Op {
			return []staged.Op{&staged.CreateSet{SetRef: set("x"), KeyType: "ipv4_addr . inet_service", Interval: true, Timeout: true, DefaultTimeout: "1h"}}
		}, "timeout 1h", ""},
		"create map": {func() []staged.Op {
			return []staged.Op{&staged.CreateSet{SetRef: set("x"), KeyType: "mark", DataType: "verdict"}}
		}, "type mark : verdict", ""},
		"delete set": {func() []staged.Op {
			return []staged.Op{&staged.DeleteSet{SetRef: set("s")}}
		}, "map v", "set s"},
		"delete map": {func() []staged.Op {
			return []staged.Op{&staged.DeleteSet{SetRef: set("v"), IsMap: true}}
		}, "set s", "map v"},
		"flush set and map": {func() []staged.Op {
			return []staged.Op{&staged.FlushSet{SetRef: set("s")}, &staged.FlushSet{SetRef: set("v"), IsMap: true}}
		}, "set s", "elements"},
	} {
		t.Run(name, func(t *testing.T) {
			loadRuleset(t, objectRules)
			before := nftList(t, "ruleset")
			ops := tc.ops()
			c := &Committer{AuditDir: t.TempDir()}
			ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
			defer cancel()
			if err := c.DryRun(ctx, ops); err != nil {
				t.Fatal(err)
			}
			// Unconfirmed: everything is as it was.
			g := c.GuardedCommit(ops, c.RollbackPath(), time.Hour)
			wait(t, g.Armed(), "armed")
			after := nftList(t, "ruleset")
			if !strings.Contains(after, tc.has) || tc.hasNo != "" && strings.Contains(after, tc.hasNo) {
				t.Errorf("committed, but the ruleset is:\n%s", after)
			}
			g.Cancel()
			wait(t, g.Done(), "done")
			if r := g.Result(); !r.RolledBack {
				t.Errorf("result %+v", r)
			}
			if got := nftList(t, "ruleset"); got != before {
				t.Errorf("after the rollback:\n%s\nbefore:\n%s", got, before)
			}
		})
	}
}

// Rules added since the operator looked are not deleted along with the rest.
func TestIntegration_StaleContentsAreNeverRemoved(t *testing.T) {
	ref := staged.ChainRef{Family: model.FamilyINet, Table: "m", Chain: "sub"}
	table := staged.TableRef{Family: model.FamilyINet, Table: "m"}
	for name, change := range map[string]string{
		"added":     "add rule inet m sub tcp dport 9 accept",
		"flushed":   "flush chain inet m sub",
		"elsewhere": "add rule inet m in tcp dport 9 accept",
	} {
		t.Run(name, func(t *testing.T) {
			loadRuleset(t, objectRules)
			ops := []staged.Op{
				&staged.DeleteTable{TableRef: table, Seen: liveDigest(t, "")},
				&staged.FlushTable{TableRef: table, Seen: liveDigest(t, "")},
				&staged.DeleteChain{ChainRef: ref, Seen: liveDigest(t, "sub")},
				&staged.FlushChain{ChainRef: ref, Seen: liveDigest(t, "sub")},
			}
			c := &Committer{AuditDir: t.TempDir()}
			ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
			defer cancel()
			for _, op := range ops {
				if err := c.DryRun(ctx, []staged.Op{op}); err != nil {
					t.Fatalf("%s refused before anything changed: %v", op.NFT(), err)
				}
			}
			mustNFT(t, change)
			before := nftHandles(t)
			if name == "elsewhere" {
				// The chain's own rules are the same.
				if err := c.DryRun(ctx, ops[2:3]); err != nil {
					t.Error(err)
				}
				ops = ops[:2]
			}
			for _, op := range ops {
				var stale *StaleContentsError
				if err := c.DryRun(ctx, []staged.Op{op}); !errors.As(err, &stale) {
					t.Errorf("dry-run of %q: %v", op.NFT(), err)
				}
				if _, err := c.Commit(ctx, []staged.Op{op}); err == nil {
					t.Errorf("committed %q", op.NFT())
				}
			}
			if after := nftHandles(t); after != before {
				t.Errorf("ruleset was changed:\n%s", after)
			}
		})
	}
}
