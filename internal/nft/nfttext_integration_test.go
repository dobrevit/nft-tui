//go:build integration

package nft

import (
	"fmt"
	"os/exec"
	"strings"
	"testing"

	"github.com/google/nftables"
	"github.com/google/nftables/expr"
	"github.com/google/nftables/userdata"
	"golang.org/x/sys/unix"

	"github.com/dobrevit/nft-tui/internal/model"
)

// The kernel reuses the names of anonymous sets, so after two replaces in
// place a rule can look the same but match other ports.
func TestIntegration_RuleIDSeesAnonymousSets(t *testing.T) {
	loadRuleset(t, `table inet t { chain c { tcp dport { 22, 80 } accept; }; }`)
	h := extractHandle(nftHandles(t), "tcp dport")
	first := liveID(t, model.FamilyINet, "t", h)
	for _, ports := range []string{"1, 2", "3, 4", "5, 6"} {
		mustNFT(t, fmt.Sprintf("replace rule inet t c handle %d tcp dport { %s } accept", h, ports))
		if liveID(t, model.FamilyINet, "t", h) == first {
			t.Fatalf("{ %s } has the identity of { 22, 80 }", ports)
		}
	}
}

func TestIntegration_EditKeepsCounters(t *testing.T) {
	loadRuleset(t, `table inet t { chain c { tcp dport 22 counter packets 7 bytes 420 accept; }; }`)
	conn, err := NewConn()
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close() }()
	rs, err := conn.ListRuleset()
	if err != nil {
		t.Fatal(err)
	}
	if got, want := findRule(t, rs, "c").NFT, "tcp dport 22 counter packets 7 bytes 420 accept"; got != want {
		t.Errorf("got %q, want %q", got, want)
	}
}

// Rules made to be misread, by a program that talks to the kernel itself.
// None may be shown as anything it isn't, or affect how others are shown.
func TestIntegration_HostileRules(t *testing.T) {
	ifname := func(s string) []expr.Any {
		data := make([]byte, 16)
		copy(data, s)
		return []expr.Any{
			&expr.Meta{Key: expr.MetaKeyIIFNAME, Register: 1},
			&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: data},
			&expr.Verdict{Kind: expr.VerdictDrop},
		}
	}
	log := func(s string) []expr.Any {
		return []expr.Any{
			&expr.Log{Key: 1 << unix.NFTA_LOG_PREFIX, Data: []byte(s)},
			&expr.Verdict{Kind: expr.VerdictDrop},
		}
	}
	drop := []expr.Any{&expr.Verdict{Kind: expr.VerdictDrop}}
	cases := []struct {
		name    string
		exprs   []expr.Any
		comment string
		bad     string // must not appear
	}{
		{"quotes in a name", ifname(`a" accept "b`), "", `"a" accept`},
		{"quotes in a prefix", log(`a" accept comment "b`), "", `"a" accept`},
		{"line break in a prefix", log("a\n\t\taccept log prefix \"b"), "", `prefix "b"`},
		{"forged rule in a comment", drop, "a\"\n\t\taccept # handle 2\n\t\taccept comment \"b", `drop accept`},
		{"forged block in a comment", drop, "a\"\n\t}\n\tset x {\n\t\taccept comment \"b", `drop accept`},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			loadRuleset(t, `table inet t { chain c { fib saddr . iif oif missing drop; }; chain evil { }; }`)
			c, err := nftables.New()
			if err != nil {
				t.Fatal(err)
			}
			tb := &nftables.Table{Family: nftables.TableFamilyINet, Name: "t"}
			r := &nftables.Rule{Table: tb, Chain: &nftables.Chain{Table: tb, Name: "evil"}, Exprs: tc.exprs}
			if tc.comment != "" {
				r.UserData = userdata.AppendString(nil, userdata.TypeComment, tc.comment)
			}
			c.AddRule(r)
			if err := c.Flush(); err != nil {
				t.Fatal(err)
			}
			out, _ := exec.Command("nft", "-a", "-s", "-t", "list", "table", "inet", "t").Output()

			conn, err := NewConn()
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = conn.Close() }()
			rs, err := conn.ListRuleset()
			if err != nil {
				t.Fatal(err)
			}
			evil, victim := findRule(t, rs, "evil"), findRule(t, rs, "c")
			if strings.Contains(evil.NFT, tc.bad) || !strings.Contains(evil.NFT, "drop") || strings.ContainsAny(evil.NFT, "\n\t") {
				t.Errorf("shown as %q\nnft says:\n%s", evil.NFT, out)
			}
			if !strings.HasPrefix(victim.NFT, "fib ") && !victim.HasUnknownExpr || !strings.HasSuffix(victim.NFT, "drop") {
				t.Errorf("other rule shown as %q\nnft says:\n%s", victim.NFT, out)
			}
		})
	}
}
