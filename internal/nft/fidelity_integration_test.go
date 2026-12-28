//go:build integration

package nft

import (
	"context"
	"fmt"
	"os/exec"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/dobrevit/nft-tui/internal/model"
	"github.com/dobrevit/nft-tui/internal/staged"
)

// TestIntegration_RenderFidelity checks the property that makes editing
// safe: replacing a rule with the text we rendered for it either leaves
// the rule exactly as it was, or is refused by nft. The third outcome —
// nft accepts it but the rule now means something else — is how an
// unrelated edit turns `meta l4proto tcp accept` into `accept`.
func TestIntegration_RenderFidelity(t *testing.T) {
	if _, err := exec.LookPath("nft"); err != nil {
		t.Skip("nft binary not on $PATH")
	}

	// exact=true additionally requires that our own renderer can express
	// the rule, so a regression to "everything is a placeholder" doesn't
	// pass. With nft's text that is required of every rule.
	cases := []struct {
		family string
		rule   string
		exact  bool
	}{
		{"inet", `meta l4proto tcp accept`, true},
		{"inet", `meta l4proto udp counter drop`, true},
		{"inet", `meta l4proto != tcp drop`, true},
		{"inet", `counter tcp dport 22 accept`, true},
		{"inet", `tcp dport 22 counter accept`, true},
		{"inet", `meta l4proto tcp counter tcp dport 22 accept`, true},
		{"inet", `ip saddr 10.0.0.1 tcp dport 22 accept`, true},
		{"inet", `ip saddr != 10.0.0.0/8 drop`, true},
		{"inet", `ip saddr 10.0.0.0/12 accept`, true},
		{"inet", `ip saddr & 255.0.0.255 == 10.0.0.1 accept`, false},
		{"inet", `ip saddr 10.0.0.1-10.0.0.9 accept`, true},
		{"inet", `ip saddr > 10.0.0.1 accept`, true},
		{"inet", `ip6 saddr fe80::/10 accept`, true},
		{"inet", `ip6 daddr 2001:db8::1 tcp dport 443 accept`, true},
		{"ip6", `ip6 saddr 2000::/3 accept`, true},
		{"inet", `ip ttl 64 accept`, true},
		{"ip", `ip ttl 64 accept`, true},
		{"ip", `ip protocol icmp accept`, true},
		{"inet", `ip protocol tcp tcp dport 25 accept`, true},
		{"inet", `iifname "eth*" accept`, true},
		{"inet", `iifname != "eth0" drop`, true},
		{"inet", `iif lo accept`, true},
		{"inet", `limit rate 10/second accept`, true},
		{"inet", `limit rate over 10/minute burst 20 packets drop`, true},
		{"inet", `limit rate 10 mbytes/second accept`, true},
		{"inet", `limit rate over 1 kbytes/hour burst 9 kbytes drop`, true},
		{"inet", `quota over 100 mbytes drop`, true},
		{"inet", `quota until 5 mbytes accept`, true},
		{"inet", `meta mark 0x1 accept`, true},
		{"inet", `meta mark & 0xff == 0x1 accept`, true},
		{"inet", `ct mark != 0x5 accept`, true},
		{"inet", `meta skuid 1000 accept`, true},
		{"inet", `meta skuid > 1000 accept`, false},
		{"inet", `meta mark set ct mark`, true},
		{"inet", `ct mark set meta mark`, true},
		{"inet", `meta mark set 0x1`, false},
		{"inet", `meta priority set 0x1`, false},
		{"inet", `icmp type echo-request accept`, true},
		{"inet", `icmpv6 type nd-neighbor-solicit accept`, true},
		{"inet", `tcp dport 1024-2048 accept`, true},
		{"inet", `tcp dport != 1024-2048 accept`, true},
		{"inet", `tcp dport >= 1024 accept`, true},
		{"inet", `tcp sport 1024-65535 tcp dport 22 accept`, true},
		{"inet", `tcp flags syn / syn,ack accept`, true},
		{"inet", `log prefix "x " level info flags all accept`, true},
		{"inet", `log prefix "y" flags tcp sequence,options flags ip options drop`, true},
		{"inet", `log group 2 snaplen 100 queue-threshold 5 accept`, true},
		{"inet", `ct state established,related accept`, true},
		{"inet", `ct state != established drop`, true},
		{"inet", `ct state ! established drop`, false},
		{"inet", `ct state ! established,related drop`, false},
		{"inet", `ct state { new, established } accept`, true},
		{"inet", `ct status dnat accept`, false},
		{"inet", `ct original protocol tcp accept`, false},
		{"inet", `ct direction original accept`, false},
		{"inet", `meta l4proto { tcp, udp } th dport 53 accept`, true},
		{"inet", `tcp dport { 22, 80, 443 } accept`, true},
		{"inet", `tcp dport { 22, 80-90, 1024-65535 } accept`, true},
		{"inet", `tcp dport != { 22, 80 } drop`, true},
		{"inet", `ip saddr { 10.0.0.0/8, 192.168.0.0/16, 1.2.3.4 } accept`, true},
		{"inet", `ip6 saddr { fe80::/10, ::1 } accept`, true},
		{"inet", `iifname { "eth0", "lo" } accept`, true},
		{"inet", `meta mark { 0x1, 0x2 } accept`, true},
		{"inet", `meta mark { 0x1-0x10, 0x20 } accept`, false},
		{"inet", `ip saddr . tcp dport { 10.0.0.1 . 22 } accept`, false},
		{"inet", `ip saddr @named drop`, true},
		{"inet", `tcp dport vmap { 22 : accept, 23 : drop }`, true},
		{"inet", `tcp dport vmap { 1-1023 : jump other, 1024-65535 : drop }`, true},
		{"inet", `iifname vmap { "lo" : accept, "eth0" : jump other }`, true},
		{"inet", `ether saddr 00:11:22:33:44:55 accept`, false},
		{"inet", `reject with icmpx admin-prohibited`, true},
		{"inet", `reject with tcp reset`, true},
		{"inet", `ip saddr 1.2.3.4 reject with icmp host-prohibited`, true},
		{"ip6", `reject with icmpv6 port-unreachable`, true},
		{"inet", `goto other`, true},
		// Expression types google/nftables drops without a trace.
		{"inet", `socket transparent 1 accept`, false},
		{"inet", `last accept`, false},
		{"inet", `tcp dport 80 last counter accept`, false},
		{"inet", `rt ip nexthop 10.0.0.1 accept`, false},
		{"inet", `rt classid 1 accept`, false},
		{"inet", `fib saddr . iif oif missing drop`, false},
		{"inet", `ct count over 10 drop`, false},
		{"inet", `notrack`, false},
		{"inet", `queue num 1`, false},
		{"inet", `tcp option maxseg size set 1360`, false},
		{"inet", `tcp dport 22 accept comment "[red]hi[-] <b>"`, true},
		{"nat", `masquerade`, true},
		{"nat", `masquerade random,persistent`, true},
		{"nat", `ip saddr 10.0.0.0/24 snat to 1.2.3.4`, false},
		{"nat", `tcp dport 80 redirect to :8080`, false},
	}

	counters := regexp.MustCompile(`counter packets \d+ bytes \d+`)
	list := func(table string) string {
		out, err := exec.Command("nft", "list", "chain", "inet", "filter", "c").CombinedOutput()
		if table != "inet" {
			out, err = exec.Command("nft", "list", "chain", strings.Split(table, " ")[0], "filter", "c").CombinedOutput()
		}
		if err != nil {
			t.Fatalf("nft list: %v\n%s", err, out)
		}
		// We spell a state mask as a set. A packet has exactly one
		// conntrack state, so the two match the same packets.
		s := strings.ReplaceAll(string(out), "ct state { established, related }", "ct state established,related")
		return counters.ReplaceAllString(s, "counter")
	}

	conn, err := NewConn()
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close() }()
	builtin, err := NewConn()
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = builtin.Close() }()
	builtin.texts.list = func(model.Family, string) (string, error) { return "", exec.ErrNotFound }
	c := &Committer{}

	for i := range 2 * len(cases) {
		tc, conn, renderer := cases[i/2], conn, "nft"
		if i%2 == 1 {
			conn, renderer = builtin, "builtin"
		} else {
			tc.exact = true
		}
		t.Run(renderer+"/"+tc.family+"/"+tc.rule, func(t *testing.T) {
			fam, chain := tc.family, ""
			if fam == "nat" {
				fam, chain = "ip", "{ type nat hook postrouting priority 0; }"
				if strings.Contains(tc.rule, "redirect") {
					chain = "{ type nat hook prerouting priority 0; }"
				}
			}
			mustNFT(t, "flush ruleset")
			mustNFT(t, fmt.Sprintf("add table %s filter", fam))
			mustNFT(t, fmt.Sprintf("add chain %s filter other", fam))
			mustNFT(t, fmt.Sprintf("add chain %s filter c %s", fam, chain))
			if fam == "inet" {
				mustNFT(t, "add set inet filter named { type ipv4_addr; }")
			}
			add := exec.Command("nft", "add rule "+fam+" filter c "+tc.rule)
			if out, err := add.CombinedOutput(); err != nil {
				t.Skipf("this nft/kernel can't create the rule: %v\n%s", err, out)
			}
			before := list(fam)

			rs, err := conn.ListRuleset()
			if err != nil {
				t.Fatal(err)
			}
			rule := findRule(t, rs, "c")
			if HasPlaceholder(rule.NFT) && !rule.HasUnknownExpr && rule.Comment == "" {
				t.Errorf("placeholder without HasUnknownExpr: %q", rule.NFT)
			}
			if tc.exact && rule.HasUnknownExpr {
				t.Errorf("expected an exact rendering, got %q", rule.NFT)
			}

			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			_, err = c.Commit(ctx, []staged.Op{&staged.ReplaceRule{
				Family: model.Family(fam), Table: "filter", Chain: "c",
				Handle: rule.Handle, RuleID: rule.ID, Body: rule.NFT,
			}})
			if err != nil {
				if tc.exact {
					t.Errorf("nft rejected our rendering %q: %v", rule.NFT, err)
				}
				return
			}
			if after := list(fam); after != before {
				t.Errorf("rule changed meaning\n rendered: %s\n before: %s\n after: %s", rule.NFT, before, after)
			}
		})
	}
}

func findRule(t *testing.T, rs *model.Ruleset, chain string) *model.Rule {
	t.Helper()
	for _, tb := range rs.Tables {
		for _, ch := range tb.Chains {
			if ch.Name == chain && len(ch.Rules) == 1 {
				return ch.Rules[0]
			}
		}
	}
	t.Fatalf("no single rule in chain %q", chain)
	return nil
}
