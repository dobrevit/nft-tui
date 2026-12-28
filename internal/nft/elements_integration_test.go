//go:build integration

package nft

import (
	"context"
	"errors"
	"os/exec"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/dobrevit/nft-tui/internal/model"
	"github.com/dobrevit/nft-tui/internal/staged"
)

func liveSet(t *testing.T, name string) *model.Set {
	t.Helper()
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
		for _, s := range tb.Sets {
			if s.Name == name {
				return s
			}
		}
	}
	t.Fatalf("no set %q", name)
	return nil
}

var expiry = regexp.MustCompile(` expires \S+`)

func nftSet(t *testing.T, s *model.Set) string {
	t.Helper()
	kind := "set"
	if s.IsMap {
		kind = "map"
	}
	out, err := exec.Command("nft", "list", kind, "inet", "t", s.Name).CombinedOutput()
	if err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	// Concatenated ranges are listed in the order they were added.
	words := strings.FieldsFunc(expiry.ReplaceAllString(string(out), ""), func(r rune) bool {
		return strings.ContainsRune(",\n{}", r)
	})
	for i, w := range words {
		words[i] = strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(w), "elements ="))
	}
	slices.Sort(words)
	return strings.Join(words, "\n")
}

// What we show for an element must mean that element to nft: deleting
// all of them by it must leave the set empty, and adding them back must
// restore it.
func TestIntegration_ElementTextRoundTrip(t *testing.T) {
	cases := map[string]string{
		"addresses":                   `set s { type ipv4_addr; elements = { 10.0.0.9, 10.0.0.1, 10.0.0.2 comment "x y" }; }`,
		"v6":                          `set s { type ipv6_addr; flags interval; elements = { fe80::/10, ::1, 2001:db8::1-2001:db8::9 }; }`,
		"intervals":                   `set s { type ipv4_addr; flags interval; elements = { 10.0.0.0/8, 192.168.1.5-192.168.1.9, 192.168.1.10, 224.0.0.0/3 }; }`,
		"everything":                  `set s { type ipv4_addr; flags interval; elements = { 0.0.0.0/0 }; }`,
		"auto-merge":                  `set s { type ipv4_addr; flags interval; auto-merge; elements = { 10.0.0.0/24, 10.0.1.0/24, 10.0.2.1 }; }`,
		"timeouts":                    `set s { type ipv4_addr; flags timeout; timeout 1h; elements = { 1.1.1.1 timeout 26h5m comment "a", 2.2.2.2 }; }`,
		"concat":                      `set s { type ipv4_addr . inet_service; elements = { 10.0.0.1 . 22, 10.0.0.1 . 80 }; }`,
		"concat intervals":            `set s { type ipv4_addr . inet_service; flags interval; elements = { 10.0.0.0/24 . 22-25, 1.2.3.4 . 80, 1.1.1.1-1.1.1.6 . 0-65535 }; }`,
		"concat host order":           `set s { type mark . ipv4_addr; elements = { 0x10 . 1.2.3.4 }; }`,
		"concat host order intervals": `set s { type mark . ipv4_addr; flags interval; elements = { 0x10-0x20 . 1.2.3.0/24 }; }`,
		"concat of small fields":      `set s { typeof ct state . meta l4proto . ether saddr; elements = { new . tcp . 00:11:22:33:44:55 }; }`,
		"interfaces":                  `set s { type ifname; elements = { "eth0", "lo" }; }`,
		"concat wildcards":            `set s { type ifname . ipv4_addr; flags interval; elements = { "veth*" . 1.2.3.4, "eth0" . 0.0.0.0/0 }; }`,
		"ports":                       `set s { type inet_service; flags interval; elements = { 60000-65535, 0-10, 22 }; }`,
		"counters":                    `set s { type inet_service; counter; elements = { 22, 80 }; }`,
		"constant":                    `set s { type inet_service; flags constant; elements = { 22, 80 }; }`,
		"marks":                       `set s { type mark; elements = { 0x10, 0xff00 }; }`,
		"users":                       `set s { type uid; elements = { 1000, 0 }; }`,
		"macs":                        `set s { type ether_addr; elements = { 00:11:22:33:44:55 }; }`,
		"icmp":                        `set s { type icmp_type; elements = { echo-request, 13 }; }`,
		"protocols":                   `set s { type inet_proto; elements = { tcp, 132, 200 }; }`,
		"verdict map":                 `map s { type inet_service : verdict; elements = { 22 : accept, 23 : jump a, 24 comment "hi" : drop }; }`,
		"interval map":                `map s { type ipv4_addr : verdict; flags interval; elements = { 10.0.0.0/8 : accept, 11.0.0.1-11.0.0.3 comment "k" : goto a }; }`,
		"data map":                    `map s { type inet_service : ipv4_addr; flags timeout; elements = { 80 timeout 1h comment "c" : 10.0.0.9 }; }`,
		"concat map":                  `map s { type inet_service : ipv4_addr . inet_service; elements = { 80 : 10.0.0.9 . 8080 }; }`,
		"mark map":                    `map s { type ipv4_addr : mark; elements = { 10.0.0.9 : 0x10 }; }`,
	}
	for name, def := range cases {
		t.Run(name, func(t *testing.T) {
			loadRuleset(t, "table inet t { chain a { }\n"+def+"\n}")
			s := liveSet(t, "s")
			before := nftSet(t, s)
			mustNFT(t, "flush "+def[:3]+" inet t s")
			empty := nftSet(t, s)
			loadRuleset(t, "table inet t { chain a { }\n"+def+"\n}")
			ref := staged.SetRef{Family: model.FamilyINet, Table: "t", Set: "s"}
			var del []staged.Op
			add := &staged.AddElements{SetRef: ref}
			for i := range s.Elements {
				el := &s.Elements[i]
				if HasPlaceholder(el.Key + el.Value) {
					t.Errorf("can't spell %q : %q", el.Key, el.Value)
				}
				del = append(del, &staged.DeleteElement{SetRef: ref, Key: el.Key, Value: el.Value})
				add.Elements = append(add.Elements, el.NFT())
			}
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			c := &Committer{}
			if _, err := c.Commit(ctx, del); err != nil {
				t.Fatalf("delete: %v\nfrom\n%s", err, before)
			}
			if left := nftSet(t, s); left != empty {
				t.Errorf("left over:\n%s", left)
			}
			if _, err := c.Commit(ctx, []staged.Op{add}); err != nil {
				t.Fatalf("add: %v", err)
			}
			if after := nftSet(t, s); after != before {
				t.Errorf("before:\n%s\nafter %s:\n%s", before, add.NFT(), after)
			}
		})
	}
}

// The kernel deletes a map entry by its key, whatever it maps to.
func TestIntegration_StaleMapEntryIsNeverTouched(t *testing.T) {
	const m = `table inet t { chain a { }; map s { type inet_service : verdict; elements = { 22 : accept, 23 : drop }; }; }`
	ref := staged.SetRef{Family: model.FamilyINet, Table: "t", Set: "s"}
	op := &staged.DeleteElement{SetRef: ref, Key: "22", Value: "accept"}
	repl := &staged.ReplaceElement{SetRef: ref, Key: "22", Value: "accept", New: "22 : jump a"}
	ctx := t.Context()
	c := &Committer{}
	for name, change := range map[string]string{
		"value changed": "delete element inet t s { 22 }; add element inet t s { 22 : drop }",
		"entry gone":    "delete element inet t s { 22 }",
		"map gone":      "delete map inet t s",
	} {
		t.Run(name, func(t *testing.T) {
			loadRuleset(t, m)
			mustNFT(t, change)
			before := nftHandles(t)
			for _, op := range []staged.Op{op, repl} {
				if err := checkRules([]staged.Op{op}); !errors.As(err, new(*StaleElementError)) {
					t.Errorf("%s: %v", op.Describe(), err)
				}
				if _, err := c.Commit(ctx, []staged.Op{op}); err == nil {
					t.Errorf("committed %s", op.Describe())
				}
			}
			if after := nftHandles(t); after != before {
				t.Errorf("changed:\n%s", after)
			}
		})
	}
	loadRuleset(t, m)
	if _, err := c.Commit(ctx, []staged.Op{repl}); err != nil {
		t.Fatal(err)
	}
	if s := liveSet(t, "s"); s.Elements[0].NFT() != "22 : jump a" || len(s.Elements) != 2 {
		t.Errorf("after replace: %+v", s.Elements)
	}
}

// A commit that only touches a set must be undone by its rollback.
func TestIntegration_ElementRollback(t *testing.T) {
	loadRuleset(t, `table inet t { set s { type ipv4_addr; elements = { 1.1.1.1, 2.2.2.2 }; }; chain c { ip saddr @s drop; }; }
table ip other { }`)
	ref := staged.SetRef{Family: model.FamilyINet, Table: "t", Set: "s"}
	c := &Committer{AuditDir: t.TempDir()}
	g := c.GuardedCommit([]staged.Op{
		&staged.ReplaceElement{SetRef: ref, Key: "1.1.1.1", New: "3.3.3.3"},
		&staged.DeleteElement{SetRef: ref, Key: "2.2.2.2"},
	}, c.RollbackPath(), 2*time.Second)
	wait(t, g.Armed(), "armed")
	if s := liveSet(t, "s"); len(s.Elements) != 1 || s.Elements[0].Key != "3.3.3.3" {
		t.Errorf("after commit: %+v", s.Elements)
	}
	wait(t, g.Done(), "done")
	if r := g.Result(); r.Outcome != GuardExpired {
		t.Fatalf("%+v", r)
	}
	if s := liveSet(t, "s"); len(s.Elements) != 2 || s.Elements[0].Key != "1.1.1.1" {
		t.Errorf("after rollback: %+v", s.Elements)
	}
}
