package check

import (
	"fmt"
	"strings"
	"testing"

	"github.com/dobrevit/nft-tui/internal/model"
)

// ruleset makes a table from lines: "chain name" starts a chain, "base name"
// a base chain, "set name" or "map name k : v, ..." adds one, and anything
// else is a rule.
func ruleset(family model.Family, text string) *model.Ruleset {
	t := &model.Table{Family: family, Name: "t"}
	var ch *model.Chain
	handle := uint64(0)
	lines := strings.Split(strings.TrimSpace(text), "\n")
	for _, line := range lines {
		kind, rest, _ := strings.Cut(strings.TrimSpace(line), " ")
		name, els, _ := strings.Cut(rest, " ")
		switch kind {
		case "set", "map":
			s := &model.Set{Table: t, Name: name, IsMap: kind == "map", ValueIsVerdict: kind == "map"}
			for _, el := range strings.Split(els, ", ") {
				k, v, _ := strings.Cut(el, " : ")
				s.Elements = append(s.Elements, model.SetElement{Key: k, Value: v})
			}
			t.Sets = append(t.Sets, s)
		}
	}
	for _, line := range lines {
		line = strings.TrimSpace(line)
		kind, name, _ := strings.Cut(line, " ")
		switch kind {
		case "chain", "base":
			ch = &model.Chain{Table: t, Name: name, IsBase: kind == "base"}
			t.Chains = append(t.Chains, ch)
		case "set", "map":
		default:
			handle++
			r := &model.Rule{Chain: ch, Handle: handle, NFT: line, ID: model.RuleID{Table: 1}}
			if strings.Contains(line, "counter") {
				r.Counter.Present = true
				_, _ = fmt.Sscanf(line[strings.Index(line, "counter"):], "counter packets %d", &r.Counter.Packets)
			}
			for _, s := range t.Sets {
				if strings.Contains(line+" ", "@"+s.Name+" ") {
					r.Sets = append(r.Sets, s)
				}
			}
			ch.Rules = append(ch.Rules, r)
		}
	}
	return &model.Ruleset{Tables: []*model.Table{t}}
}

func found(rs *model.Ruleset) string {
	var out []string
	for _, f := range Ruleset(rs) {
		what := ""
		switch {
		case f.Rule != nil:
			what = fmt.Sprintf("%d", f.Rule.Handle)
		case f.Chain != nil:
			what = f.Chain.Name
		default:
			what = f.Set.Name
		}
		if f.By != nil {
			what += fmt.Sprintf(" by %d", f.By.Handle)
		}
		out = append(out, f.Kind.String()+" "+what)
	}
	return strings.Join(out, ", ")
}

func TestCovered(t *testing.T) {
	for _, tc := range []struct{ first, second, want string }{
		{"accept", "tcp dport 22 drop", "never runs"},
		{"drop", "drop", "redundant"},
		{"counter packets 5 bytes 6 log prefix \"a b\" group 2 drop", "tcp dport 22 accept", "never runs"},
		{"tcp dport 22 accept", "tcp dport 22 drop", "never runs"},
		{"tcp dport 22 accept", "tcp dport 22 ip saddr 10.0.0.1 accept", "redundant"},
		{"tcp dport 22 ip saddr 10.0.0.1 accept", "tcp dport 22 accept", ""},
		{"tcp dport 22 accept", "udp dport 22 drop", ""},
		{"tcp dport 22 accept", "tcp sport 22 drop", ""},
		{"tcp dport { 22, 80-90 } accept", "tcp dport 85 drop", "never runs"},
		{"tcp dport { 22, 80-90 } accept", "tcp dport { 22, 81-82 } drop", "never runs"},
		{"tcp dport { 22, 80-90 } accept", "tcp dport { 22, 91 } drop", ""},
		{"tcp dport { 22, 80-90 } accept", "tcp dport 85-95 drop", ""},
		{"tcp dport 100-200 accept", "tcp dport 9 drop", ""}, // not in the order of text
		{"tcp dport 9-10 accept", "tcp dport 100 drop", ""},
		{"meta l4proto tcp accept", "tcp dport 22 drop", "never runs"},
		{"meta l4proto { tcp, udp } th dport 53 accept", "udp dport 53 drop", "never runs"},
		{"meta l4proto { tcp, udp } accept", "sctp dport 53 drop", ""},
		{"meta l4proto ipv6-icmp accept", "icmpv6 type echo-request drop", "never runs"},
		{"meta nfproto ipv4 accept", "ip saddr 1.1.1.1 drop", "never runs"},
		{"meta nfproto ipv4 accept", "ip6 saddr ::1 drop", ""},
		{"ip saddr 10.0.0.0/8 drop", "ip saddr 10.1.0.0/16 accept", "never runs"},
		{"ip saddr 10.0.0.0/8 drop", "ip saddr 10.1.2.3-10.1.2.9 accept", "never runs"},
		{"ip saddr 10.1.0.0/16 drop", "ip saddr 10.0.0.0/8 accept", ""},
		{"ip saddr 10.0.0.0/8 drop", "ip daddr 10.1.0.0/16 accept", ""},
		{"ip saddr 10.0.0.1-10.0.0.9 drop", "ip saddr 10.0.0.5 accept", "never runs"},
		{"ip saddr { 10.0.0.0/8, 192.168.0.0/16 } drop", "ip saddr { 192.168.1.1, 10.0.0.1 } accept", "never runs"},
		{"ip6 saddr fe80::/10 drop", "ip6 saddr fe80::1 accept", "never runs"},
		{"ip6 saddr fe80::/10 drop", "ip6 saddr 2001:db8::1 accept", ""},
		{"ip saddr != 10.0.0.0/8 drop", "ip saddr 192.168.1.1 accept", "never runs"},
		{"ip saddr != 10.0.0.0/8 drop", "ip saddr 10.1.1.1 accept", ""},
		{"ip saddr != 10.0.0.0/8 drop", "ip saddr { 10.1.1.1, 192.168.1.1 } accept", ""},
		{"ip saddr != 10.0.0.0/8 drop", "ip saddr != { 10.0.0.0/8, 11.0.0.0/8 } accept", "never runs"},
		{"ip saddr != { 10.0.0.0/8, 11.0.0.0/8 } drop", "ip saddr != 10.0.0.0/8 accept", ""},
		{"ip saddr 10.0.0.0/8 drop", "ip saddr != 10.0.0.0/8 accept", ""},
		{"meta l4proto != tcp drop", "meta l4proto udp accept", ""}, // names may differ for one thing
		{`iifname "eth*" accept`, `iifname "eth0" drop`, "never runs"},
		{`iifname "eth*" accept`, `iifname "eth1*" drop`, "never runs"},
		{`iifname "eth0" accept`, `iifname "eth*" drop`, ""},
		{`iifname "eth0" accept`, `iifname "eth01" drop`, ""},
		{`iifname "eth0" accept`, `oifname "eth0" drop`, ""},
		{`iifname != "lo" drop`, `iifname "eth0" accept`, "never runs"},
		{`iifname "a, b" accept`, `iifname { "a, b", "c" } drop`, ""},
		{"ct state established,related accept", "ct state established tcp dport 1 drop", "never runs"},
		{"ct state { established, related } accept", "ct state related,established accept", "redundant"},
		{"ct state established accept", "ct state established,related drop", ""},
		{"ct state != established | related drop", "ct state new accept", ""},
		{"ct status dnat,snat accept", "ct status dnat drop", ""}, // not analysed
		{"ct status dnat accept", "ct status dnat drop", "never runs"},
		{"tcp flags syn accept", "tcp flags syn drop", "never runs"},
		{"tcp flags & (fin | syn) == syn accept", "tcp flags & (fin | syn) == fin drop", ""},
		{"tcp flags & (fin | syn) == syn accept", "tcp flags & (fin | syn) == syn drop", "never runs"},
		{"tcp dport > 1024 accept", "tcp dport 2000 drop", ""}, // not analysed
		{"tcp dport > 1024 accept", "tcp dport > 1024 drop", "never runs"},
		{"meta mark & 0x000000ff == 0x00000001 accept", "meta mark 0x00000001 drop", ""},
		{"meta mark 0x00000001 accept", "meta mark 0x1 drop", "never runs"},
		{"ip saddr . tcp dport { 1.1.1.1 . 22, 1.1.1.2 . 22 } accept", "ip saddr . tcp dport { 1.1.1.2 . 22 } drop", "never runs"},
		{"ip saddr . tcp dport { 1.1.1.1 . 22 } accept", "ip saddr 1.1.1.1 drop", ""},
		{"ct state != established drop", "ct state != established,related accept", ""},
		{"ct status { dnat, snat } accept", "ct status dnat drop", ""}, // may have other flags, too
		{"tcp flags vmap { syn : accept }", "tcp flags syn drop", ""},
		{"tcp dport 22 accept", "tcp dport 22 <expr:unsupported x> drop", ""},
		{"fib daddr . iif type local accept", "fib daddr . iif type local drop", "never runs"},
		{"fib daddr . iif type local accept", "fib daddr . iif type broadcast drop", ""},
		{"fib saddr . iif oif missing drop", "fib saddr . iif oif missing accept", "never runs"},
		{"ip saddr @s accept", "ip saddr @s drop", "never runs"},
		{"ip saddr @s accept", "ip saddr @s2 drop", ""},
		{"tcp dport 22 return", "tcp dport 22 drop", "never runs"},
		{"tcp dport 22 reject with tcp reset", "tcp dport 22 accept", "never runs"},
		{"reject with icmp port-unreachable", "tcp dport 22 accept", ""}, // IPv4 only
		{"reject with icmp port-unreachable", "ip saddr 1.1.1.1 accept", "never runs"},
		{"reject with icmpx port-unreachable", "tcp dport 22 accept", "never runs"},
		{"reject", "tcp dport 22 accept", "never runs"},
		{"dnat ip to 1.1.1.1", "ip saddr 1.1.1.1 accept", "never runs"},
		{"dnat ip to 1.1.1.1", "ip6 saddr ::1 accept", ""},
		{"ip saddr 1.1.1.1 dnat ip to tcp dport map { 80 : 1.1.1.1 }", "ip saddr 1.1.1.1 accept", ""},
		{"masquerade", "tcp dport 22 accept", "never runs"},
		// It doesn't always get to its end.
		{"limit rate 5/second accept", "accept", ""},
		{"tcp dport 22 limit rate over 5 mbytes/second burst 5 kbytes drop", "tcp dport 22 accept", ""},
		{"ct count over 5 drop", "drop", ""},
		{"quota over 5 mbytes drop", "drop", ""},
		{"queue flags bypass to 1", "drop", ""},
		{"tcp dport 22 queue to 1", "tcp dport 22 drop", ""},
		{"add @s { ip saddr } accept", "accept", ""},
		{"<expr:unsupported x> tcp dport 22 accept", "tcp dport 22 drop", ""},
		{"tcp dport 22 frobnicate accept", "tcp dport 22 drop", ""},
		{"tcp dport 22", "tcp dport 22 drop", ""},
		{"tcp dport 22 counter packets 1 bytes 1", "tcp dport 22 drop", ""},
		// It does something for other packets, too.
		{"tcp dport 22 drop", "counter packets 1 bytes 1 tcp dport 22 drop", ""},
		{"tcp dport 22 drop", `log prefix "tcp dport 22" tcp dport 22 drop`, ""},
		{"tcp dport 22 drop", "limit rate 5/second tcp dport 22 drop", ""},
		{"tcp dport 22 drop", "tcp dport 22 counter packets 1 bytes 1 ip saddr 1.1.1.1 drop", "redundant"},
		{"tcp dport 22 drop", "tcp dport 22 ct count over 5 accept", "never runs"},
		// Maps.
		{"tcp dport vmap { 22 : accept, 80-90 : accept, 23 : jump x }", "tcp dport { 22, 81 } drop", "never runs"},
		{"tcp dport vmap { 22 : accept, 23 : jump x }", "tcp dport 23 drop", ""},
		{"tcp dport vmap { 22 : accept, 23 : drop }", "tcp dport 23 drop", "redundant"},
		{"tcp dport vmap { 22 : accept } drop", "drop", ""},
		{"tcp dport vmap { 22 : accept }", "ip saddr 1.1.1.1 drop", ""},
		{"ct state vmap { invalid : drop, established : accept, related : accept }", "ct state established,related accept", "redundant"},
		{"tcp dport vmap @m", "tcp dport 22 drop", ""},
		{"tcp dport 22 drop", "tcp dport 22 vmap { 1 : accept }", "never runs"},
	} {
		text := "set s \nset s2 \nmap m 22 : accept\nbase c\n" + tc.first + "\n" + tc.second + "\nchain x"
		rs := ruleset(model.FamilyINet, text)
		for _, r := range rs.Tables[0].Chains[0].Rules {
			r.HasUnknownExpr = strings.Contains(r.NFT, "<expr")
		}
		got := ""
		for _, f := range Ruleset(rs) {
			if f.By != nil {
				got = f.Kind.String()
			}
		}
		if got != tc.want {
			t.Errorf("%s\n%s\ngot %q, want %q", tc.first, tc.second, got, tc.want)
		}
	}
}

func TestChains(t *testing.T) {
	for name, tc := range map[string]struct{ rules, want string }{
		"all after":            {"base c\ntcp dport 1 accept\ndrop\ntcp dport 2 accept\ndrop", "never runs 3 by 2, redundant 4 by 2"},
		"first of several":     {"base c\ntcp dport 1-5 accept\nip saddr 1.1.1.1 accept\ntcp dport 2 ip saddr 1.1.1.1 drop", "never runs 3 by 1"},
		"mark changed":         {"base c\nmeta mark 1 accept\ntcp dport 1 meta mark set 0x1\nmeta mark 1 drop\ntcp dport 1 accept", ""},
		"mark, other rule":     {"base c\ntcp dport 1 accept\nmeta mark set 0x1\ntcp dport 1 drop", "never runs 3 by 1"},
		"unknown change":       {"base c\ntcp dport 1 accept\nip dscp set cs1\ntcp dport 1 drop", ""},
		"change, all taken":    {"base c\naccept\nip dscp set cs1\ntcp dport 1 drop", "never runs 2 by 1, never runs 3 by 1"},
		"set changed":          {"set s\nbase c\nip saddr @s accept\nadd @s { ip saddr }\nip saddr @s drop", ""},
		"changed elsewhere":    {"base c\nmeta mark 1 accept\njump x\nmeta mark 1 drop\nchain x\njump y\nchain y\nmeta mark set 0x1", ""},
		"nothing changed":      {"base c\nmeta mark 1 accept\njump x\nmeta mark 1 drop\nchain x\njump y\nchain y\nlog", "never runs 3 by 1"},
		"own change":           {"base c\ntcp dport 1 meta mark set 0x5 meta mark 7 accept\ntcp dport 1 meta mark 7 drop", ""},
		"jump for good":        {"base c\ntcp dport 1 jump x\ntcp dport 1 drop\nchain x\nip saddr 1.1.1.1 accept\ndrop", "never runs 2 by 1"},
		"jump, comes back":     {"base c\ntcp dport 1 jump x\ntcp dport 1 drop\nchain x\nip saddr 1.1.1.1 return\ndrop", ""},
		"jump, some come back": {"base c\ntcp dport 1 jump x\ntcp dport 1 drop\nchain x\nip saddr 1.1.1.1 goto y\ndrop\nchain y\nlog", ""},
		"goto for good inside": {"base c\ntcp dport 1 jump x\ntcp dport 1 drop\nchain x\nip saddr 1.1.1.1 goto y\ndrop\nchain y\ndrop", "never runs 2 by 1"},
		"inner return is fine": {"base c\njump x\ndrop\nchain x\njump y\ndrop\nchain y\nreturn", "never runs 2 by 1"},
		"jump then last":       {"base c\njump x\ndrop\nchain x\nip saddr 1.1.1.1 jump y\nchain y\ndrop", ""},
		"goto by map":          {"map m 1 : goto y\nbase c\njump x\ndrop\nchain x\ntcp dport vmap @m\ndrop\nchain y\nlog", ""},
		"goto by map and jump": {"base c\njump x\ndrop\nchain x\ntcp dport vmap { 1 : goto y } jump z\ndrop\nchain y\nlog\nchain z\nlog", ""},
		"return by map":        {"map m 1 : return\nbase c\njump x\ndrop\nchain x\ntcp dport vmap @m\ndrop", ""},
		"goto":                 {"base c\ngoto x\ndrop\nchain x\nlog", "never runs 2 by 1"},
		"limited jump":         {"base c\nlimit rate 5/second jump x\ndrop\nchain x\ndrop", ""},
		"loop":                 {"base c\njump x\ndrop\nchain x\njump y\nchain y\njump x", ""},
		"disabled":             {"base c\n" + model.OffMark + " accept\n" + model.OffMark + " accept\n" + model.OffMark + " counter packets 0 bytes 0", ""},
		"repeated":             {"base c\ntcp dport 1 jump x\ntcp dport 1 jump x\nlog\nlog\ncounter packets 2 bytes 2\ncounter packets 1 bytes 2\nchain x", "repeated 2 by 1"},
		"repeated limit":       {"base c\nlimit rate 5/second accept\nlimit rate 5/second accept", ""},
		"no hits":              {"base c\ntcp dport 1 counter packets 0 bytes 0 accept\ntcp dport 1 counter packets 0 bytes 0 accept\ntcp dport 2 counter packets 5 bytes 0 accept\ntcp dport 3 accept", "redundant 2 by 1, no hits 1"},
		"unused":               {"set s1\nset s2\nmap m1 1 : jump b\nmap m2 1 : jump d\nbase c\nip saddr @s1 vmap @m2\nchain a\njump b\nchain b\nchain d\nchain __x", "unused chain a, unused chain b, unused set s2, unused set m1"},
	} {
		t.Run(name, func(t *testing.T) {
			if got := found(ruleset(model.FamilyINet, tc.rules)); got != tc.want {
				t.Errorf("got  %q\nwant %q", got, tc.want)
			}
		})
	}
}

// The kernel's list of expressions beats what we read in the text.
func TestConditional(t *testing.T) {
	for _, first := range []string{"accept", "jump x"} {
		rs := ruleset(model.FamilyINet, "base c\n"+first+"\ndrop\nchain x\naccept")
		if got := found(rs); !strings.HasPrefix(got, "never runs 2 by 1") {
			t.Fatalf("%s: %q", first, got)
		}
		rs.Tables[0].Chains[0].Rules[0].Conditional = true
		if got := found(rs); strings.Contains(got, "by") {
			t.Errorf("%s: %q", first, got)
		}
	}
}

func TestUnknownIDs(t *testing.T) {
	rs := ruleset(model.FamilyINet, "set s\nbase c\naccept")
	if got := found(rs); got != "unused set s" {
		t.Error(got)
	}
	rs.Tables[0].Chains[0].Rules[0].ID = model.RuleID{}
	if got := found(rs); got != "" {
		t.Error(got)
	}
}

func TestComment(t *testing.T) {
	rs := ruleset(model.FamilyINet, "base c\ntcp dport 1 accept\ntcp dport 1 accept comment \"x\"")
	rs.Tables[0].Chains[0].Rules[1].Comment = "x"
	f := Ruleset(rs)
	if len(f) != 1 || f[0].Kind != Redundant || f[0].Text != "Rule #1 comes first and accepts every packet that this rule matches." {
		t.Errorf("%+v", f)
	}
}

// Large rulesets are usually long lists of similar rules. Comparing each with
// all before it would take minutes, so count that rather than the time, which
// depends on the machine.
func TestLarge(t *testing.T) {
	const n = 5000
	var b strings.Builder
	b.WriteString("base c\n")
	for i := range n {
		fmt.Fprintf(&b, "ip saddr 10.%d.%d.%d tcp dport { 22, %d } counter packets 1 bytes 60 accept\n", i>>16, i>>8&255, i&255, i%1000+1000)
	}
	b.WriteString("ip saddr 10.0.1.0/24 tcp dport 22 drop\nip saddr 10.0.1.7 tcp dport 22 drop\n")
	rs := ruleset(model.FamilyINet, b.String())
	if got := found(rs); got != fmt.Sprintf("never runs %d by %d", n+2, 256+8) {
		t.Error(got)
	}

	x := newIndex()
	for i, r := range rs.Tables[0].Chains[0].Rules {
		p := parse(r)
		x.find(p.pre)
		for _, e := range p.ends {
			x.add(&covering{end: e, rule: r, order: i})
		}
	}
	if x.compared > 2*n {
		t.Errorf("%d comparisons for %d rules", x.compared, n)
	}
}
