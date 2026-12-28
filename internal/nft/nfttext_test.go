package nft

import (
	"errors"
	"testing"

	"github.com/google/nftables/expr"

	"github.com/dobrevit/nft-tui/internal/model"
)

func TestNftBody(t *testing.T) {
	counter := []expr.Any{&expr.Counter{Packets: 3, Bytes: 180}}
	cases := []struct {
		name, text, comment string
		exprs               []expr.Any
		quotes              int
		want                string // "" = must be refused
	}{
		{name: "plain", text: `tcp dport 80 dnat to 10.0.0.2:8080`, want: `tcp dport 80 dnat to 10.0.0.2:8080`},
		{name: "comment", text: `accept comment "a # b; c"`, comment: "a # b; c", want: `accept`},
		{name: "comment differs", text: `accept comment "a"`, comment: "b"},
		{name: "comment unexpected", text: `accept comment "a"`, want: `accept comment "a"`},
		{name: "counter", text: `tcp dport 22 counter accept`, exprs: counter, want: `tcp dport 22 counter packets 3 bytes 180 accept`},
		{name: "last counter", text: `counter`, exprs: counter, want: `counter packets 3 bytes 180`},
		{name: "named counter", text: `counter name "hits" accept`, want: `counter name "hits" accept`},
		{name: "both counters", text: `counter name "c" counter accept`, exprs: counter, want: `counter name "c" counter packets 3 bytes 180 accept`},
		{name: "counter in braces", text: `add @s { ip saddr counter } accept`, want: `add @s { ip saddr counter } accept`},
		{name: "counter in string", text: `log prefix "a counter b" accept`, want: `log prefix "a counter b" accept`},
		{name: "counter missing", text: `accept`, exprs: counter},
		{name: "counter extra", text: `counter accept`},
		{name: "quoted list", text: `iifname { "eth0", "a b" } accept`, want: `iifname { "eth0", "a b" } accept`},
		{name: "comparison", text: `tcp dport >= 1024 meta mark set ct mark << 8`, want: `tcp dport >= 1024 meta mark set ct mark << 8`},
		{name: "address with quote byte", text: `ip saddr 34.97.34.97 accept`, quotes: 2, want: `ip saddr 34.97.34.97 accept`},

		{name: "string poses as syntax", text: `iifname "a" accept "b" drop`, quotes: 2},
		{name: "one stray quote", text: `iifname "a" accept" drop`, quotes: 1},
		{name: "tail of a split line", text: `x" drop`},
		{name: "empty tail of a split line", text: `" log prefix "c" accept`},
		{name: "tail of a wrapped set", text: `443 } accept`},
		{name: "head of a wrapped set", text: `tcp dport { 22`},
		{name: "second statement", text: `accept; flush ruleset`},
		{name: "commented out", text: `accept # drop`},
		{name: "escape sequence", text: "log prefix \"\x1b[2J\" accept"},
		{name: "iptables extension", text: `xt match "comment" accept`},
		{name: "cgroup", text: `socket cgroupv2 level 1 "a" accept "b" drop`},
		{name: "empty", text: ``},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, ok := nftBody(tc.text, tc.comment, tc.exprs, tc.quotes)
			if ok != (tc.want != "") || ok && got != tc.want {
				t.Errorf("got %q, %v; want %q", got, ok, tc.want)
			}
		})
	}
}

func TestFinalStatement(t *testing.T) {
	for body, want := range map[string]string{
		`tcp dport 80 dnat to 10.0.0.2:8080`:        "dnat",
		`tcp dport 80 dnat ip to 10.0.0.2`:          "dnat",
		`oifname "eth0" masquerade`:                 "masquerade",
		`ip protocol icmp reject with tcp reset`:    "reject",
		`ct status dnat log`:                        "",
		`ct status { snat, dnat } counter`:          "",
		`log prefix "will reject this" meta mark 1`: "",
	} {
		if got := finalStatement(body); got != want {
			t.Errorf("%s: got %q, want %q", body, got, want)
		}
	}
}

const listing = "table inet t { # handle 1\n" +
	"\tcomment \"x\"\n" +
	"\tset s { # handle 9\n\t\ttype ipv4_addr\n\t}\n\n" +
	"\tchain c { # handle 1\n" +
	"\t\ttype filter hook input priority filter; policy accept;\n" +
	"\t\ttcp dport { 22, 80 } accept # handle 5\n" +
	"\t\tdrop comment \"a # handle 5\" # handle 6\n" +
	"\t}\n}\n"

func TestParseListing(t *testing.T) {
	got, err := parseListing(listing)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 || got[5] != `tcp dport { 22, 80 } accept` || got[6] != `drop comment "a # handle 5"` {
		t.Errorf("got %v", got)
	}
	// A comment with line breaks in it that poses as rule 5.
	if got, err := parseListing(listing + "\t\tdrop comment \"\n\t\taccept # handle 5\n\" # handle 7\n"); err == nil {
		t.Errorf("forged line accepted: %v", got)
	}
}

func TestCountQuotes(t *testing.T) {
	for in, want := range map[string]int{
		"eth0\x00": 0, "a\"b": 1, "a\" accept \"b": 2, "\x00\"\x00": 0, "\"x": 1, "x\n\t\tdrop \"y": 2,
	} {
		if got := countQuotes([]byte(in)); got != want {
			t.Errorf("%q: got %d, want %d", in, got, want)
		}
	}
}

// fakeTexts serves listing for a table with rules 5 and 6.
func fakeTexts() (rt *ruleTexts, raw map[ruleKey]rawRule, runs *int, links *string) {
	runs, links = new(int), new(string)
	raw = map[ruleKey]rawRule{
		{model.FamilyINet, "t", 5}: {id: model.RuleID{Table: 1, Sum: [32]byte{5}}},
		{model.FamilyINet, "t", 6}: {id: model.RuleID{Table: 1, Sum: [32]byte{6}}},
	}
	rt = &ruleTexts{
		list:  func(model.Family, string) (string, error) { *runs++; return listing, nil },
		dump:  func() (map[ruleKey]rawRule, error) { return raw, nil },
		links: func() (string, error) { return *links, nil },
	}
	return rt, raw, runs, links
}

func TestRuleTextsRunsNftOnlyOnChange(t *testing.T) {
	rt, raw, runs, _ := fakeTexts()
	for range 3 {
		rt.update(raw)
	}
	if *runs != 1 || rt.known[model.RuleID{Table: 1, Sum: [32]byte{5}}].text != "tcp dport { 22, 80 } accept" {
		t.Errorf("runs=%d known=%v", *runs, rt.known)
	}
	delete(raw, ruleKey{model.FamilyINet, "t", 6})
	rt.update(raw)
	if *runs != 1 || len(rt.known) != 1 {
		t.Errorf("after a deletion: runs=%d known=%v", *runs, rt.known)
	}
}

// `iif "eth0"` must be looked up again once eth0 is another interface.
func TestRuleTextsFollowInterfaces(t *testing.T) {
	rt, raw, runs, links := fakeTexts()
	rt.list = func(model.Family, string) (string, error) {
		*runs++
		return "\t\tiif \"eth0\" accept # handle 5\n\t\tdrop # handle 6\n", nil
	}
	*links = "2 eth0"
	rt.update(raw)
	rt.update(raw)
	if *runs != 1 {
		t.Fatalf("runs = %d", *runs)
	}
	*links = "3 eth0"
	rt.update(raw)
	if *runs != 2 {
		t.Errorf("not listed again after the interfaces changed")
	}
}

func TestRuleTextsRejects(t *testing.T) {
	five := ruleKey{model.FamilyINet, "t", 5}
	t.Run("rule changed meanwhile", func(t *testing.T) {
		rt, raw, _, _ := fakeTexts()
		id := raw[five].id
		rt.dump = func() (map[ruleKey]rawRule, error) {
			return map[ruleKey]rawRule{five: {id: model.RuleID{Table: 1, Sum: [32]byte{99}}}}, nil
		}
		rt.update(raw)
		if _, ok := rt.known[id]; ok {
			t.Error("kept the text of a rule that changed while nft ran")
		}
	})
	t.Run("rules too many", func(t *testing.T) {
		rt, raw, runs, _ := fakeTexts()
		delete(raw, ruleKey{model.FamilyINet, "t", 6})
		rt.update(raw)
		rt.update(raw)
		if got := rt.known[raw[five].id].text; got != "" || *runs != 1 {
			t.Errorf("text %q, runs %d", got, *runs)
		}
	})
	t.Run("nft fails", func(t *testing.T) {
		rt, raw, runs, _ := fakeTexts()
		rt.list = func(model.Family, string) (string, error) { *runs++; return "", errors.New("boom") }
		rt.update(raw)
		rt.update(raw)
		if len(rt.known) != 0 || *runs != 1 {
			t.Errorf("known %v, runs %d", rt.known, *runs)
		}
	})
}
