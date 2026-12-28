//go:build integration

package nft_test

import (
	"fmt"
	"math/rand/v2"
	"net"
	"os"
	"os/exec"
	"regexp"
	"strconv"
	"strings"
	"testing"

	"github.com/dobrevit/nft-tui/internal/check"
	"github.com/dobrevit/nft-tui/internal/nft"
)

func pick(r *rand.Rand, from ...string) string { return from[r.IntN(len(from))] }

// randomRule returns a rule that counts the packets which its conditions
// hold for.
func randomRule(r *rand.Rand, jumps ...string) string {
	port := func() string { return fmt.Sprint(1 + r.IntN(6)) }
	list := func(f func() string) string {
		out := map[string]bool{}
		for range 1 + r.IntN(3) {
			out[f()] = true
		}
		var els []string
		for el := range out {
			els = append(els, el)
		}
		return "{ " + strings.Join(els, ", ") + " }"
	}
	addr := func() string { return fmt.Sprintf("127.0.0.%d", 1+r.IntN(6)) }
	ports := func() string {
		switch r.IntN(4) {
		case 0:
			return list(port)
		case 1:
			from := 1 + r.IntN(4)
			return fmt.Sprintf("%d-%d", from, from+1+r.IntN(3))
		case 2:
			return "!= " + port()
		}
		return port()
	}
	var out []string
	for range r.IntN(3) {
		out = append(out, []func() string{
			func() string { return "udp dport " + ports() },
			func() string { return "udp dport " + ports() },
			func() string { return "tcp dport " + ports() },
			func() string { return "meta l4proto { tcp, udp } th dport " + ports() },
			func() string { return "meta l4proto " + pick(r, "tcp", "udp", "{ tcp, udp }", "!= udp") },
			func() string { return "meta nfproto " + pick(r, "ipv4", "ipv6") },
			func() string { return "ip saddr " + pick(r, "", "!= ") + addr() },
			func() string { return "ip saddr " + pick(r, "", "!= ") + list(addr) },
			func() string { return "ip daddr " + pick(r, "", "!= ") + addr() + pick(r, "/30", "/31", "/8") },
			func() string { return "ip daddr 127.0.0.2-127.0.0.4" },
			func() string { return "ip saddr @s" },
			func() string { return "iifname " + pick(r, `"lo"`, `"l*"`, `!= "eth0"`, `{ "lo", "eth0" }`) },
			func() string {
				return "ct state " + pick(r, "new", "established", "new,established", "{ new, related }")
			},
			func() string { return "meta mark " + pick(r, "0", "1", "!= 1", "{ 0, 1 }") },
			func() string { return "tcp flags " + pick(r, "syn", "& (syn | ack) == syn", "& ack == 0") },
			func() string { return "ip saddr . udp dport { 127.0.0.1 . 1, 127.0.0.2 . 2-3 }" },
			func() string { return "limit rate 100/second burst 2 packets" },
		}[r.IntN(17)]())
	}
	if r.IntN(12) == 0 {
		out = append([]string{"counter"}, out...)
	} else {
		out = append(out, "counter")
	}
	verdicts := []string{
		"accept", "accept", "drop", "drop", "drop", "return", "", "meta mark set 1", "meta mark set 1 meta mark 0 drop", "add @s { ip saddr }",
		"add @s { ip saddr } accept", "udp dport vmap { 1 : accept, 2 : drop, 3-4 : return }", "limit rate 100/second burst 1 packets drop",
		"reject", "reject with icmp port-unreachable", "ip dscp set cs1", "log group 5 drop",
	}
	for _, to := range jumps {
		verdicts = append(verdicts, "jump "+to, "jump "+to, "goto "+to, "udp dport vmap { 1 : jump "+to+", 2 : accept, 3 : goto "+to+" }")
	}
	return strings.Join(append(out, pick(r, verdicts...)), " ")
}

func randomPackets(r *rand.Rand) {
	for range 40 {
		host := func() string { return fmt.Sprintf("127.0.0.%d", 1+r.IntN(6)) }
		from, to := host(), host()
		if r.IntN(6) == 0 {
			from, to = "::1", "::1"
		}
		port := fmt.Sprint(1 + r.IntN(6))
		if r.IntN(3) == 0 {
			d := net.Dialer{Timeout: 1e6, LocalAddr: &net.TCPAddr{IP: net.ParseIP(from)}}
			if conn, err := d.Dial("tcp", net.JoinHostPort(to, port)); err == nil {
				_ = conn.Close()
			}
			continue
		}
		a, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.ParseIP(from)})
		if err != nil {
			continue
		}
		dst, _ := net.ResolveUDPAddr("udp", net.JoinHostPort(to, port))
		_, _ = a.WriteToUDP([]byte("x"), dst)
		_, _ = a.WriteToUDP([]byte("x"), dst)
		_ = a.Close()
	}
}

func run(t *testing.T, script string) {
	t.Helper()
	cmd := exec.Command("nft", "-f", "-")
	cmd.Stdin = strings.NewReader(script)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("%v\n%s\n%s", err, out, script)
	}
}

var badLine = regexp.MustCompile(`/dev/stdin:(\d+):`)

// runWhatWorks leaves out the rules that nft refuses, such as those for TCP
// and UDP at once.
func runWhatWorks(t *testing.T, script string) {
	t.Helper()
	lines := strings.Split(script, "\n")
	for {
		cmd := exec.Command("nft", "-f", "-")
		cmd.Stdin = strings.NewReader(strings.Join(lines, "\n"))
		out, err := cmd.CombinedOutput()
		if err == nil {
			return
		}
		m := badLine.FindSubmatch(out)
		if m == nil {
			t.Fatalf("%v\n%s", err, out)
		}
		n, _ := strconv.Atoi(string(m[1]))
		if !strings.Contains(lines[n-1], "counter") {
			t.Fatalf("%v\n%s", err, out)
		}
		lines[n-1] = ""
	}
}

// Whatever rules there are and whatever packets come: a rule that is said
// never to run hasn't counted any, and what is said to be unused can be
// deleted.
func TestIntegration_ChecksAreRight(t *testing.T) {
	if out, err := exec.Command("ip", "link", "set", "lo", "up").CombinedOutput(); err != nil {
		t.Skipf("lo: %v %s", err, out)
	}
	conn, err := nft.NewConn()
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close() }()
	covered, hit, unused := 0, 0, 0
	// Other seeds for a longer search: CHECK_SEED=1000, 2000, …
	first, _ := strconv.ParseUint(os.Getenv("CHECK_SEED"), 10, 64)
	for seed := first; seed < first+checkRounds; seed++ {
		r := rand.New(rand.NewPCG(seed, 1))
		var b strings.Builder
		b.WriteString("flush ruleset\ntable inet t {\nset s { type ipv4_addr; flags dynamic; size 3; }\nset s2 { type ipv4_addr; }\n")
		for i, name := range []string{"z", "y", "x", "input"} {
			fmt.Fprintf(&b, "chain %s {\n", name)
			if name == "input" {
				b.WriteString("type filter hook input priority 0;\n")
			}
			for range 1 + r.IntN(3+3*i) {
				b.WriteString(randomRule(r, []string{"z", "y", "x"}[:i]...) + "\n")
			}
			b.WriteString("}\n")
		}
		b.WriteString("}\n")
		runWhatWorks(t, b.String())
		randomPackets(r)
		rs, err := conn.ListRuleset()
		if err != nil {
			t.Fatal(err)
		}
		for _, c := range rs.Tables[0].Chains {
			for _, r := range c.Rules {
				if r.Counter.Packets > 0 {
					hit++
				}
			}
		}
		for _, f := range check.Ruleset(rs) {
			switch f.Kind {
			case check.NeverRuns, check.Redundant:
				covered++
				if f.Rule.Counter.Packets > 0 {
					out, _ := exec.Command("nft", "-a", "list", "chain", "inet", "t", f.Chain.Name).Output()
					t.Errorf("seed %d: %s, but: %s\n%s", seed, f.Text, f.Rule.NFT, out)
				}
			case check.UnusedChain:
				if strings.HasPrefix(f.Text, "No rule") {
					unused++
					run(t, "delete chain inet t "+f.Chain.Name)
				}
			case check.UnusedSet:
				unused++
				run(t, "delete set inet t "+f.Set.Name)
			}
		}
	}
	t.Logf("%d covered rules, %d rules with packets, %d unused", covered, hit, unused)
	if covered < checkRounds/2 || hit < checkRounds || unused < checkRounds {
		t.Error("too few of them to tell anything")
	}
}

const checkRounds = 80

// What rules use is what the kernel says, not what their text looks like.
func TestIntegration_RuleFacts(t *testing.T) {
	run(t, `flush ruleset
table inet t {
	set a { type ipv4_addr; }
	map b { type inet_service : verdict; }
	map c { type ipv4_addr : ipv4_addr; }
	set d { type ipv4_addr; flags dynamic; }
	chain x {
		counter accept
		log prefix "x" drop
		reject
		reject with icmp port-unreachable
		meta mark set 5
		ip saddr @a accept
		tcp dport vmap @b
		add @d { ip saddr }
		limit rate 5/second
		tcp dport { 1, 2 } accept
		log prefix "@a"
	}
	chain n { type nat hook postrouting priority 0; snat ip to ip saddr map @c; masquerade; }
}`)
	conn, err := nft.NewConn()
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close() }()
	rs, err := conn.ListRuleset()
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, c := range rs.Tables[0].Chains {
		for _, r := range c.Rules {
			sets := ""
			for _, s := range r.Sets {
				if s.Anonymous {
					sets += " {}"
				} else {
					sets += " " + s.Name
				}
			}
			got = append(got, fmt.Sprintf("%s %v%s", c.Name, r.Conditional, sets))
		}
	}
	want := "x false|x false|x false|x true|x true|x true a|x true b|x true d|x true|x true {}|x false|n true c|n false"
	if s := strings.Join(got, "|"); s != want {
		t.Errorf("got  %s\nwant %s", s, want)
	}
}
