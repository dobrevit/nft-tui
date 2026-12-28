//go:build integration

package nft

import (
	"context"
	"errors"
	"net"
	"os/exec"
	"strings"
	"testing"
	"time"

	"github.com/dobrevit/nft-tui/internal/model"
	"github.com/dobrevit/nft-tui/internal/staged"
)

const tracedRules = `table inet fw {
	set ok { type inet_service; elements = { 22 }; }
	chain input {
		type filter hook input priority 0; policy drop;
		tcp dport @ok jump svc
		udp dport 53 drop
		udp dport 54 accept
	}
	chain svc { counter; ip saddr 10.0.0.1 accept; }
}
`

// startTrace starts a trace that is stopped at the end of the test.
func startTrace(t *testing.T, filter string, listen bool) *Trace {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	tr, err := (&Committer{}).StartTrace(ctx, filter, listen)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(tr.Stop)
	return tr
}

func sendUDP(t *testing.T, addr string) {
	t.Helper()
	conn, err := net.Dial("udp", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close() }()
	if _, err := conn.Write([]byte("hi")); err != nil {
		t.Fatal(err)
	}
}

// steps returns the way of packets through the tables that aren't ours, and
// the packets.
func steps(t *testing.T, tr *Trace) (string, []TracedPacket) {
	t.Helper()
	var out []string
	var packets []TracedPacket
	for {
		select {
		case ev, ok := <-tr.Events:
			if !ok {
				t.Fatal("trace ended")
			}
			if ev.Packet != nil {
				packets = append(packets, *ev.Packet)
			}
			if ev.Table == TraceTable() {
				continue
			}
			text := ""
			for _, tb := range live(t).Tables {
				for _, c := range tb.Chains {
					for _, r := range c.Rules {
						if tb.Name == ev.Table && r.Handle == ev.Handle {
							text = WithoutCounts(r.NFT) + " "
						}
					}
				}
			}
			out = append(out, ev.Table+" "+ev.Chain+": "+text+"-> "+ev.Verdict)
		case <-time.After(300 * time.Millisecond):
			return strings.Join(out, "\n"), packets
		}
	}
}

func TestIntegration_Trace(t *testing.T) {
	if out, err := exec.Command("ip", "link", "set", "lo", "up").CombinedOutput(); err != nil {
		t.Skipf("lo: %v %s", err, out)
	}
	loadRuleset(t, tracedRules)
	before := nftList(t, "ruleset")
	for filter, tc := range map[string]struct{ send, want string }{
		"udp dport 53": {"127.0.0.1:53", "fw input: udp dport 53 drop -> drop"},
		"udp dport { 54, 99 } ip saddr 127.0.0.1": {"127.0.0.1:54", "fw input: udp dport 54 accept -> accept"},
		"":                                {"127.0.0.1:55", "fw input: -> end\nfw input: -> drop"},
		"udp dport 1-56 meta l4proto udp": {"[::1]:56", "fw input: -> end\nfw input: -> drop"},
		`iifname "lo" udp dport 57`:       {"127.0.0.1:57", "fw input: -> end\nfw input: -> drop"},
		"ct state new udp dport 58":       {"127.0.0.1:58", "fw input: -> end\nfw input: -> drop"},
		"udp dport 1":                     {"127.0.0.1:53", ""},
	} {
		tr := startTrace(t, filter, false)
		sendUDP(t, tc.send)
		got, packets := steps(t, tr)
		if got != tc.want {
			t.Errorf("%q: got\n%s\nwant\n%s", filter, got, tc.want)
		}
		if tc.want != "" {
			if len(packets) == 0 {
				t.Errorf("%q: no packet", filter)
			} else if p := packets[len(packets)-1]; p.Dst != tc.send || p.Proto != "udp" || p.In != "lo" || p.Length < 30 {
				t.Errorf("%q: packet %+v", filter, p)
			}
		}
		tr.Stop()
		if after := nftList(t, "ruleset"); after != before {
			t.Fatalf("%q left behind:\n%s", filter, after)
		}
	}

	tr := startTrace(t, "tcp dport 22", false)
	d := net.Dialer{Timeout: 200 * time.Millisecond}
	if conn, err := d.Dial("tcp", "127.0.0.1:22"); err == nil {
		_ = conn.Close()
		t.Error("connected")
	}
	got, packets := steps(t, tr)
	want := "fw input: tcp dport @ok jump svc -> jump svc\nfw svc: counter -> continue\nfw svc: -> end\nfw input: -> end\nfw input: -> drop"
	if got != want {
		t.Errorf("got\n%s\nwant\n%s", got, want)
	}
	if len(packets) == 0 || packets[0].Info != "syn" || packets[0].Out != "lo" {
		t.Errorf("%+v", packets)
	}
}

// Nothing but matches gets anywhere near a packet.
func TestIntegration_TraceBadFilter(t *testing.T) {
	loadRuleset(t, tracedRules)
	mustNFT(t, "add counter inet fw c\nadd map inet fw v { type mark : verdict; }")
	before := nftList(t, "ruleset")
	for filter, bad := range map[string]bool{
		"udp dport 1 drop": false, "drop": false, "accept": false, "nonsense": false, "ip saddr @nope": false,
		"udp dport 1 jump prerouting": false, "limit rate": false, "tcp dport": false,
		"counter": true, "log": true, "meta mark set 1": true, "meta mark set meta priority": true,
		"udp dport vmap { 1 : drop }": true, "udp dport 1; drop": true, "udp dport 1 }": true, "udp dport 1\ndrop": true,
		"udp dport 1 #": true, "notrack": true, "ct count over 5": true, "quota over 1 mbytes": true,
		"tcp dport 1 comment \"x\"": true, "meta nftrace set 0": true, `iifname "x`: true, "queue": false,
	} {
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		tr, err := (&Committer{}).StartTrace(ctx, filter, false)
		cancel()
		if err == nil {
			tr.Stop()
		}
		if err == nil || bad != errors.Is(err, ErrBadFilter) {
			t.Errorf("%q: %v", filter, err)
		}
		if after := nftList(t, "ruleset"); after != before {
			t.Fatalf("%q left behind:\n%s", filter, after)
		}
	}
}

// Without write access, only packets that rules mark are shown.
func TestIntegration_TraceListen(t *testing.T) {
	if out, err := exec.Command("ip", "link", "set", "lo", "up").CombinedOutput(); err != nil {
		t.Skipf("lo: %v %s", err, out)
	}
	loadRuleset(t, "table inet fw {\n chain input {\n  type filter hook input priority 0;\n  udp dport 53 meta nftrace set 1\n  udp dport 53-54 drop\n }\n}\n")
	before := nftList(t, "ruleset")
	tr := startTrace(t, "", true)
	if after := nftList(t, "ruleset"); after != before {
		t.Errorf("changed:\n%s", after)
	}
	sendUDP(t, "127.0.0.1:54")
	sendUDP(t, "127.0.0.1:53")
	if got, _ := steps(t, tr); got != "fw input: udp dport 53 meta nftrace set 1 -> continue\nfw input: udp dport 53-54 drop -> drop" {
		t.Errorf("got\n%s", got)
	}
	tr.Stop()
	select {
	case _, ok := <-tr.Events:
		if ok {
			t.Error("still running")
		}
	case <-time.After(5 * time.Second):
		t.Error("still running")
	}
}

// The kernel removes the table when the process dies that owns it, which
// it does when we do.
func TestIntegration_TraceTableIsTemporary(t *testing.T) {
	loadRuleset(t, tracedRules)
	tr := startTrace(t, "udp dport 53", false)
	if !strings.Contains(nftList(t, "tables"), TraceTable()) {
		t.Fatal("no table")
	}
	c := &Committer{}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	tables, err := c.LiveTables(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for i := range tables {
		if (tables[i].Name == TraceTable()) != (tables[i].Problem != "") {
			t.Errorf("would save %+v", tables[i])
		}
	}
	_ = tr.input.Close() // what the kernel does when we die
	for i := 0; strings.Contains(nftList(t, "tables"), TraceTable()); i++ {
		if i == 100 {
			t.Fatal("table is still there")
		}
		time.Sleep(20 * time.Millisecond)
	}
}

// If nft dies, so does the trace, rather than showing nothing for ever.
func TestIntegration_TraceNoticesDeath(t *testing.T) {
	tr := startTrace(t, "", false)
	_ = tr.owner.Process.Kill()
	deadline := time.After(5 * time.Second)
	for {
		select {
		case _, ok := <-tr.Events:
			if !ok {
				return
			}
		case <-deadline:
			t.Fatal("still running")
		}
	}
}

// Commits, rollbacks and undo work as ever while a trace runs.
func TestIntegration_CommitWhileTracing(t *testing.T) {
	loadRuleset(t, tracedRules)
	before := nftList(t, "table", "inet", "fw")
	tr := startTrace(t, "udp dport 53", false)
	c := &Committer{AuditDir: t.TempDir()}
	op := &staged.SetPolicy{ChainRef: staged.ChainRef{Family: model.FamilyINet, Table: "fw", Chain: "input"}, Policy: "accept"}
	g := c.GuardedCommit([]staged.Op{op}, c.RollbackPath(), time.Hour)
	wait(t, g.Armed(), "armed")
	if nftList(t, "table", "inet", "fw") == before {
		t.Error("not committed")
	}
	g.Cancel()
	wait(t, g.Done(), "done")
	if after := nftList(t, "table", "inet", "fw"); after != before {
		t.Errorf("after the rollback:\n%s", after)
	}
	if !strings.Contains(nftList(t, "tables"), TraceTable()) {
		t.Error("the trace is gone")
	}
	tr.Stop()
	if after := nftList(t, "tables"); after != "table inet fw\n" {
		t.Errorf("left behind: %s", after)
	}
}

// Somebody else's table with our name isn't touched.
func TestIntegration_TraceNameTaken(t *testing.T) {
	loadRuleset(t, "table inet "+TraceTable()+" { chain x { counter; }; }")
	before := nftList(t, "ruleset")
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	tr, err := (&Committer{}).StartTrace(ctx, "", false)
	if err == nil {
		tr.Stop()
		t.Error("started")
	}
	t.Log(err)
	if after := nftList(t, "ruleset"); after != before {
		t.Errorf("now\n%s", after)
	}
}

// A chain that marks everything makes more events than anyone can read.
func TestIntegration_TraceFlood(t *testing.T) {
	if out, err := exec.Command("ip", "link", "set", "lo", "up").CombinedOutput(); err != nil {
		t.Skipf("lo: %v %s", err, out)
	}
	loadRuleset(t, "table inet fw {\n chain input {\n  type filter hook input priority 0;\n  meta nftrace set 1\n }\n}\n")
	tr := startTrace(t, "", true)
	for range 5000 { // while nobody reads
		sendUDP(t, "127.0.0.1:53")
	}
	for quiet := false; !quiet && !tr.Lost(); {
		select {
		case <-tr.Events:
		case <-time.After(time.Second):
			quiet = true
		}
	}
	if !tr.Lost() {
		t.Error("nothing lost")
	}
	sendUDP(t, "127.0.0.1:53")
	select {
	case _, ok := <-tr.Events:
		if !ok {
			t.Error("ended")
		}
	case <-time.After(5 * time.Second):
		t.Error("stuck")
	}
}
