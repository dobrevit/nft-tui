//go:build integration

package nft_test

import (
	"os/exec"
	"regexp"
	"strings"
	"testing"

	"github.com/dobrevit/nft-tui/internal/dump"
	"github.com/dobrevit/nft-tui/internal/nft"
)

func TestIntegration_DumpJSON(t *testing.T) {
	run := func(stdin, name string, args ...string) {
		t.Helper()
		cmd := exec.Command(name, args...)
		cmd.Stdin = strings.NewReader(stdin)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("%s: %v: %s", name, err, out)
		}
	}
	run("", "ip", "link", "add", "ntdump", "type", "dummy")
	t.Cleanup(func() { _ = exec.Command("ip", "link", "del", "ntdump").Run() })
	run(`flush ruleset
table arp a {
	chain in { type filter hook input priority 0; policy accept; }
	chain out { type filter hook output priority 1; policy accept; }
}
table bridge b {
	chain out { type filter hook output priority 2; policy accept; }
}
table inet i {
	comment "a table"
	set s { type ipv4_addr; flags interval, timeout; timeout 1h; comment "a set"; elements = { 192.0.2.0/24 timeout 1d }; }
	map m { type inet_service : verdict; elements = { 22 : jump sub }; }
	chain sub { comment "a chain"; return; }
	chain ing { type filter hook ingress device "lo" priority 3; policy accept; }
	chain in {
		type filter hook input priority -4; policy drop;
		tcp dport { 22, 80 } counter packets 5 bytes 6 accept comment "a rule"
		iifname "nft-tui:off" drop
	}
}
table netdev n {
	chain ing { type filter hook ingress devices = { lo, ntdump } priority 5; policy accept; }
}
`, "nft", "-f", "-")

	conn, err := nft.NewConn()
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close() }()
	rs, err := conn.ListRuleset()
	if err != nil {
		t.Fatal(err)
	}
	var b strings.Builder
	if err := dump.JSON(&b, rs); err != nil {
		t.Fatal(err)
	}
	got := regexp.MustCompile(`\n *`).ReplaceAllString(b.String(), "")
	got = regexp.MustCompile(`"handle": \d+, *|"fetched_at": "[^"]*Z",|"expires_ms": 86[34]\d{5}`).ReplaceAllStringFunc(got, func(s string) string {
		return s[:strings.Index(s, ":")] + ": …,"
	})
	base := func(name, hook, rest, rules string) string {
		return `{"name": "` + name + `","type": "filter","hook": "` + hook + `",` + rest + `,"rules": [` + rules + `]}`
	}
	const none = `"sets": [],"maps": [],"flowtables": []}`
	want := `{"schema": 1,"fetched_at": …,"tables": [` + strings.Join([]string{
		`{"family": "arp","name": "a","chains": [` +
			base("in", "input", `"priority": 0,"policy": "accept"`, "") + "," +
			base("out", "output", `"priority": 1,"policy": "accept"`, "") + `],` + none,
		`{"family": "bridge","name": "b","chains": [` + base("out", "output", `"priority": 2,"policy": "accept"`, "") + `],` + none,
		`{"family": "inet","name": "i","comment": "a table","chains": [` +
			`{"name": "sub","comment": "a chain","rules": [{"handle": …,"text": "return","verdict": "return"}]},` +
			base("ing", "ingress", `"devices": ["lo"],"priority": 3,"policy": "accept"`, "") + "," +
			base("in", "input", `"priority": -4,"policy": "drop"`,
				`{"handle": …,"text": "tcp dport { 22, 80 } counter accept comment \"a rule\"","comment": "a rule",`+
					`"verdict": "accept","counter": {"packets": 5,"bytes": 6}},`+
					`{"handle": …,"text": "iifname \"nft-tui:off\" drop","disabled": true,"verdict": "drop"}`) + `],` +
			`"sets": [{"name": "s","comment": "a set","type": "ipv4_addr","flags": ["interval","timeout"],"timeout_ms": 3600000,` +
			`"elements": [{"key": "192.0.2.0/24","timeout_ms": 86400000,"expires_ms": …,}]}],` +
			`"maps": [{"name": "m","type": "inet_service","value_type": "verdict","flags": [],` +
			`"elements": [{"key": "22","value": "jump sub"}]}],"flowtables": []}`,
		`{"family": "netdev","name": "n","chains": [` +
			base("ing", "ingress", `"devices": ["lo","ntdump"],"priority": 5,"policy": "accept"`, "") + `],` + none,
	}, ",") + `]}`
	if got != want {
		t.Errorf("got:\n%s\nwant:\n%s", got, want)
	}
}
