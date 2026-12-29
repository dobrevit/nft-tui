package dump

import (
	"bytes"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/dobrevit/nft-tui/internal/model"
)

func sample() *model.Ruleset {
	t := &model.Table{Family: model.FamilyINet, Name: "filter", Comment: "main"}
	t.Chains = []*model.Chain{
		{Table: t, Name: "in", IsBase: true, Type: "filter", Hook: "input", Policy: "drop", Rules: []*model.Rule{
			{
				Handle: 4, NFT: `tcp dport { 22, 80 } counter packets 7 bytes 420 accept comment "counter packets 1 bytes 2 <&>"`,
				Comment: "counter packets 1 bytes 2 <&>", Verdict: "accept", DPort: "",
				Counter: model.Counter{Present: true, Packets: 7, Bytes: 420, DeltaPackets: 3},
			},
			{Handle: 5, NFT: model.OffMark + " counter packets 0 bytes 0 drop", IIfName: "nft-tui:off", Verdict: "drop", Counter: model.Counter{Present: true}},
			{Handle: 6, NFT: "<expr:socket> accept", Verdict: "accept", HasUnknownExpr: true},
		}},
		{Table: t, Name: "sub", Comment: "called"},
		{Table: t, Name: "ing", IsBase: true, Type: "filter", Hook: "ingress", Devices: []string{"eth0", "eth1"}, Priority: -5, Policy: "accept"},
	}
	t.Sets = []*model.Set{
		{
			Table: t, Name: "bad", KeyType: "ipv4_addr", Comment: "c", Timeout: time.Hour,
			Flags: model.SetFlags{Interval: true, Timeout: true, Counter: true},
			Elements: []model.SetElement{
				{Key: "10.0.0.0/8", TimeoutLeft: 1500 * time.Millisecond, Counter: model.Counter{Present: true, Packets: 1, Bytes: 2}},
				{Key: "192.0.2.1", Timeout: time.Minute, Comment: "x"},
			},
		},
		{
			Table: t, Name: "ports", KeyType: "inet_service", IsMap: true, DataType: "verdict", ValueIsVerdict: true,
			Elements: []model.SetElement{{Key: "22", Value: "jump sub"}},
		},
		{Table: t, Name: "__set0", KeyType: "inet_service", Anonymous: true},
	}
	t.FlowTables = []*model.FlowTable{{Table: t, Name: "ft", Hook: "ingress"}}
	zone := time.FixedZone("", 2*60*60)
	return &model.Ruleset{
		Tables:    []*model.Table{t, {Family: model.FamilyIP, Name: "empty"}},
		FetchedAt: time.Date(2026, 12, 29, 14, 0, 1, 999, zone),
	}
}

// If this fails because a field is gone or different, scripts will fail too:
// see Schema.
const sampleJSON = `{
	"schema": 1,
	"fetched_at": "2026-12-29T12:00:01Z",
	"tables": [
		{
			"family": "inet", "name": "filter", "comment": "main",
			"chains": [
				{
					"name": "in", "type": "filter", "hook": "input", "priority": 0, "policy": "drop",
					"rules": [
						{
							"handle": 4,
							"text": "tcp dport { 22, 80 } counter accept comment \"counter packets 1 bytes 2 <&>\"",
							"comment": "counter packets 1 bytes 2 <&>",
							"verdict": "accept",
							"counter": {"packets": 7, "bytes": 420}
						},
						{
							"handle": 5, "text": "iifname \"nft-tui:off\" counter drop", "disabled": true,
							"verdict": "drop", "counter": {"packets": 0, "bytes": 0}
						},
						{"handle": 6, "text": "<expr:socket> accept", "partial": true, "verdict": "accept"}
					]
				},
				{"name": "sub", "comment": "called", "rules": []},
				{
					"name": "ing", "type": "filter", "hook": "ingress", "devices": ["eth0", "eth1"],
					"priority": -5, "policy": "accept", "rules": []
				}
			],
			"sets": [
				{
					"name": "bad", "comment": "c", "type": "ipv4_addr", "flags": ["interval", "timeout"], "timeout_ms": 3600000,
					"elements": [
						{"key": "10.0.0.0/8", "expires_ms": 1500, "counter": {"packets": 1, "bytes": 2}},
						{"key": "192.0.2.1", "comment": "x", "timeout_ms": 60000}
					]
				}
			],
			"maps": [
				{
					"name": "ports", "type": "inet_service", "value_type": "verdict", "flags": [],
					"elements": [{"key": "22", "value": "jump sub"}]
				}
			],
			"flowtables": [{"name": "ft", "hook": "ingress", "priority": 0, "devices": []}]
		},
		{"family": "ip", "name": "empty", "chains": [], "sets": [], "maps": [], "flowtables": []}
	]
}`

func compact(t *testing.T, doc string) string {
	t.Helper()
	var b bytes.Buffer
	if err := json.Compact(&b, []byte(doc)); err != nil {
		t.Fatalf("%v in %s", err, doc)
	}
	return b.String()
}

func TestJSON(t *testing.T) {
	for _, tc := range []struct {
		name string
		rs   *model.Ruleset
		want string
	}{
		{"all", sample(), sampleJSON},
		{"no tables", &model.Ruleset{}, `{"schema": 1, "fetched_at": "0001-01-01T00:00:00Z", "tables": []}`},
	} {
		var b strings.Builder
		if err := JSON(&b, tc.rs); err != nil {
			t.Fatal(err)
		}
		if got, want := compact(t, b.String()), compact(t, tc.want); got != want {
			t.Errorf("%s:\ngot  %s\nwant %s", tc.name, got, want)
		}
	}
}

// Any program that may change the firewall can choose the names.
func TestJSONHostileNames(t *testing.T) {
	names := []string{
		"a\x1b[2Jb", "a\nb", "a\x7fb", "a\u009bb", "a\u202eb", "a\u200bb", "a\u2028b", "a\U000e0001b", `a"b\`, "grüße 🔥",
	}
	rs := &model.Ruleset{}
	for _, n := range names {
		rs.Tables = append(rs.Tables, &model.Table{Family: model.FamilyIP, Name: n})
	}
	var b strings.Builder
	if err := JSON(&b, rs); err != nil {
		t.Fatal(err)
	}
	for _, line := range strings.Split(b.String(), "\n") {
		if line != model.Printable(line) {
			t.Errorf("unprintable: %q", line)
		}
	}
	if !strings.Contains(b.String(), "grüße 🔥") {
		t.Error("ordinary text is escaped")
	}
	var got ruleset
	if err := json.Unmarshal([]byte(b.String()), &got); err != nil {
		t.Fatal(err)
	}
	for i, n := range names {
		if got.Tables[i].Name != n {
			t.Errorf("got name %q, want %q", got.Tables[i].Name, n)
		}
	}
}

func TestText(t *testing.T) {
	rs := sample()
	rs.Tables[1].Name = "e\x1b[2Jvil"
	var b strings.Builder
	if err := Text(&b, rs); err != nil {
		t.Fatal(err)
	}
	const want = `# ruleset fetched at 14:00:01 — 2 tables
table inet filter
  chain in { type filter hook input priority 0; policy drop; }
    [4] tcp dport { 22, 80 } counter packets 7 bytes 420 accept comment "counter packets 1 bytes 2 <&>"   # pkts=7 bytes=420
    [5] iifname "nft-tui:off" counter packets 0 bytes 0 drop   # pkts=0 bytes=0
    [6] <expr:socket> accept
  chain sub {}
  chain ing { type filter hook ingress devices = { eth0, eth1 } priority -5; policy accept; }
  flowtable ft { hook ingress priority 0; devices = {  }; }
  set bad { type ipv4_addr; 2 elements }
  map ports { type inet_service : verdict; 1 elements }
  set __set0 { type inet_service; 0 elements }
table ip e[2Jvil
`
	if b.String() != want {
		t.Errorf("got:\n%s\nwant:\n%s", b.String(), want)
	}
}

type full struct{}

var errFull = errors.New("disk full")

func (full) Write([]byte) (int, error) { return 0, errFull }

func TestWriteError(t *testing.T) {
	if err := Text(full{}, sample()); !errors.Is(err, errFull) {
		t.Errorf("Text: got %v", err)
	}
	if err := JSON(full{}, sample()); !errors.Is(err, errFull) {
		t.Errorf("JSON: got %v", err)
	}
}
