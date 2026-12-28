package nft

import (
	"encoding/binary"
	"encoding/hex"
	"errors"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/mdlayher/netlink"
	"golang.org/x/sys/unix"

	"github.com/dobrevit/nft-tui/internal/model"
)

func TestCheckFilter(t *testing.T) {
	for _, ok := range []string{
		"", "tcp dport 22", `iifname "eth0" tcp dport { 22, 80 }`, "ip saddr @banned", "udp dport 1-5", "tcp flags & (syn|ack) == syn",
		`iifname "set;#"`, "ip6 saddr fe80::/10", "ct state new", "meta l4proto != tcp",
	} {
		if err := checkFilter(ok); err != nil {
			t.Errorf("%q: %v", ok, err)
		}
	}
	for _, bad := range []string{
		"tcp dport 1; drop", "tcp dport 1 }", "} {", "{", "tcp dport 1\ndrop", "tcp dport 1 # x", `iifname "x`, `tcp dport 1 \`,
		"meta mark set 1", "tcp dport vmap { 1 : drop }", "tcp dport{1}map{1:2}", `comment "x"`, "$x", "\x1b[0m",
	} {
		if err := checkFilter(bad); !errors.Is(err, ErrBadFilter) {
			t.Errorf("%q: %v", bad, err)
		}
	}
}

func TestCheckFilterExprs(t *testing.T) {
	mark := []string{"limit", "immediate", "meta"}
	if err := checkFilterExprs(slices.Concat([]string{"meta", "cmp", "payload", "lookup"}, mark)); err != nil {
		t.Error(err)
	}
	for _, bad := range []string{"immediate", "counter", "log", "reject", "nat", "queue", "objref", "dynset", "notrack", "connlimit", "new-one"} {
		if err := checkFilterExprs(append([]string{bad}, mark...)); !errors.Is(err, ErrBadFilter) {
			t.Errorf("%q: %v", bad, err)
		}
	}
	if checkFilterExprs(nil) == nil {
		t.Error("no mark")
	}
}

func TestTraceScript(t *testing.T) {
	try, hook := traceScript("x", "udp dport 5")
	if s := strings.Join(try, "\n"); strings.Contains(s, "hook") || !strings.Contains(s, "flags owner") ||
		!strings.HasSuffix(s, "udp dport 5 limit rate 10/second meta nftrace set 1") {
		t.Error(s)
	}
	if s := strings.Join(hook, "\n"); strings.Count(s, "priority -350; policy accept;") != 2 {
		t.Error(s)
	}
	// Connection tracking has happened only by then.
	if _, hook = traceScript("x", "ct state new"); !strings.Contains(hook[0], "priority -199;") {
		t.Error(hook)
	}
	if _, hook = traceScript("x", `iifname "ct"`); !strings.Contains(hook[0], "priority -350;") {
		t.Error(hook)
	}
}

func traceMessage(t *testing.T, kind uint32, attrs func(*netlink.AttributeEncoder)) []byte {
	t.Helper()
	ae := netlink.NewAttributeEncoder()
	ae.ByteOrder = binary.BigEndian
	ae.String(unix.NFTA_TRACE_TABLE, "fw")
	ae.String(unix.NFTA_TRACE_CHAIN, "input")
	ae.Uint32(unix.NFTA_TRACE_ID, 7)
	ae.Uint32(unix.NFTA_TRACE_TYPE, kind)
	attrs(ae)
	data, err := ae.Encode()
	if err != nil {
		t.Fatal(err)
	}
	return append([]byte{unix.NFPROTO_INET, 0, 0, 0}, data...)
}

func TestParseTrace(t *testing.T) {
	names := func(uint32) string { return "eth0" }
	verdict := func(code int32, chain string) func(*netlink.AttributeEncoder) {
		return func(ae *netlink.AttributeEncoder) {
			ae.Nested(unix.NFTA_TRACE_VERDICT, func(ne *netlink.AttributeEncoder) error {
				ne.Uint32(unix.NFTA_VERDICT_CODE, uint32(code))
				if chain != "" {
					ne.String(unix.NFTA_VERDICT_CHAIN, chain)
				}
				return nil
			})
		}
	}
	rule := func(code int32, chain string) func(*netlink.AttributeEncoder) {
		return func(ae *netlink.AttributeEncoder) {
			ae.Uint64(unix.NFTA_TRACE_RULE_HANDLE, 5)
			verdict(code, chain)(ae)
		}
	}
	for i, tc := range []struct {
		kind   uint32
		attrs  func(*netlink.AttributeEncoder)
		want   string
		handle uint64
	}{
		{unix.NFT_TRACETYPE_RULE, rule(0, ""), "drop", 5},
		{unix.NFT_TRACETYPE_RULE, rule(1, ""), "accept", 5},
		{unix.NFT_TRACETYPE_RULE, rule(3|7<<16, ""), "queue", 5},
		{unix.NFT_TRACETYPE_RULE, rule(unix.NFT_CONTINUE, ""), "continue", 5},
		{unix.NFT_TRACETYPE_RULE, rule(unix.NFT_JUMP, "svc"), "jump svc", 5},
		{unix.NFT_TRACETYPE_RULE, rule(unix.NFT_GOTO, "svc"), "goto svc", 5},
		{unix.NFT_TRACETYPE_RULE, rule(unix.NFT_RETURN, ""), "return", 5},
		{unix.NFT_TRACETYPE_RETURN, rule(unix.NFT_RETURN, ""), "return", 5},
		{unix.NFT_TRACETYPE_RULE, verdict(unix.NFT_CONTINUE, ""), TraceEnd, 0},
		{unix.NFT_TRACETYPE_RETURN, verdict(unix.NFT_CONTINUE, ""), TraceEnd, 0},
		{unix.NFT_TRACETYPE_POLICY, func(ae *netlink.AttributeEncoder) { ae.Uint32(unix.NFTA_TRACE_POLICY, 0) }, "drop", 0},
		{unix.NFT_TRACETYPE_POLICY, func(ae *netlink.AttributeEncoder) { ae.Uint32(unix.NFTA_TRACE_POLICY, 1) }, "accept", 0},
	} {
		ev, err := parseTrace(traceMessage(t, tc.kind, tc.attrs), names)
		if err != nil {
			t.Errorf("%d: %v", i, err)
		}
		if ev.Verdict != tc.want || ev.Handle != tc.handle || ev.ID != 7 || ev.Family != model.FamilyINet || ev.Table != "fw" || ev.Chain != "input" || ev.Packet != nil {
			t.Errorf("%d: got %+v, want %q", i, ev, tc.want)
		}
	}
	if _, err := parseTrace(traceMessage(t, 99, func(*netlink.AttributeEncoder) {}), names); err == nil {
		t.Error("type 99")
	}
	if _, err := parseTrace([]byte{1, 2}, names); err == nil {
		t.Error("short message")
	}

	ev, err := parseTrace(traceMessage(t, unix.NFT_TRACETYPE_POLICY, func(ae *netlink.AttributeEncoder) {
		ae.Uint32(unix.NFTA_TRACE_IIF, 2)
		ae.Bytes(unix.NFTA_TRACE_NETWORK_HEADER, unhex("4500001c00000000401100000a0000010a000002"))
		ae.Bytes(unix.NFTA_TRACE_TRANSPORT_HEADER, unhex("0035003600080000"))
	}), names)
	if err != nil || ev.Packet == nil || *ev.Packet != (TracedPacket{In: "eth0", Proto: "udp", Src: "10.0.0.1:53", Dst: "10.0.0.2:54", Length: 28}) {
		t.Errorf("%v %+v", err, ev.Packet)
	}
}

func unhex(s string) []byte {
	b, err := hex.DecodeString(strings.ReplaceAll(s, " ", ""))
	if err != nil {
		panic(err)
	}
	return b
}

func TestDecodePacket(t *testing.T) {
	const (
		v4 = "4500003c 00004000 40 %% 0000 0a000001 0a000002"
		v6 = "60000000 0014 %% 40 fe800000000000000000000000000001 fe800000000000000000000000000002"
	)
	for _, tc := range []struct{ network, proto, l4, want string }{
		{v4, "06", "0016c350 00000000 00000000 5012", "tcp 10.0.0.1:22 10.0.0.2:50000 syn,ack 60"},
		{v4, "06", "0016", "tcp 10.0.0.1 10.0.0.2  60"},
		{v4, "01", "0800", "icmp 10.0.0.1 10.0.0.2 echo-request 60"},
		{v4, "01", "2a00", "icmp 10.0.0.1 10.0.0.2 type 42 60"},
		{v4, "01", "", "icmp 10.0.0.1 10.0.0.2  60"},
		{v4, "2f", "00000000", "proto 47 10.0.0.1 10.0.0.2  60"},
		{v6, "11", "00350036", "udp [fe80::1]:53 [fe80::2]:54  60"},
		{v6, "3a", "8700", "icmpv6 fe80::1 fe80::2 nd-neighbor-solicit 60"},
		{v6, "84", "00010002", "sctp [fe80::1]:1 [fe80::2]:2  60"},
		{"45", "", "", "?    0"},
		{"", "", "", "?    0"},
	} {
		var p TracedPacket
		p.decode(0, nil, unhex(strings.ReplaceAll(tc.network, "%%", tc.proto)), unhex(tc.l4))
		got := strings.Join([]string{p.Proto, p.Src, p.Dst, p.Info}, " ") + " " + strconv.Itoa(p.Length)
		if got != tc.want {
			t.Errorf("got %q, want %q", got, tc.want)
		}
	}
	var p TracedPacket
	p.decode(0, unhex("020000000002 020000000001 0806"), nil, nil)
	if p != (TracedPacket{Proto: "0x0806", Src: "02:00:00:00:00:01", Dst: "02:00:00:00:00:02"}) {
		t.Errorf("%+v", p)
	}
}
