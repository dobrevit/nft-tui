package nft

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"regexp"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/mdlayher/netlink"
	"golang.org/x/sys/unix"

	"github.com/dobrevit/nft-tui/internal/model"
)

// Tracing shows which rules a packet meets. The kernel reports that for
// packets marked with `meta nftrace set 1`, which rules in a table of our
// own do. The table belongs to an nft process: the kernel removes it when
// that ends, and that ends when we do, whatever the reason.

// TraceTable returns the name of the inet table that we make for tracing.
func TraceTable() string { return fmt.Sprintf("nft_tui_trace_%d", os.Getpid()) }

// TraceRate limits how many packets are picked per second and direction.
const TraceRate = 10

// TraceEnd is the verdict of a packet that no rule stopped in a chain. In a
// base chain, one with the policy follows.
const TraceEnd = "end"

// TraceEvent is a rule that matched a packet, or what happened to it at the
// end of a chain.
type TraceEvent struct {
	ID     uint32 // of the packet, among those at about the same time
	At     time.Time
	Family model.Family
	Table  string
	Chain  string
	Handle uint64 // of the rule, or 0
	// Verdict is "accept", "drop", "continue", "jump x", TraceEnd, …
	Verdict string
	// Packet is set in some of the events for a packet, the first included.
	Packet *TracedPacket
}

// TracedPacket is what the headers of a packet say.
type TracedPacket struct {
	In, Out  string // interfaces
	Proto    string
	Src, Dst string // with ports, if it has some
	Info     string // TCP flags, ICMP type
	Length   int
}

// Trace is a running trace.
type Trace struct {
	// Events is closed when the trace ends.
	Events <-chan TraceEvent

	conn   *netlink.Conn
	owner  *exec.Cmd // nil if there is no table
	input  io.WriteCloser
	exited chan struct{} // closed when owner did
	once   sync.Once
	done   chan struct{} // closed by Stop
	lost   atomic.Bool
}

// Lost reports whether there were more events than we could read, so that
// some are missing.
func (t *Trace) Lost() bool { return t.lost.Load() }

// ErrBadFilter means that a filter for a trace does something else than
// matching packets.
var ErrBadFilter = errors.New("the filter may only match packets")

var (
	filterWords = []string{"set", "map", "vmap", "comment"} // never in a match
	filterExprs = []string{
		"meta", "payload", "cmp", "lookup", "bitwise", "byteorder", "range", "ct", "fib", "exthdr",
		"socket", "osf", "rt", "hash", "numgen", "xfrm", "tunnel", "limit", "immediate",
	}
	ctWord = regexp.MustCompile(`\bct\b`)
)

// checkFilter refuses a filter that is more than part of a rule. What it does
// there is for checkFilterExprs.
func checkFilter(filter string) error {
	plain := quoted.ReplaceAllString(filter, `""`)
	if model.Printable(filter) != filter || strings.Count(plain, `"`)%2 != 0 || strings.ContainsAny(plain, ";#\\$`'") {
		return fmt.Errorf("%w: it has characters that don't belong there", ErrBadFilter)
	}
	depth := 0
	for _, r := range plain {
		switch r {
		case '{':
			depth++
		case '}':
			depth--
		}
		if depth < 0 {
			break
		}
	}
	if depth != 0 {
		return fmt.Errorf("%w: unbalanced braces", ErrBadFilter)
	}
	for _, word := range strings.FieldsFunc(plain, func(r rune) bool { return strings.ContainsRune(" {},", r) }) {
		if slices.Contains(filterWords, word) {
			return fmt.Errorf("%w, without %q", ErrBadFilter, word)
		}
	}
	return nil
}

// checkFilterExprs looks at what the kernel made of a rule that marks what a
// filter matches. The mark is the only thing it may set.
func checkFilterExprs(exprs []string) error {
	marks := 0
	for _, name := range exprs {
		if !slices.Contains(filterExprs, name) {
			return fmt.Errorf("%w, without %q", ErrBadFilter, name)
		}
		if name == "immediate" {
			marks++
		}
	}
	if marks != 1 {
		return fmt.Errorf("%w, without a verdict", ErrBadFilter)
	}
	return nil
}

// traceScript returns the commands that set up the table: first with a chain
// that no packet passes, then with those that some do.
func traceScript(table, filter string) (try, hook []string) {
	// Before all rules, but after defragmentation. Connection tracking
	// comes later, so a filter on that has to wait for it.
	priority := -350
	if ctWord.MatchString(quoted.ReplaceAllString(filter, "")) {
		priority = -199
	}
	rule := strings.TrimSpace(fmt.Sprintf("%s limit rate %d/second meta nftrace set 1", filter, TraceRate))
	try = []string{
		fmt.Sprintf("add table inet %s { flags owner; }", table),
		fmt.Sprintf("add chain inet %s try", table),
		fmt.Sprintf("add rule inet %s try %s", table, rule),
	}
	for _, name := range []string{"prerouting", "output"} {
		hook = append(hook,
			fmt.Sprintf("add chain inet %s %s { type filter hook %s priority %d; policy accept; }", table, name, name, priority),
			fmt.Sprintf("add rule inet %s %s %s", table, name, rule))
	}
	return try, hook
}

// StartTrace reports the way of packets that filter matches through the
// ruleset, or of any packets if it is "". If listen is set, it leaves the
// ruleset alone and reports packets that some rule there marks.
func (c *Committer) StartTrace(ctx context.Context, filter string, listen bool) (*Trace, error) {
	filter = strings.TrimSpace(filter)
	table := TraceTable()
	try, hook := traceScript(table, filter)
	if !listen {
		if err := checkFilter(filter); err != nil {
			return nil, err
		}
		if err := c.checkScript(ctx, []byte(strings.Join(slices.Concat(try, hook), "\n")+"\n")); err != nil {
			said := nftSays(err)
			if strings.Contains(said, "Operation not supported") {
				said += " (tracing needs Linux 5.12 or later)"
			}
			return nil, errors.New(said)
		}
	}

	conn, err := netlink.Dial(unix.NETLINK_NETFILTER, &netlink.Config{Groups: 1 << (unix.NFNLGRP_NFTRACE - 1)})
	if err != nil {
		return nil, fmt.Errorf("open netlink: %w", err)
	}
	_ = conn.SetReadBuffer(1 << 20)
	events := make(chan TraceEvent, 256)
	t := &Trace{Events: events, conn: conn, done: make(chan struct{})}
	if !listen {
		if err := t.setUp(ctx, c.bin(), table, try, hook); err != nil {
			t.Stop()
			return nil, err
		}
	}
	go t.read(events)
	slog.Info("trace started", "filter", filter, "listen", listen)
	return t, nil
}

// setUp starts the process that owns the table, and has it make that.
func (t *Trace) setUp(ctx context.Context, bin, table string, try, hook []string) error {
	owner := exec.Command(bin, "-i")                   // lives longer than ctx
	owner.Env = append(os.Environ(), "HOME=/dev/null") // no history file
	var said lockedBuffer
	owner.Stdout, owner.Stderr = &said, &said
	input, err := owner.StdinPipe()
	if err != nil {
		return err
	}
	if err := owner.Start(); err != nil {
		return err
	}
	t.owner, t.input, t.exited = owner, input, make(chan struct{})
	go func() {
		// Without it there is no table, so nothing to wait for.
		_ = owner.Wait()
		close(t.exited)
		_ = t.conn.Close()
	}()

	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	run := func(commands []string, chains ...string) (map[string][]string, error) {
		if _, err := io.WriteString(input, strings.Join(commands, "\n")+"\n"); err != nil {
			return nil, fmt.Errorf("nft -i: %w %s", err, said.String())
		}
		for {
			exprs, err := traceRules(table)
			if err != nil {
				return nil, err
			}
			if !slices.ContainsFunc(chains, func(name string) bool { return exprs[name] == nil }) {
				return exprs, nil
			}
			select {
			case <-t.exited:
				return nil, fmt.Errorf("nft -i ended: %s", nftSays(errors.New(said.String())))
			case <-ctx.Done():
				return nil, fmt.Errorf("can't make a table for tracing: %s", nftSays(errors.New(said.String())))
			case <-time.After(10 * time.Millisecond):
			}
		}
	}
	exprs, err := run(try, "try")
	if err != nil {
		return err
	}
	if err := checkFilterExprs(exprs["try"]); err != nil {
		return err
	}
	_, err = run(hook, "prerouting", "output")
	return err
}

// traceRules returns the expressions of the rule in each chain of table.
func traceRules(table string) (map[string][]string, error) {
	rules, err := dumpRules()
	if err != nil {
		return nil, err
	}
	out := map[string][]string{}
	for key, r := range rules { //nolint:gocritic // small enough
		if key.table == table {
			out[r.chain] = append(out[r.chain], r.exprs...)
		}
	}
	return out, nil
}

// Stop ends the trace and removes its table.
func (t *Trace) Stop() {
	t.once.Do(func() {
		close(t.done)
		if t.owner != nil {
			_ = t.input.Close()
			kill := time.AfterFunc(time.Second, func() { _ = t.owner.Process.Kill() })
			<-t.exited
			kill.Stop()
		}
		_ = t.conn.Close()
		slog.Info("trace stopped")
	})
}

func (t *Trace) read(events chan<- TraceEvent) {
	defer close(events)
	names := interfaceNames{}
	for {
		msgs, err := t.conn.Receive()
		if errors.Is(err, unix.ENOBUFS) {
			t.lost.Store(true)
			continue
		}
		if err != nil {
			select {
			case <-t.done:
			default:
				slog.Warn("trace ended", "err", err.Error())
			}
			return
		}
		for _, m := range msgs {
			if m.Header.Type != unix.NFNL_SUBSYS_NFTABLES<<8|unix.NFT_MSG_TRACE {
				continue
			}
			ev, err := parseTrace(m.Data, names.get)
			if err != nil {
				slog.Warn("trace: bad message", "err", err.Error())
				continue
			}
			select {
			case events <- ev:
			case <-t.done:
				return
			}
		}
	}
}

// lockedBuffer collects the output of a process while it runs.
type lockedBuffer struct {
	mu sync.Mutex
	b  strings.Builder
}

func (l *lockedBuffer) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.Write(p)
}

func (l *lockedBuffer) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.String()
}

// interfaceNames remembers the names of interfaces by index.
type interfaceNames map[uint32]string

func (n interfaceNames) get(index uint32) string {
	if name, ok := n[index]; ok {
		return name
	}
	name := fmt.Sprintf("#%d", index)
	if i, err := net.InterfaceByIndex(int(index)); err == nil {
		name = i.Name
	}
	n[index] = name
	return name
}

// --- decoding ----------------------------------------------------------------

func parseTrace(data []byte, interfaceName func(uint32) string) (TraceEvent, error) {
	ev := TraceEvent{At: time.Now()}
	var (
		kind, policy uint32
		verdict      string
		nfproto      uint32
		network, l4  []byte
		link         []byte
		p            TracedPacket
	)
	family, err := decode(data, func(ad *netlink.AttributeDecoder) {
		switch ad.Type() {
		case unix.NFTA_TRACE_TABLE:
			ev.Table = ad.String()
		case unix.NFTA_TRACE_CHAIN:
			ev.Chain = ad.String()
		case unix.NFTA_TRACE_RULE_HANDLE:
			ev.Handle = ad.Uint64()
		case unix.NFTA_TRACE_TYPE:
			kind = ad.Uint32()
		case unix.NFTA_TRACE_VERDICT:
			ad.Nested(func(nad *netlink.AttributeDecoder) error {
				verdict = traceVerdict(nad)
				return nil
			})
		case unix.NFTA_TRACE_ID:
			ev.ID = ad.Uint32()
		case unix.NFTA_TRACE_LL_HEADER:
			link = ad.Bytes()
		case unix.NFTA_TRACE_NETWORK_HEADER:
			network = ad.Bytes()
		case unix.NFTA_TRACE_TRANSPORT_HEADER:
			l4 = ad.Bytes()
		case unix.NFTA_TRACE_IIF:
			p.In = interfaceName(ad.Uint32())
		case unix.NFTA_TRACE_OIF:
			p.Out = interfaceName(ad.Uint32())
		case unix.NFTA_TRACE_NFPROTO:
			nfproto = ad.Uint32()
		case unix.NFTA_TRACE_POLICY:
			policy = ad.Uint32()
		}
	})
	if err != nil {
		return ev, err
	}
	ev.Family = family
	switch kind {
	case unix.NFT_TRACETYPE_RULE, unix.NFT_TRACETYPE_RETURN:
		// Which of the two the end of a chain is depends on the kernel.
		ev.Verdict = verdict
		if ev.Handle == 0 {
			ev.Verdict = TraceEnd
		}
	case unix.NFT_TRACETYPE_POLICY:
		ev.Handle = 0
		ev.Verdict = "accept"
		if policy == 0 { // NF_DROP
			ev.Verdict = "drop"
		}
	default:
		return ev, fmt.Errorf("unknown trace type %d", kind)
	}
	if network != nil || link != nil {
		p.decode(nfproto, link, network, l4)
		ev.Packet = &p
	}
	return ev, nil
}

func traceVerdict(ad *netlink.AttributeDecoder) string {
	var code int32
	chain := ""
	for ad.Next() {
		switch ad.Type() {
		case unix.NFTA_VERDICT_CODE:
			code = int32(ad.Uint32()) //nolint:gosec // it is signed
		case unix.NFTA_VERDICT_CHAIN:
			chain = ad.String()
		}
	}
	switch code {
	case unix.NFT_CONTINUE, unix.NFT_BREAK:
		return "continue"
	case unix.NFT_JUMP:
		return "jump " + chain
	case unix.NFT_GOTO:
		return "goto " + chain
	case unix.NFT_RETURN:
		return "return"
	}
	switch code & 0xff { // the rest is an errno or a queue number
	case 0:
		return "drop"
	case 1:
		return "accept"
	case 2:
		return "stolen"
	case 3:
		return "queue"
	}
	return fmt.Sprintf("verdict %d", code)
}

func (p *TracedPacket) decode(nfproto uint32, link, network, l4 []byte) {
	var src, dst netip.Addr
	var proto int
	switch {
	case len(network) >= 20 && network[0]>>4 == 4 && nfproto != unix.NFPROTO_IPV6:
		src, dst = netip.AddrFrom4([4]byte(network[12:16])), netip.AddrFrom4([4]byte(network[16:20]))
		proto = int(network[9])
		p.Length = int(binary.BigEndian.Uint16(network[2:]))
	case len(network) >= 40 && network[0]>>4 == 6:
		src, dst = netip.AddrFrom16([16]byte(network[8:24])), netip.AddrFrom16([16]byte(network[24:40]))
		proto = int(network[6])
		p.Length = 40 + int(binary.BigEndian.Uint16(network[4:]))
	default:
		p.Proto = "?"
		if len(link) >= 14 {
			p.Proto = fmt.Sprintf("0x%04x", binary.BigEndian.Uint16(link[12:]))
			p.Dst, p.Src = net.HardwareAddr(link[:6]).String(), net.HardwareAddr(link[6:12]).String()
		}
		return
	}
	p.Src, p.Dst = src.String(), dst.String()
	ports := func() {
		if len(l4) >= 4 {
			p.Src = netip.AddrPortFrom(src, binary.BigEndian.Uint16(l4)).String()
			p.Dst = netip.AddrPortFrom(dst, binary.BigEndian.Uint16(l4[2:])).String()
		}
	}
	switch proto {
	case unix.IPPROTO_TCP:
		p.Proto = "tcp"
		ports()
		if len(l4) >= 14 {
			var flags []string
			for i, name := range []string{"fin", "syn", "rst", "psh", "ack", "urg", "ecn", "cwr"} {
				if l4[13]&(1<<i) != 0 {
					flags = append(flags, name)
				}
			}
			p.Info = strings.Join(flags, ",")
		}
	case unix.IPPROTO_UDP:
		p.Proto = "udp"
		ports()
	case unix.IPPROTO_SCTP:
		p.Proto = "sctp"
		ports()
	case unix.IPPROTO_ICMP:
		p.Proto = "icmp"
		p.Info = icmpType(l4, icmpTypes)
	case unix.IPPROTO_ICMPV6:
		p.Proto = "icmpv6"
		p.Info = icmpType(l4, icmpv6Types)
	default:
		p.Proto = fmt.Sprintf("proto %d", proto)
	}
}

var (
	icmpTypes = map[byte]string{
		0: "echo-reply", 3: "destination-unreachable", 5: "redirect", 8: "echo-request", 11: "time-exceeded",
	}
	icmpv6Types = map[byte]string{
		1: "destination-unreachable", 2: "packet-too-big", 3: "time-exceeded", 128: "echo-request", 129: "echo-reply",
		133: "nd-router-solicit", 134: "nd-router-advert", 135: "nd-neighbor-solicit", 136: "nd-neighbor-advert",
	}
)

func icmpType(header []byte, names map[byte]string) string {
	if len(header) == 0 {
		return ""
	}
	if name, ok := names[header[0]]; ok {
		return name
	}
	return fmt.Sprintf("type %d", header[0])
}
