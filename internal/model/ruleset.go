// Package model holds the in-memory representation of an nftables ruleset.
//
// The shape mirrors the kernel object hierarchy (Ruleset → Table → Chain →
// Rule, plus Sets/Maps/FlowTables/Objects under Table). Rules carry both a
// structured Expr list (decoded from netlink via google/nftables) and a
// pre-rendered nft-syntax string for display.
package model

import (
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"maps"
	"slices"
	"strings"
	"time"
)

type Family string

const (
	FamilyIP     Family = "ip"
	FamilyIP6    Family = "ip6"
	FamilyINet   Family = "inet"
	FamilyARP    Family = "arp"
	FamilyBridge Family = "bridge"
	FamilyNetdev Family = "netdev"
)

type Ruleset struct {
	Tables    []*Table
	FetchedAt time.Time
}

type Table struct {
	Family     Family
	Name       string
	Chains     []*Chain
	Sets       []*Set
	FlowTables []*FlowTable
	Counters   []*NamedCounter
	Comment    string
}

type Chain struct {
	Table *Table `json:"-"`
	Name  string

	// Base-chain fields. For regular chains all are zero values and IsBase is false.
	IsBase   bool
	Type     string // "filter" | "nat" | "route"
	Hook     string // "input" | "output" | "forward" | "prerouting" | "postrouting" | "ingress" | "egress"
	Priority int32
	Policy   string   // "accept" | "drop"
	Devices  []string // netdev family, and ingress of inet

	Rules   []*Rule
	Comment string
}

type Rule struct {
	Chain   *Chain `json:"-"`
	Handle  uint64
	Comment string

	// NFT is the canonical nft-syntax form of the rule, produced by our
	// renderer. It is the single source of truth for display.
	NFT string

	// Decoded fields used by the columnar rule list view. Zero-value means
	// "unknown / not present in this rule".
	IIfName string
	OIfName string
	SAddr   string
	DAddr   string
	SPort   string
	DPort   string
	Proto   string // "tcp" | "udp" | "icmp" | "icmpv6" | ""
	CTState string
	Verdict string // "accept" | "drop" | "reject" | "jump X" | ...

	Counter Counter

	// ID tells this rule from any other that ends up with its handle.
	ID RuleID `json:"-"`

	// HasUnknownExpr is true when the renderer encountered at least
	// one expression it couldn't fully decode (and emitted a
	// `<expr:T>` / `<xt-match:N>` placeholder in NFT). Set by
	// nft.convertRule from the RuleRendering. The form editor
	// consults this flag — if any decoded info is missing, opening
	// the structured form would lose the unknown clause on save, so
	// modeEdit falls back to raw mode for those rules.
	HasUnknownExpr bool `json:"-"`

	// Conditional is set if the kernel evaluates anything in the rule that
	// may keep it from being applied to a packet. If it isn't, the rule is
	// known to apply to all.
	Conditional bool `json:"-"`

	// Sets are the sets and maps that the rule uses, anonymous ones included.
	Sets []*Set `json:"-"`

	// SearchKey is a precomputed lower-cased concatenation of every field
	// the filter looks at. Built once at read time (call RebuildSearchKey
	// after constructing a Rule) so per-keystroke substring filtering is
	// allocation-free. Not for display.
	SearchKey string `json:"-"`
}

// OffMark is what we put in front of a rule to disable it. It stays where
// it is, with its counter, and survives saving and reloading the ruleset.
// The kernel allows no colon in the name of an interface, so this never
// matches.
const OffMark = `iifname "nft-tui:off"`

// Disabled reports whether the rule has been disabled with OffMark.
func (r *Rule) Disabled() bool { return strings.HasPrefix(r.NFT, OffMark) }

// RuleID pins down one rule as it was when we read it. A handle doesn't:
// reloading a ruleset file recreates its tables, and handles start over
// from there; `nft replace rule` puts new contents under the old handle.
// The zero value means unknown and matches nothing.
type RuleID struct {
	// Table is the kernel's handle of the table. Never reused.
	Table uint64
	// Sum is a digest of the rule as the kernel stores it, without what
	// changes by itself, such as counters.
	Sum [32]byte
}

// RulesDigest identifies a group of rules: which there are, and what they
// say. Traffic doesn't change it. sums holds RuleID.Sum by rule handle.
func RulesDigest(sums map[uint64][32]byte) [32]byte {
	h := sha256.New()
	for _, handle := range slices.Sorted(maps.Keys(sums)) {
		sum := sums[handle]
		h.Write(binary.BigEndian.AppendUint64(nil, handle))
		h.Write(sum[:])
	}
	return [32]byte(h.Sum(nil))
}

// Digest is the RulesDigest of the chain's rules.
func (c *Chain) Digest() [32]byte { return digestChains(c) }

// Digest is the RulesDigest of all rules in the table.
func (t *Table) Digest() [32]byte { return digestChains(t.Chains...) }

func digestChains(chains ...*Chain) [32]byte {
	sums := map[uint64][32]byte{}
	for _, c := range chains {
		for _, r := range c.Rules {
			sums[r.Handle] = r.ID.Sum
		}
	}
	return RulesDigest(sums)
}

// MergeCountersFrom updates r's Counter from other, computing
// DeltaPackets and DeltaBytes as (new - old). Counter wrap-around is
// guarded against (kernel never wraps a uint64 counter in practice,
// but a rule can be reset).
func (r *Rule) MergeCountersFrom(other *Rule) {
	prev := r.Counter.Packets
	prevBytes := r.Counter.Bytes
	r.Counter.Packets = other.Counter.Packets
	r.Counter.Bytes = other.Counter.Bytes
	r.Counter.Present = other.Counter.Present
	if other.Counter.Packets >= prev {
		r.Counter.DeltaPackets = other.Counter.Packets - prev
	} else {
		r.Counter.DeltaPackets = 0
	}
	if other.Counter.Bytes >= prevBytes {
		r.Counter.DeltaBytes = other.Counter.Bytes - prevBytes
	} else {
		r.Counter.DeltaBytes = 0
	}
}

// RebuildSearchKey recomputes r.SearchKey from r's current field values.
// Call after constructing or modifying a Rule so the filter / search
// path sees fresh content.
func (r *Rule) RebuildSearchKey() {
	var b strings.Builder
	b.Grow(len(r.NFT) + 64)
	fmt.Fprintf(&b, "%d", r.Handle)
	for _, s := range [...]string{
		r.NFT, r.Comment,
		r.IIfName, r.OIfName,
		r.SAddr, r.DAddr,
		r.SPort, r.DPort,
		r.Proto, r.CTState, r.Verdict,
	} {
		b.WriteByte(0)
		b.WriteString(s)
	}
	r.SearchKey = strings.ToLower(b.String())
}

type Counter struct {
	Packets uint64
	Bytes   uint64
	Present bool // whether this rule actually carries a counter

	// Per-tick deltas — packets and bytes accumulated between the last
	// two refreshes. Populated by the in-place merge that happens on
	// every refresh tick; zero on the first observation.
	DeltaPackets uint64
	DeltaBytes   uint64
}

// PPS returns packets-per-second over elapsed. Zero if elapsed is
// non-positive (e.g. the first refresh).
func (c Counter) PPS(elapsed time.Duration) float64 {
	if elapsed <= 0 {
		return 0
	}
	return float64(c.DeltaPackets) / elapsed.Seconds()
}

// BPS returns bytes-per-second over elapsed.
func (c Counter) BPS(elapsed time.Duration) float64 {
	if elapsed <= 0 {
		return 0
	}
	return float64(c.DeltaBytes) / elapsed.Seconds()
}

type Set struct {
	Table   *Table `json:"-"`
	Name    string
	KeyType string

	// IsMap distinguishes a map (key→value) from a plain set (key only).
	IsMap bool
	// DataType is the nft type name of the value side of a map (e.g.
	// "verdict", "mark", "ipv4_addr"). Empty for plain sets.
	DataType string
	// ValueIsVerdict is a convenience flag: true when DataType=="verdict".
	// Such maps are consulted with `<lhs> vmap …`; other maps use `map`.
	ValueIsVerdict bool

	// Anonymous sets are part of a rule (`tcp dport { 22, 80 }`) and
	// can't be changed on their own.
	Anonymous bool

	Flags    SetFlags
	Timeout  time.Duration
	Elements []SetElement
	Size     int
	Comment  string
}

type SetFlags struct {
	Constant bool
	Dynamic  bool
	Interval bool
	Timeout  bool
	Counter  bool
}

type SetElement struct {
	Key string
	// Value is the rendered value side for map elements. Empty for plain
	// sets. For verdict maps this is "accept", "drop", "jump LAN", ...;
	// for data maps it's the formatted value (e.g. "0x42", "10.0.0.1").
	Value string
	// IntervalEnd is true when this element is the sentinel upper bound of
	// an interval-set entry (the lower bound is the previous element).
	IntervalEnd bool
	// Timeout is the element's own timeout, zero if it has the set's.
	Timeout time.Duration
	// TimeoutLeft is the remaining lifetime of a dynamic-set element; zero
	// if the set has no timeout or the element is permanent.
	TimeoutLeft time.Duration
	Counter     Counter
	Comment     string
}

// NFT returns the element as it would be written in `add element`. The
// remaining lifetime is left out, so adding it restarts its timeout.
func (el *SetElement) NFT() string {
	var b strings.Builder
	b.WriteString(el.Key)
	if el.Timeout > 0 {
		b.WriteString(" timeout " + FormatDuration(el.Timeout))
	}
	if el.Comment != "" {
		b.WriteString(` comment "` + strings.ReplaceAll(el.Comment, `"`, "'") + `"`)
	}
	if el.Value != "" {
		b.WriteString(" : " + el.Value)
	}
	return b.String()
}

// FormatDuration formats d the way nft does: 1h30m, 1d, 500ms.
func FormatDuration(d time.Duration) string {
	var b strings.Builder
	for _, u := range []struct {
		d time.Duration
		s string
	}{{24 * time.Hour, "d"}, {time.Hour, "h"}, {time.Minute, "m"}, {time.Second, "s"}, {time.Millisecond, "ms"}} {
		if n := d / u.d; n > 0 {
			fmt.Fprintf(&b, "%d%s", n, u.s)
			d -= n * u.d
		}
	}
	return b.String()
}

type FlowTable struct {
	Table    *Table `json:"-"`
	Name     string
	Hook     string
	Priority int32
	Devices  []string
}

type NamedCounter struct {
	Table   *Table `json:"-"`
	Name    string
	Counter Counter
}
