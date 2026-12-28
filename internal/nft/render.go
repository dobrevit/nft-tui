// Package nft is the adapter between the kernel (via google/nftables netlink)
// and our internal model.
//
// render.go owns the binary-AST → nft-text rendering. The kernel exposes a
// rule as a sequence of `expr.Any` instructions operating on a small register
// file; we fold that sequence into an nft-syntax statement.
//
// We deliberately recognise only the cases we can render faithfully. Any
// expression we don't fully understand is emitted as a `<expr:Type>` token so
// the operator can see the rule is more complex than the form-friendly view
// suggests and drop to raw mode.
package nft

import (
	"encoding/binary"
	"fmt"
	"net"
	"net/netip"
	"regexp"
	"strings"

	"github.com/google/nftables"
	"github.com/google/nftables/expr"
	"golang.org/x/sys/unix"

	"github.com/dobrevit/nft-tui/internal/model"
)

// RuleRendering is the output of rendering one rule.
type RuleRendering struct {
	// NFT is the canonical nft-syntax representation.
	NFT string

	// The decoded "well-known" fields, populated when the renderer
	// recognises them. These power the columnar list view.
	IIfName string
	OIfName string
	SAddr   string
	DAddr   string
	SPort   string
	DPort   string
	Proto   string
	CTState string
	Verdict string

	// CounterPackets / CounterBytes are non-zero only if the rule carries
	// a `counter` statement.
	CounterPackets uint64
	CounterBytes   uint64
	HasCounter     bool

	// HasUnknownExpr is set when at least one expression in the rule
	// did not match a renderer case and was emitted as a `<expr:T>`
	// placeholder. The UI checks this when deciding whether to open
	// the structured form (the form can't faithfully represent the
	// rule if any decoded info is missing) vs the raw editor.
	HasUnknownExpr bool
}

// Stable identifiers for the contents of a netlink register, used as
// the discriminator on regInfo.kind. Keep these in sync with the
// metaKeyInfo / payloadInfo / ctKeyInfo constructors below.
const (
	kindMetaIIFName  = "meta-iifname"
	kindMetaOIFName  = "meta-oifname"
	kindMetaL4Proto  = "meta-l4proto"
	kindMetaNFProto  = "meta-nfproto"
	kindCTState      = "ct-state"
	kindIPSAddr      = "ip-saddr"
	kindIPDAddr      = "ip-daddr"
	kindIP6SAddr     = "ip6-saddr"
	kindIP6DAddr     = "ip6-daddr"
	kindTransportSrc = "transport-sport"
	kindTransportDst = "transport-dport"
	kindMetaMark     = "meta-mark"
	kindCTMark       = "ct-mark"
)

// Network-header layouts, named as nft's `meta nfproto` spells them.
const (
	famIPv4 = "ipv4"
	famIPv6 = "ipv6"
)

// regInfo describes the meaning of a value currently held in a netlink
// register. The renderer fills this in on "load" expressions (Meta, Payload,
// Ct, Bitwise) and consumes it on Cmp/Lookup.
type regInfo struct {
	// kind is a short identifier like kindMetaIIFName, kindIPSAddr, kindCTState.
	kind string
	// label is the nft-text fragment used on the left of a comparison,
	// e.g. `iifname`, `ip saddr`, `tcp dport`, `ct state`.
	label string
	// mask, if non-nil, was applied to this register by a preceding Bitwise
	// expression. Used to turn `ip saddr == 10.0.0.0 mask 255.255.255.0`
	// into `ip saddr 10.0.0.0/24`.
	mask []byte
	// prefixBits is set for IPv4/IPv6 payload loads of length < address
	// width. nft optimises e.g. `ip saddr 10.0.0.0/24` into a 3-byte
	// payload load + 3-byte cmp; this field records the implicit prefix.
	prefixBits int
}

// ruleRenderer is the working state for one rule's translation. Each
// expression type has its own handle* method; RenderRule is the
// dispatch loop.
//
// The contract that matters: the text we produce is fed back to
// `replace rule` when the operator edits a rule, so it must either mean
// exactly what the kernel rule means or be something nft refuses to
// parse. A clause we can't express is therefore never dropped — it is
// emitted as a `<...>` placeholder, which is both visible to the
// operator and a syntax error to nft.
type ruleRenderer struct {
	out  RuleRendering
	regs map[uint32]regInfo
	// parts holds the statement fragments in kernel order. Order is
	// significant: `counter tcp dport 22` counts every packet, while
	// `tcp dport 22 counter` counts only matching ones.
	parts []string
	// unread is the set of registers loaded but not yet consumed. A
	// leftover means we failed to render part of a concatenation.
	unread map[uint32]bool
	// transport is the L4 proto established by a `meta l4proto` cmp.
	transport string
	// family is "ipv4"/"ipv6" when the table family or an nfproto
	// guard pins the network header layout, else "".
	family string
	// nfprotoAt / l4protoAt index the most recent implicit-looking
	// guard in parts, or -1. nft generates these guards itself ahead
	// of `ip saddr` / `tcp dport`, so we blank them when such a match
	// follows directly, and leave them in place otherwise.
	nfprotoAt int
	l4protoAt int
	// sets is the per-table set index for anonymous-set inlining.
	sets map[string]*model.Set
}

// placeholderRE recognises the `<word…>` tokens used for anything we
// can't render faithfully. The `<` / `<=` operators are always followed
// by a space, `=` or digit, so they don't match.
var placeholderRE = regexp.MustCompile(`<[a-z]`)

// HasPlaceholder reports whether rendered nft text contains a clause
// the renderer couldn't express.
func HasPlaceholder(nft string) bool { return placeholderRE.MatchString(nft) }

// RenderRule walks the expression list and produces an nft-text statement
// plus decoded fields. It never returns an error: anything it cannot decode
// is surfaced as a `<expr:...>` token in the rendered text, and
// HasUnknownExpr is set.
//
// sets is the per-table set index; used to inline anonymous-set lookups
// (`@__set0`) as `{ a, b, c }`. Pass a nil or empty map if no inlining is
// desired.
func RenderRule(r *nftables.Rule, sets map[string]*model.Set) RuleRendering {
	rr := &ruleRenderer{
		regs:      map[uint32]regInfo{},
		unread:    map[uint32]bool{},
		nfprotoAt: -1,
		l4protoAt: -1,
		sets:      sets,
	}
	if r.Table != nil {
		switch r.Table.Family {
		case nftables.TableFamilyIPv4:
			rr.family = famIPv4
		case nftables.TableFamilyIPv6:
			rr.family = famIPv6
		}
	}
	for _, e := range r.Exprs {
		rr.handleExpr(e)
	}
	return rr.finalize()
}

// finalize joins the fragments into the final nft text.
func (r *ruleRenderer) finalize() RuleRendering {
	if len(r.unread) > 0 {
		r.parts = append(r.parts, "<expr:unrendered-load>")
	}
	kept := r.parts[:0]
	for _, p := range r.parts {
		if p != "" {
			kept = append(kept, p)
		}
	}
	r.out.NFT = strings.Join(kept, " ")
	if HasPlaceholder(r.out.NFT) {
		r.out.HasUnknownExpr = true
	}
	return r.out
}

// emitMatch appends a match fragment, blanking a directly preceding
// nfproto guard that nft would regenerate for it.
func (r *ruleRenderer) emitMatch(text string) {
	if r.nfprotoAt >= 0 {
		if (r.family == famIPv4 && strings.HasPrefix(text, "ip ")) ||
			(r.family == famIPv6 && strings.HasPrefix(text, "ip6 ")) {
			r.parts[r.nfprotoAt] = ""
		}
		r.nfprotoAt = -1
	}
	r.parts = append(r.parts, text)
}

// emitAction appends a statement. Statements can have side effects
// (counters, limits, logs), so guards before them must stay put.
func (r *ruleRenderer) emitAction(text string) {
	r.nfprotoAt = -1
	r.l4protoAt = -1
	r.parts = append(r.parts, text)
}

// load records what a register now holds.
func (r *ruleRenderer) load(reg uint32, info regInfo) {
	if r.unread[reg] {
		// Overwritten before anything read it.
		r.emitAction("<expr:unrendered-load>")
	}
	r.regs[reg] = info
	r.unread[reg] = true
}

// read returns a register's contents and marks it consumed.
func (r *ruleRenderer) read(reg uint32) (regInfo, bool) {
	info, ok := r.regs[reg]
	delete(r.unread, reg)
	return info, ok
}

// handleExpr dispatches one expression to its specific handler.
func (r *ruleRenderer) handleExpr(e expr.Any) {
	switch x := e.(type) {
	case *expr.Meta:
		if x.SourceRegister {
			r.handleMarkSet("meta", x.Register, x.Key == expr.MetaKeyMARK)
			return
		}
		r.load(x.Register, metaKeyInfo(x.Key))
	case *expr.Payload:
		if x.OperationType == expr.PayloadWrite {
			r.read(x.SourceRegister)
			r.emitAction("<expr:payload-set>")
			return
		}
		r.load(x.DestRegister, payloadInfo(r.family, x.Base, x.Offset, x.Len))
	case *expr.Ct:
		if x.SourceRegister {
			r.handleMarkSet("ct", x.Register, x.Key == expr.CtKeyMARK)
			return
		}
		info := ctKeyInfo(x.Key)
		if x.OptDirection {
			info = regInfo{kind: "ct-direction", label: fmt.Sprintf("ct <direction=%d key=%d>", x.Direction, x.Key)}
		}
		r.load(x.Register, info)
	case *expr.Bitwise:
		r.handleBitwise(x)
	case *expr.Cmp:
		r.handleCmp(x)
	case *expr.Range:
		r.handleRange(x)
	case *expr.Lookup:
		r.handleLookup(x)
	case *expr.Counter:
		r.handleCounter(x)
	case *expr.Log:
		r.emitAction(renderLog(x))
	case *expr.Verdict:
		v := renderVerdict(x)
		r.out.Verdict = v
		r.emitAction(v)
	case *expr.Immediate:
		// Immediate loads a constant for a later statement (NAT
		// address, mark value). We don't decode those yet.
		r.emitAction("<expr:immediate>")
	case *expr.Reject:
		r.emitAction(renderReject(x, r.family))
	case *expr.Limit:
		r.emitAction(renderLimit(x))
	case *expr.Quota:
		r.emitAction(renderQuota(x))
	case *expr.NAT:
		r.emitAction(renderNAT(x))
	case *expr.Masq:
		r.emitAction(renderMasq(x))
	case *expr.Redir:
		if x.RegisterProtoMin != 0 || x.RegisterProtoMax != 0 || x.Flags != 0 {
			r.emitAction("redirect <expr:redirect-args>")
			return
		}
		r.emitAction("redirect")
	case *expr.Match:
		r.emitMatch(fmt.Sprintf("<xt-match:%s>", filterIdent(x.Name)))
	case *expr.Target:
		r.emitAction(fmt.Sprintf("<xt-target:%s>", filterIdent(x.Name)))
	default:
		r.emitAction(fmt.Sprintf("<expr:%s>",
			strings.ToLower(strings.TrimPrefix(fmt.Sprintf("%T", e), "*expr."))))
	}
}

// handleMarkSet renders `meta mark set ct mark` and its mirror image,
// the only register-to-register statements we can express.
func (r *ruleRenderer) handleMarkSet(verb string, reg uint32, isMark bool) {
	src, ok := r.read(reg)
	if ok && isMark && src.mask == nil &&
		(src.kind == kindMetaMark || src.kind == kindCTMark) {
		r.emitAction(fmt.Sprintf("%s mark set %s", verb, src.label))
		return
	}
	r.emitAction(fmt.Sprintf("<expr:%s-set>", verb))
}

// handleBitwise records a mask applied to a previously-loaded register,
// used by Cmp to render `ip saddr 10.0.0.0/24` and `ct state {…}`.
func (r *ruleRenderer) handleBitwise(x *expr.Bitwise) {
	src, ok := r.read(x.SourceRegister)
	if !ok || src.mask != nil || !allZero(x.Xor) {
		r.load(x.DestRegister, regInfo{kind: "bitwise", label: "<expr:bitwise>"})
		return
	}
	src.mask = append([]byte{}, x.Mask...)
	r.load(x.DestRegister, src)
}

// handleCmp emits a match line (or, for special patterns, mutates
// renderer state without emitting).
func (r *ruleRenderer) handleCmp(x *expr.Cmp) {
	info, ok := r.read(x.Register)
	if !ok {
		r.emitMatch(fmt.Sprintf("<expr:cmp reg=%d>", x.Register))
		return
	}
	if info.kind == kindCTState {
		r.cmpCTState(info, x)
		return
	}
	if r.cmpL4Proto(info, x) {
		return
	}
	if r.cmpNFProto(info, x) {
		return
	}
	r.cmpGeneric(info, x)
}

// cmpCTState handles conntrack state, which nft encodes either as
// load → mask → cmp against zero, or as a direct compare.
func (r *ruleRenderer) cmpCTState(info regInfo, x *expr.Cmp) {
	text := "<expr:ct-state>"
	switch {
	case info.mask == nil && len(x.Data) == 4 && (x.Op == expr.CmpOpEq || x.Op == expr.CmpOpNeq):
		text = formatCTState(binary.NativeEndian.Uint32(x.Data))
		if x.Op == expr.CmpOpNeq {
			text = "!= " + text
		}
	case len(info.mask) == 4 && allZero(x.Data) && x.Op == expr.CmpOpNeq:
		text = formatCTState(binary.NativeEndian.Uint32(info.mask))
	case len(info.mask) == 4 && allZero(x.Data) && x.Op == expr.CmpOpEq:
		// `ct state ! a,b` — true when none of the bits are set.
		text = "! " + strings.Trim(formatCTState(binary.NativeEndian.Uint32(info.mask)), "{ }")
	}
	r.out.CTState = text
	r.emitMatch("ct state " + text)
}

// cmpL4Proto turns `meta l4proto = N` into the transport context. The
// match is emitted, and only blanked again if a port match for the same
// protocol follows directly (nft then regenerates it). Dropping it
// unconditionally would turn `meta l4proto tcp accept` into `accept`.
func (r *ruleRenderer) cmpL4Proto(info regInfo, x *expr.Cmp) bool {
	if info.kind != kindMetaL4Proto || info.mask != nil || x.Op != expr.CmpOpEq || len(x.Data) != 1 {
		return false
	}
	r.transport = l4protoName(x.Data[0])
	r.emitMatch("meta l4proto " + r.transport)
	r.l4protoAt = len(r.parts) - 1
	return true
}

// cmpNFProto emits `meta nfproto = ipv4|ipv6`; emitMatch blanks it again
// when the next match is of that ip family.
func (r *ruleRenderer) cmpNFProto(info regInfo, x *expr.Cmp) bool {
	if info.kind != kindMetaNFProto || info.mask != nil || x.Op != expr.CmpOpEq || len(x.Data) != 1 {
		return false
	}
	r.family = nfprotoName(x.Data[0])
	r.emitMatch("meta nfproto " + r.family)
	r.nfprotoAt = len(r.parts) - 1
	return true
}

// cmpGeneric is the fallback for "real" Cmp matches. Emits "lhs op rhs"
// and captures decoded fields into the columnar-view fields of out.
func (r *ruleRenderer) cmpGeneric(info regInfo, x *expr.Cmp) {
	lhs := r.matchLabel(info)
	op := cmpOp(x.Op)
	rhs, masked := formatCmpData(info, x.Op, x.Data)
	if masked != "" {
		lhs += " & " + masked
		if op == "" {
			op = "=="
		}
	}
	if op != "" {
		rhs = op + " " + rhs
	}
	r.capture(info.kind, rhs)
	r.emitMatch(lhs + " " + rhs)
}

// handleRange renders `lhs lo-hi` / `lhs != lo-hi`.
func (r *ruleRenderer) handleRange(x *expr.Range) {
	info, ok := r.read(x.Register)
	if !ok || info.mask != nil || (x.Op != expr.CmpOpEq && x.Op != expr.CmpOpNeq) {
		r.emitMatch("<expr:range>")
		return
	}
	lo, okLo := formatScalar(info, x.FromData)
	hi, okHi := formatScalar(info, x.ToData)
	if !okLo || !okHi {
		r.emitMatch("<expr:range>")
		return
	}
	rhs := lo + "-" + hi
	if x.Op == expr.CmpOpNeq {
		rhs = "!= " + rhs
	}
	lhs := r.matchLabel(info)
	r.capture(info.kind, rhs)
	r.emitMatch(lhs + " " + rhs)
}

// matchLabel renders the left side of a match. For port loads it applies
// the transport context and drops the now-redundant l4proto guard.
func (r *ruleRenderer) matchLabel(info regInfo) string {
	if info.kind != kindTransportSrc && info.kind != kindTransportDst {
		return info.label
	}
	if !hasPorts(r.transport) {
		return transportLabel(info.kind, "")
	}
	if r.l4protoAt >= 0 {
		r.parts[r.l4protoAt] = ""
		r.l4protoAt = -1
	}
	r.out.Proto = r.transport
	return transportLabel(info.kind, r.transport)
}

// capture stores a rendered right-hand side for the columnar view. The
// operator is part of the text: showing `!= 10.0.0.0/8` as `10.0.0.0/8`
// would state the opposite of what the rule does.
func (r *ruleRenderer) capture(kind, rhs string) {
	var field *string
	switch kind {
	case kindIPSAddr, kindIP6SAddr:
		field = &r.out.SAddr
	case kindIPDAddr, kindIP6DAddr:
		field = &r.out.DAddr
	case kindMetaIIFName:
		field = &r.out.IIfName
		rhs = strings.ReplaceAll(rhs, `"`, "")
	case kindMetaOIFName:
		field = &r.out.OIfName
		rhs = strings.ReplaceAll(rhs, `"`, "")
	case kindTransportSrc:
		field = &r.out.SPort
	case kindTransportDst:
		field = &r.out.DPort
	default:
		return
	}
	if *field != "" {
		rhs = *field + " " + rhs // e.g. ">= 1024" then "<= 2048"
	}
	*field = rhs
}

// handleLookup renders a set / map lookup, inlining anonymous sets
// from the per-table set index when available.
func (r *ruleRenderer) handleLookup(x *expr.Lookup) {
	info, ok := r.read(x.SourceRegister)
	label := "<reg>"
	if ok {
		label = r.matchLabel(info)
		if info.mask != nil {
			label += " & <expr:mask>"
		}
	}
	op, setRef := r.lookupRefAndOp(x)
	if len(r.unread) > 0 {
		// A concatenated key (`ip saddr . tcp dport @set`): only the
		// first component is in SourceRegister.
		label += " . <expr:concat>"
		clear(r.unread)
	}
	switch {
	case x.Invert:
		r.emitMatch(fmt.Sprintf("%s != %s", label, setRef))
	case op != "":
		r.emitMatch(fmt.Sprintf("%s %s %s", label, op, setRef))
		if op == "vmap" {
			// The map's value supplies the rule's verdict; surface
			// that in the decoded Verdict field for the columnar
			// view, lacking a more specific signal.
			r.out.Verdict = "vmap " + safeIdent(x.SetName)
		} else {
			// The looked-up value feeds a later statement that we
			// render without it.
			r.out.HasUnknownExpr = true
		}
	default:
		r.emitMatch(fmt.Sprintf("%s %s", label, setRef))
	}
}

// lookupRefAndOp returns the verb (`vmap` / `map` / `""`) and the
// set/map reference (either `@name` or an inlined `{ … }` literal).
func (r *ruleRenderer) lookupRefAndOp(x *expr.Lookup) (op, setRef string) {
	setRef = "@" + safeIdent(x.SetName)
	s, found := r.sets[x.SetName]
	if found && s.IsMap {
		op = "map"
		if s.ValueIsVerdict {
			op = "vmap"
		}
	}
	if !isAnonymousSet(x.SetName) {
		if !found {
			r.out.HasUnknownExpr = true
		}
		return op, setRef
	}
	if found {
		if elems := renderSetElements(s); len(elems) > 0 {
			return op, "{ " + strings.Join(elems, ", ") + " }"
		}
	}
	// `@__set0` isn't something an operator can refer to.
	return op, "<" + strings.TrimPrefix(setRef, "@__") + ">"
}

// handleCounter records counter values and emits the canonical
// `counter packets N bytes M` form.
func (r *ruleRenderer) handleCounter(x *expr.Counter) {
	r.out.HasCounter = true
	r.out.CounterPackets = x.Packets
	r.out.CounterBytes = x.Bytes
	r.emitAction(fmt.Sprintf("counter packets %d bytes %d", x.Packets, x.Bytes))
}

// --- Meta -------------------------------------------------------------------

func metaKeyInfo(k expr.MetaKey) regInfo {
	switch k {
	case expr.MetaKeyIIFNAME:
		return regInfo{kind: kindMetaIIFName, label: "iifname"}
	case expr.MetaKeyOIFNAME:
		return regInfo{kind: kindMetaOIFName, label: "oifname"}
	case expr.MetaKeyIIF:
		return regInfo{kind: "meta-iif", label: "iif"}
	case expr.MetaKeyOIF:
		return regInfo{kind: "meta-oif", label: "oif"}
	case expr.MetaKeyMARK:
		return regInfo{kind: kindMetaMark, label: "meta mark"}
	case expr.MetaKeyL4PROTO:
		return regInfo{kind: kindMetaL4Proto, label: "meta l4proto"}
	case expr.MetaKeyNFPROTO:
		return regInfo{kind: kindMetaNFProto, label: "meta nfproto"}
	case expr.MetaKeyPROTOCOL:
		return regInfo{kind: "meta-protocol", label: "meta protocol"}
	case expr.MetaKeyPRIORITY:
		return regInfo{kind: "meta-priority", label: "meta priority"}
	case expr.MetaKeySKUID:
		return regInfo{kind: "meta-skuid", label: "meta skuid"}
	case expr.MetaKeySKGID:
		return regInfo{kind: "meta-skgid", label: "meta skgid"}
	}
	return regInfo{kind: "meta-unknown", label: fmt.Sprintf("meta <key=%d>", k)}
}

// --- Payload ----------------------------------------------------------------

// payloadInfo identifies a packet-header load. family is "ipv4",
// "ipv6", or "" when unknown; without it the same offset can mean
// different fields (byte 8 is the IPv4 TTL but the start of the IPv6
// source address), so ambiguous loads stay in raw form.
func payloadInfo(family string, base expr.PayloadBase, offset, length uint32) regInfo {
	// nft's raw payload syntax counts bits; netlink counts bytes.
	raw := func(hdr string) string {
		return fmt.Sprintf("@%s,%d,%d", hdr, offset*8, length*8)
	}
	switch base {
	case expr.PayloadBaseNetworkHeader:
		// IPv4 prefix-match optimisation: nft emits `ip saddr 10.0.0.0/24`
		// as a 3-byte payload load + 3-byte cmp (and similar for shorter
		// prefixes), saving one byte over the masked /24 form. We treat any
		// load at offset 12/16 of length 1..4 as an IPv4 saddr/daddr with
		// an implicit prefix of (length*8) bits.
		if family != famIPv6 {
			switch {
			case offset == 12 && length >= 1 && length <= 4:
				return regInfo{kind: kindIPSAddr, label: "ip saddr", prefixBits: int(length) * 8}
			case offset == 16 && length >= 1 && length <= 4:
				return regInfo{kind: kindIPDAddr, label: "ip daddr", prefixBits: int(length) * 8}
			case offset == 9 && length == 1:
				return regInfo{kind: "ip-protocol", label: "ip protocol"}
			}
		}
		if family != famIPv4 {
			known := family == famIPv6
			switch {
			case offset == 8 && length <= 16 && (length > 4 || known && length >= 1):
				return regInfo{kind: kindIP6SAddr, label: "ip6 saddr", prefixBits: int(length) * 8}
			case offset == 24 && length <= 16 && (length > 4 || known && length >= 1):
				return regInfo{kind: kindIP6DAddr, label: "ip6 daddr", prefixBits: int(length) * 8}
			case offset == 6 && length == 1 && known:
				return regInfo{kind: "ip6-nexthdr", label: "ip6 nexthdr"}
			}
		}
		return regInfo{kind: "payload-network", label: raw("nh")}

	case expr.PayloadBaseTransportHeader:
		switch {
		case offset == 0 && length == 2:
			return regInfo{kind: kindTransportSrc, label: kindTransportSrc}
		case offset == 2 && length == 2:
			return regInfo{kind: kindTransportDst, label: kindTransportDst}
		}
		return regInfo{kind: "payload-transport", label: raw("th")}

	case expr.PayloadBaseLLHeader:
		return regInfo{kind: "payload-link", label: raw("ll")}
	}
	return regInfo{kind: "payload-unknown", label: fmt.Sprintf("<payload:base=%d,%d,%d>", base, offset, length)}
}

// --- Ct ---------------------------------------------------------------------

func ctKeyInfo(k expr.CtKey) regInfo {
	switch k {
	case expr.CtKeySTATE:
		return regInfo{kind: kindCTState, label: "ct state"}
	case expr.CtKeyMARK:
		return regInfo{kind: kindCTMark, label: "ct mark"}
	case expr.CtKeySTATUS:
		return regInfo{kind: "ct-status", label: "ct status"}
	case expr.CtKeyPROTOCOL:
		return regInfo{kind: "ct-protocol", label: "ct protocol"}
	}
	return regInfo{kind: "ct-unknown", label: fmt.Sprintf("ct <key=%d>", k)}
}

// --- Cmp helpers ------------------------------------------------------------

func cmpOp(op expr.CmpOp) string {
	switch op {
	case expr.CmpOpEq:
		return "" // nft elides `==`; `ip saddr 10.0.0.0` not `ip saddr == 10.0.0.0`
	case expr.CmpOpNeq:
		return "!="
	case expr.CmpOpLt:
		return "<"
	case expr.CmpOpLte:
		return "<="
	case expr.CmpOpGt:
		return ">"
	case expr.CmpOpGte:
		return ">="
	}
	return fmt.Sprintf("<cmpop:%d>", op)
}

// formatCmpData renders the right-hand side of a comparison. masked is
// non-empty when the match needs an explicit `lhs & masked` to be
// expressed. Data we can't express exactly yields a placeholder.
func formatCmpData(info regInfo, op expr.CmpOp, data []byte) (value, masked string) {
	const inexact = "<expr:inexact-value>"
	switch info.kind {
	case kindIPSAddr, kindIPDAddr, kindIP6SAddr, kindIP6DAddr:
		width := 4
		if info.kind == kindIP6SAddr || info.kind == kindIP6DAddr {
			width = 16
		}
		ordered := op != expr.CmpOpEq && op != expr.CmpOpNeq
		if len(data) == 0 || len(data) != info.prefixBits/8 {
			return inexact, ""
		}
		if info.mask != nil {
			// Only a contiguous mask that leaves no stray data bits
			// can be written as address/len.
			ones, bits := net.IPMask(info.mask).Size()
			if len(info.mask) != len(data) || bits == 0 || ones == 0 || !maskCovers(info.mask, data) {
				return inexact, ""
			}
			if ordered {
				return inexact, ""
			}
			full := make([]byte, width)
			copy(full, data)
			addr, _ := netip.AddrFromSlice(full)
			if ones == width*8 {
				return addr.String(), ""
			}
			return fmt.Sprintf("%s/%d", addr, ones), ""
		}
		if len(data) < width && ordered {
			return inexact, ""
		}
		if width == 4 {
			return formatIPv4Prefix(data, nil, info.prefixBits), ""
		}
		return formatIPv6Prefix(data, nil, info.prefixBits), ""

	case kindMetaIIFName, kindMetaOIFName:
		if info.mask != nil || (op != expr.CmpOpEq && op != expr.CmpOpNeq) {
			return inexact, ""
		}
		return formatIfname(data), ""
	}

	v, ok := formatScalar(info, data)
	if info.mask == nil {
		if !ok {
			return inexact, ""
		}
		return v, ""
	}
	if len(info.mask) != len(data) || len(data) == 0 {
		return inexact, ""
	}
	if hostEndian(info.kind) {
		if len(data) != 4 {
			return inexact, ""
		}
		return fmt.Sprintf("0x%08x", binary.NativeEndian.Uint32(data)),
			fmt.Sprintf("0x%08x", binary.NativeEndian.Uint32(info.mask))
	}
	if !ok {
		return inexact, "" // e.g. ct status: byte order unknown to us
	}
	return formatBytesHex(data), formatBytesHex(info.mask)
}

// formatScalar renders one unmasked value of info's type. ok is false
// when we don't know how nft would spell it.
func formatScalar(info regInfo, data []byte) (text string, ok bool) {
	switch info.kind {
	case kindIPSAddr, kindIPDAddr, kindIP6SAddr, kindIP6DAddr:
		addr, valid := netip.AddrFromSlice(data)
		return addr.String(), valid && len(data)*8 == info.prefixBits
	case kindTransportSrc, kindTransportDst:
		if len(data) == 2 {
			return fmt.Sprintf("%d", binary.BigEndian.Uint16(data)), true
		}
		return "", false
	case kindMetaL4Proto, "ip-protocol", "ip6-nexthdr", "ct-protocol":
		if len(data) == 1 {
			return l4protoName(data[0]), true
		}
		return "", false
	case kindMetaNFProto:
		if len(data) == 1 {
			return nfprotoName(data[0]), true
		}
		return "", false
	case kindMetaMark, kindCTMark:
		if len(data) == 4 {
			return fmt.Sprintf("0x%08x", binary.NativeEndian.Uint32(data)), true
		}
		return "", false
	case "meta-skuid", "meta-skgid", "meta-iif", "meta-oif":
		if len(data) == 4 {
			return fmt.Sprintf("%d", binary.NativeEndian.Uint32(data)), true
		}
		return "", false
	case "meta-protocol", "payload-network", "payload-transport", "payload-link":
		return formatBytesHex(data), len(data) > 0
	}
	return "", false
}

// hostEndian reports whether the kernel keeps this register value in
// host byte order rather than network order.
func hostEndian(kind string) bool {
	switch kind {
	case kindMetaMark, kindCTMark, "meta-skuid", "meta-skgid", "meta-iif", "meta-oif":
		return true
	}
	return false
}

// maskCovers reports whether data has no bits outside mask.
func maskCovers(mask, data []byte) bool {
	for i := range data {
		if data[i]&^mask[i] != 0 {
			return false
		}
	}
	return true
}

// formatIfname renders an interface-name comparison. The kernel form of
// an exact match is the NUL-padded name; a wildcard (`"eth*"`) compares
// only the leading bytes, so it arrives without any NUL.
func formatIfname(data []byte) string {
	name, _, exact := strings.Cut(string(data), "\x00")
	clean := sanitiseToken(name)
	if clean != name || strings.Contains(name, "*") {
		return "<ifname:" + filterIdent(name) + ">"
	}
	if !exact {
		clean += "*"
	}
	return `"` + clean + `"`
}

// nfprotoName renders an NFPROTO_* family number to its nft name. Used
// when an inet table emits an explicit family guard ahead of a payload
// match.
func nfprotoName(n byte) string {
	switch n {
	case 2:
		return "ipv4"
	case 7:
		return "bridge"
	case 10:
		return "ipv6"
	}
	return fmt.Sprintf("%d", n)
}

// formatIPv4Prefix renders an IPv4 address, taking either an explicit
// netmask or a load-truncated prefix length into account.
func formatIPv4Prefix(data, mask []byte, prefixBits int) string {
	// Right-pad short loads to a full 4 bytes; nft emits e.g. 3 data bytes
	// for a /24, and we want to display as 10.0.0.0/24 not 0x0a0000.
	full := make([]byte, 4)
	copy(full, data)
	ip := net.IPv4(full[0], full[1], full[2], full[3]).To4()

	switch {
	case len(mask) == 4:
		ones, bits := net.IPMask(mask).Size()
		if bits == 32 && ones < 32 {
			return fmt.Sprintf("%s/%d", ip.String(), ones)
		}
	case len(data) > 0 && len(data) < 4:
		return fmt.Sprintf("%s/%d", ip.String(), len(data)*8)
	case prefixBits > 0 && prefixBits < 32:
		return fmt.Sprintf("%s/%d", ip.String(), prefixBits)
	}
	return ip.String()
}

// formatIPv6Prefix is the IPv6 counterpart to formatIPv4Prefix.
func formatIPv6Prefix(data, mask []byte, prefixBits int) string {
	var arr [16]byte
	copy(arr[:], data)
	ip := netip.AddrFrom16(arr)

	switch {
	case len(mask) == 16:
		ones, bits := net.IPMask(mask).Size()
		if bits == 128 && ones < 128 {
			return fmt.Sprintf("%s/%d", ip.String(), ones)
		}
	case len(data) > 0 && len(data) < 16:
		return fmt.Sprintf("%s/%d", ip.String(), len(data)*8)
	case prefixBits > 0 && prefixBits < 128:
		return fmt.Sprintf("%s/%d", ip.String(), prefixBits)
	}
	return ip.String()
}

// transportLabel turns (kindTransportDst, "tcp") into "tcp dport". Falls
// back to a generic "transport dport" when the L4 proto is unknown.
func transportLabel(kind, proto string) string {
	field := strings.TrimPrefix(kind, "transport-")
	if proto == "" {
		return "th " + field
	}
	return proto + " " + field
}

// hasPorts reports whether nft accepts `<proto> sport/dport`.
func hasPorts(proto string) bool {
	switch proto {
	case "tcp", "udp", "udplite", "sctp":
		return true
	}
	return false
}

// safeIdent returns a kernel-supplied object name if it can be written
// into an nft script as-is, else a placeholder. Without this a chain
// named `x; flush ruleset` would inject a statement into the script we
// run as root.
func safeIdent(name string) string {
	if model.ValidIdent(name) {
		return name
	}
	return "<unsafe-name:" + filterIdent(name) + ">"
}

// filterIdent replaces everything but [A-Za-z0-9_-] with `?`, making a
// name safe to show inside a placeholder.
func filterIdent(s string) string {
	return strings.Map(func(r rune) rune {
		if r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '_' || r == '-' {
			return r
		}
		return '?'
	}, s)
}

// allZero reports whether every byte in data is zero. Used to recognise the
// `ct state` mask pattern (cmp != 0).
func allZero(data []byte) bool {
	for _, b := range data {
		if b != 0 {
			return false
		}
	}
	return true
}

// sanitiseToken keeps only printable ASCII characters (excluding the
// nft-syntax meta-characters `"` and `\`) from a kernel-supplied
// identifier. Used wherever the renderer embeds a kernel string
// (chain name, set name, log prefix, interface name) into the
// rendered nft text — a NUL or newline in any of those would either
// produce ungrep-able output or be misread by anyone pasting the
// rendered rule into a config-management repo.
//
// Returns "<empty>" if nothing survives sanitisation, so the
// operator sees that something was stripped rather than getting an
// empty space in the output.
func sanitiseToken(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	for _, r := range s {
		if r >= 0x20 && r < 0x7f && r != '"' && r != '\\' {
			b.WriteRune(r)
		}
	}
	if b.Len() == 0 {
		return "<empty>"
	}
	return b.String()
}

// isAnonymousSet recognises the names the kernel auto-assigns to anonymous
// sets/maps generated from inline literals like `{ 22, 80, 443 }`.
func isAnonymousSet(name string) bool {
	return strings.HasPrefix(name, "__set") || strings.HasPrefix(name, "__map")
}

func formatBytesHex(b []byte) string {
	var sb strings.Builder
	sb.WriteString("0x")
	for _, c := range b {
		fmt.Fprintf(&sb, "%02x", c)
	}
	return sb.String()
}

// l4protoName maps an IP protocol number to its name.
func l4protoName(n byte) string {
	switch n {
	case 1:
		return "icmp"
	case 6:
		return "tcp"
	case 17:
		return "udp"
	case 47:
		return "gre"
	case 50:
		return "esp"
	case 51:
		return "ah"
	case 58:
		return "icmpv6"
	case 132:
		return "sctp"
	case 136:
		return "udplite"
	}
	return fmt.Sprintf("%d", n)
}

// formatCTState renders the nf_conntrack state bitmask using nft's bit
// assignments (libnftnl conventions, NOT the kernel's
// nf_conntrack_common.h IP_CT_* enum which assigns different values).
// See include/linux/netfilter/nf_conntrack_common.h vs libnftnl's
// ctstate macros for the divergence.
func formatCTState(mask uint32) string {
	bits := []struct {
		v uint32
		n string
	}{
		{0x01, "invalid"},
		{0x02, "established"},
		{0x04, "related"},
		{0x08, "new"},
		{0x40, "untracked"},
	}
	var names []string
	rest := mask
	for _, b := range bits {
		if mask&b.v != 0 {
			names = append(names, b.n)
			rest &^= b.v
		}
	}
	if len(names) == 0 || rest != 0 {
		return fmt.Sprintf("<ct-state:0x%x>", mask)
	}
	if len(names) == 1 {
		return names[0]
	}
	return "{ " + strings.Join(names, ", ") + " }"
}

// --- Action renderers ------------------------------------------------------

func renderVerdict(v *expr.Verdict) string {
	switch v.Kind {
	case expr.VerdictAccept:
		return "accept"
	case expr.VerdictDrop:
		return "drop"
	case expr.VerdictReturn:
		return "return"
	case expr.VerdictJump:
		return "jump " + safeIdent(v.Chain)
	case expr.VerdictGoto:
		return "goto " + safeIdent(v.Chain)
	case expr.VerdictContinue:
		return "continue"
	case expr.VerdictQueue:
		return "queue"
	}
	return fmt.Sprintf("<verdict:%d>", v.Kind)
}

func renderLog(l *expr.Log) string {
	const knownKeys = 1<<unix.NFTA_LOG_GROUP | 1<<unix.NFTA_LOG_PREFIX |
		1<<unix.NFTA_LOG_SNAPLEN | 1<<unix.NFTA_LOG_QTHRESHOLD |
		1<<unix.NFTA_LOG_LEVEL | 1<<unix.NFTA_LOG_FLAGS
	has := func(attr uint32) bool { return l.Key&(1<<attr) != 0 }

	var b strings.Builder
	b.WriteString("log")
	if len(l.Data) > 0 {
		// l.Data is raw kernel bytes; a quote or newline here would
		// end the string early if the text is fed back to nft.
		raw := string(l.Data)
		prefix := sanitiseToken(raw)
		fmt.Fprintf(&b, ` prefix "%s"`, prefix)
		if prefix != raw {
			b.WriteString(" <expr:log-prefix-altered>")
		}
	}
	if has(unix.NFTA_LOG_GROUP) {
		fmt.Fprintf(&b, " group %d", l.Group)
	}
	if has(unix.NFTA_LOG_SNAPLEN) {
		fmt.Fprintf(&b, " snaplen %d", l.Snaplen)
	}
	if has(unix.NFTA_LOG_QTHRESHOLD) {
		fmt.Fprintf(&b, " queue-threshold %d", l.QThreshold)
	}
	// nft always sends a level for syslog-style logging; `warn` is the
	// default it leaves out of its own listing.
	if has(unix.NFTA_LOG_LEVEL) && l.Level != expr.LogLevelWarning {
		levels := []string{"emerg", "alert", "crit", "err", "warn", "notice", "info", "debug", "audit"}
		if int(l.Level) < len(levels) {
			b.WriteString(" level " + levels[l.Level])
		} else {
			b.WriteString(" <expr:log-level>")
		}
	}
	if has(unix.NFTA_LOG_FLAGS) && l.Flags != 0 {
		b.WriteString(renderLogFlags(l.Flags))
	}
	if l.Key&^knownKeys != 0 {
		b.WriteString(" <expr:log-args>")
	}
	return b.String()
}

func renderLogFlags(f expr.LogFlags) string {
	if f == expr.LogFlagsMask {
		return " flags all"
	}
	var out string
	for _, fl := range []struct {
		bit  expr.LogFlags
		text string
	}{
		{expr.LogFlagsTCPSeq, "tcp sequence"},
		{expr.LogFlagsTCPOpt, "tcp options"},
		{expr.LogFlagsIPOpt, "ip options"},
		{expr.LogFlagsUID, "skuid"},
		{expr.LogFlagsMACDecode, "ether"},
	} {
		if f&fl.bit != 0 {
			out += " flags " + fl.text
			f &^= fl.bit
		}
	}
	if f != 0 {
		out += " <expr:log-flags>"
	}
	return out
}

func renderReject(r *expr.Reject, family string) string {
	switch r.Type {
	case 0: // NFT_REJECT_ICMP_UNREACH — icmp or icmpv6 by family
		if family == famIPv6 {
			return fmt.Sprintf("reject with icmpv6 type %d", r.Code)
		}
		return fmt.Sprintf("reject with icmp type %d", r.Code)
	case 1: // NFT_REJECT_TCP_RST
		return "reject with tcp reset"
	case 2: // NFT_REJECT_ICMPX_UNREACH (inet family — portable)
		return fmt.Sprintf("reject with icmpx type %d", r.Code)
	}
	return fmt.Sprintf("<expr:reject type=%d>", r.Type)
}

func renderLimit(l *expr.Limit) string {
	var unit string
	switch l.Unit {
	case expr.LimitTimeSecond:
		unit = "second"
	case expr.LimitTimeMinute:
		unit = "minute"
	case expr.LimitTimeHour:
		unit = "hour"
	case expr.LimitTimeDay:
		unit = "day"
	case expr.LimitTimeWeek:
		unit = "week"
	default:
		return fmt.Sprintf("<expr:limit unit=%d>", l.Unit)
	}
	over := ""
	if l.Over {
		over = "over " // inverts the match; must never be lost
	}
	if l.Type == expr.LimitTypePktBytes {
		s := fmt.Sprintf("limit rate %s%d bytes/%s", over, l.Rate, unit)
		if l.Burst != 0 {
			s += fmt.Sprintf(" burst %d bytes", l.Burst)
		}
		return s
	}
	s := fmt.Sprintf("limit rate %s%d/%s", over, l.Rate, unit)
	if l.Burst != 0 {
		s += fmt.Sprintf(" burst %d packets", l.Burst)
	}
	return s
}

func renderQuota(q *expr.Quota) string {
	s := "quota "
	if q.Over {
		s += "over "
	}
	s += fmt.Sprintf("%d bytes", q.Bytes)
	if q.Consumed != 0 {
		s += fmt.Sprintf(" used %d bytes", q.Consumed)
	}
	return s
}

func renderMasq(m *expr.Masq) string {
	if m.ToPorts {
		return "masquerade <expr:masquerade-ports>"
	}
	var flags []string
	if m.Random {
		flags = append(flags, "random")
	}
	if m.FullyRandom {
		flags = append(flags, "fully-random")
	}
	if m.Persistent {
		flags = append(flags, "persistent")
	}
	if len(flags) == 0 {
		return "masquerade"
	}
	return "masquerade " + strings.Join(flags, ",")
}

// renderNAT names the statement but not its target, which lives in
// registers we don't decode.
func renderNAT(n *expr.NAT) string {
	verb := "nat"
	switch n.Type {
	case expr.NATTypeSourceNAT:
		verb = "snat"
	case expr.NATTypeDestNAT:
		verb = "dnat"
	}
	return verb + " <expr:nat-target>"
}
