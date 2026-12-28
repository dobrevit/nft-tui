package nft

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"net"
	"net/netip"
	"sort"
	"strings"

	"github.com/google/nftables"
	"github.com/google/nftables/expr"
	"github.com/mdlayher/netlink"
	"golang.org/x/sys/unix"

	"github.com/dobrevit/nft-tui/internal/model"
)

// formatSetElement renders one element key of a set, based on the set's
// declared key type. A type we can't spell the way nft does is shown as
// a `<type:hex>` placeholder, which nft refuses to parse — so a rule
// whose inlined set we only half understand can't be written back.
//
// order is the byte order of host-endian types such as mark: native in
// plain sets, big-endian in interval sets (nft converts the keys so the
// kernel can compare them bytewise). Addresses and ports are always in
// network order.
func formatSetElement(keyType string, key []byte, order binary.ByteOrder) string {
	switch keyType {
	case "ipv4_addr":
		if len(key) == 4 {
			return net.IPv4(key[0], key[1], key[2], key[3]).To4().String()
		}
	case "ipv6_addr":
		if len(key) == 16 {
			var a [16]byte
			copy(a[:], key)
			return netip.AddrFrom16(a).String()
		}
	case "inet_service":
		if len(key) == 2 {
			return fmt.Sprintf("%d", binary.BigEndian.Uint16(key))
		}
	case "inet_proto":
		if len(key) == 1 {
			return l4protoName(key[0])
		}
	case "ether_addr":
		if len(key) == 6 {
			return net.HardwareAddr(key).String()
		}
	case "mark":
		if len(key) == 4 {
			return fmt.Sprintf("0x%x", order.Uint32(key))
		}
	case "uid", "gid":
		if len(key) == 4 {
			return fmt.Sprintf("%d", order.Uint32(key))
		}
	case "ct_state":
		if len(key) == 4 {
			return formatCTState(order.Uint32(key))
		}
	case "ifname":
		if len(key) == 16 {
			return formatIfname(key)
		}
	}
	return "<" + filterIdent(strings.ToLower(keyType)) + ":" + formatBytesHex(key) + ">"
}

// convertSetElements turns a set's netlink elements into our model.
//
// The kernel describes an interval set as separate boundary elements, in
// no useful order, where each end is *exclusive*: 10.0.0.0/8 arrives as
// start 10.0.0.0 and end 11.0.0.0. We sort, pair and close them here so
// everything downstream sees plain `low-high` keys.
func convertSetElements(s *model.Set, els []nftables.SetElement) []model.SetElement {
	out := make([]model.SetElement, 0, len(els))
	if !s.Flags.Interval {
		for i := range els {
			out = append(out, convertSetElement(s, &els[i], binary.NativeEndian))
		}
		return out
	}

	sorted := make([]*nftables.SetElement, len(els))
	for i := range els {
		sorted[i] = &els[i]
	}
	sort.SliceStable(sorted, func(i, j int) bool {
		if c := bytes.Compare(sorted[i].Key, sorted[j].Key); c != 0 {
			return c < 0
		}
		// Adjacent ranges share a boundary: close before opening.
		return sorted[i].IntervalEnd && !sorted[j].IntervalEnd
	})
	for i, e := range sorted {
		if e.IntervalEnd {
			continue // consumed by the start before it
		}
		me := convertSetElement(s, e, binary.BigEndian)
		var last []byte
		switch {
		case len(e.KeyEnd) > 0:
			last = e.KeyEnd // concatenated ranges carry an inclusive end
		case i+1 < len(sorted):
			last = decrement(sorted[i+1].Key)
		default:
			// No end element: the range runs to the top of the type.
			last = bytes.Repeat([]byte{0xff}, len(e.Key))
		}
		if !bytes.Equal(last, e.Key) {
			me.Key += "-" + formatSetElement(s.KeyType, last, binary.BigEndian)
		}
		out = append(out, me)
	}
	return out
}

// decrement returns key-1, treating key as a big-endian integer.
func decrement(key []byte) []byte {
	out := bytes.Clone(key)
	for i := len(out) - 1; i >= 0; i-- {
		out[i]--
		if out[i] != 0xff {
			break
		}
	}
	return out
}

// renderSetElements returns the elements of a set as a slice of
// already-formatted strings. For plain sets IntervalEnd sentinels (the
// upper bound of interval sets) are paired with the previous element as
// "low-high". For maps each element is rendered as "key : value".
func renderSetElements(s *model.Set) []string {
	if s.IsMap {
		return renderMapElements(s)
	}
	out := make([]string, 0, len(s.Elements))
	var pending string
	for _, el := range s.Elements {
		if el.IntervalEnd {
			if pending != "" {
				out = append(out, pending+"-"+el.Key)
				pending = ""
			} else {
				out = append(out, "-"+el.Key)
			}
			continue
		}
		if pending != "" {
			out = append(out, pending)
		}
		pending = el.Key
	}
	if pending != "" {
		out = append(out, pending)
	}
	return out
}

// renderMapElements emits "key : value" pairs for map elements. For
// interval-keyed maps (rare, e.g. `{ 1024-2048 : jump LAN }`) the
// kernel encodes each entry as two elements — a start with the value
// and an end sentinel whose Key is the upper bound. We pair them
// into "low-high : value" on emit.
func renderMapElements(s *model.Set) []string {
	out := make([]string, 0, len(s.Elements))
	flush := func(start *model.SetElement, endKey string) {
		v := start.Value
		if v == "" {
			v = "<missing-value>"
		}
		if endKey == "" {
			out = append(out, start.Key+" : "+v)
		} else {
			out = append(out, start.Key+"-"+endKey+" : "+v)
		}
	}
	var pending *model.SetElement
	for i := range s.Elements {
		el := &s.Elements[i]
		if el.IntervalEnd {
			if pending != nil {
				flush(pending, el.Key)
				pending = nil
			}
			continue
		}
		// Non-interval start. Flush any prior pending element first
		// (a plain map would never have a non-flushed pending here,
		// but be defensive).
		if pending != nil {
			flush(pending, "")
		}
		pending = el
	}
	if pending != nil {
		flush(pending, "")
	}
	return out
}

// convertSetElement converts a single element. The containing Set's
// metadata (IsMap / DataType / ValueIsVerdict) is needed to render the
// value side of map elements; values are never byte-swapped.
func convertSetElement(s *model.Set, e *nftables.SetElement, order binary.ByteOrder) model.SetElement {
	me := model.SetElement{
		Key:         formatSetElement(s.KeyType, e.Key, order),
		IntervalEnd: e.IntervalEnd,
		Comment:     model.Printable(e.Comment),
		TimeoutLeft: e.Expires,
	}
	if !s.IsMap {
		return me
	}
	switch {
	case s.ValueIsVerdict && e.VerdictData != nil:
		me.Value = renderVerdict(e.VerdictData)
	case s.ValueIsVerdict:
		me.Value = "<verdict:undecodable>"
		if v, ok := decodeVerdict(e.Val); ok {
			me.Value = renderVerdict(v)
		}
	case len(e.Val) > 0:
		me.Value = formatSetElement(s.DataType, e.Val, binary.NativeEndian)
	}
	return me
}

// decodeVerdict parses the nested NFTA_VERDICT_* attributes the kernel
// returns as a verdict map's value. The netlink library only fills
// SetElement.VerdictData for elements we build, not ones it reads.
func decodeVerdict(b []byte) (*expr.Verdict, bool) {
	ad, err := netlink.NewAttributeDecoder(b)
	if err != nil {
		return nil, false
	}
	ad.ByteOrder = binary.BigEndian
	v, seen := &expr.Verdict{}, false
	for ad.Next() {
		switch ad.Type() {
		case unix.NFTA_VERDICT_CODE:
			v.Kind, seen = expr.VerdictKind(int32(ad.Uint32())), true //nolint:gosec // G115: the kernel encodes a signed code
		case unix.NFTA_VERDICT_CHAIN:
			v.Chain = ad.String()
		}
	}
	return v, seen && ad.Err() == nil
}
