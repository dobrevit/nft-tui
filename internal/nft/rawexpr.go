package nft

import (
	"encoding/binary"
	"fmt"
	"slices"
	"strings"

	"github.com/google/nftables"
	"github.com/mdlayher/netlink"
	"golang.org/x/sys/unix"
)

// google/nftables skips expression types it has no decoder for, without
// leaving any trace in Rule.Exprs: `socket transparent 1 accept` can
// come back looking like `accept`. That is unacceptable for a tool that
// shows and rewrites firewall rules, so we dump the rules a second time
// ourselves, reading only the expression *names*, and compare.

// ruleID identifies a rule across the two dumps. Handles are unique
// within a table.
type ruleID struct {
	family nftables.TableFamily
	table  string
	handle uint64
}

// decodedExprs are the expression names google/nftables decodes. Used
// only to name the culprits; detection relies on the count.
var decodedExprs = []string{
	"bitwise", "cmp", "connlimit", "counter", "ct", "ctexpect", "cthelper",
	"cttimeout", "dynset", "exthdr", "fib", "flow_offload", "hash",
	"immediate", "limit", "log", "lookup", "masq", "match", "meta", "nat",
	"notrack", "numgen", "objref", "payload", "queue", "quota", "range",
	"redir", "reject", "secmark", "synproxy", "target",
}

// dumpExprNames returns the names of every rule's expressions, in order,
// for all tables in the current network namespace.
func dumpExprNames() (map[ruleID][]string, error) {
	c, err := netlink.Dial(unix.NETLINK_NETFILTER, nil)
	if err != nil {
		return nil, fmt.Errorf("open netlink: %w", err)
	}
	defer func() { _ = c.Close() }()

	msgs, err := c.Execute(netlink.Message{
		Header: netlink.Header{
			Type:  netlink.HeaderType(unix.NFNL_SUBSYS_NFTABLES<<8 | unix.NFT_MSG_GETRULE),
			Flags: netlink.Request | netlink.Dump,
		},
		// struct nfgenmsg: family (all), version, resource id.
		Data: []byte{unix.NFPROTO_UNSPEC, unix.NFNETLINK_V0, 0, 0},
	})
	if err != nil {
		return nil, fmt.Errorf("dump rules: %w", err)
	}

	out := make(map[ruleID][]string, len(msgs))
	for _, m := range msgs {
		id, names, err := parseRuleExprNames(m.Data)
		if err != nil {
			return nil, fmt.Errorf("decode rule: %w", err)
		}
		out[id] = names
	}
	return out, nil
}

func parseRuleExprNames(data []byte) (ruleID, []string, error) {
	var (
		id    ruleID
		names []string
	)
	if len(data) < 4 {
		return id, nil, fmt.Errorf("short nfgenmsg (%d bytes)", len(data))
	}
	id.family = nftables.TableFamily(data[0])
	ad, err := netlink.NewAttributeDecoder(data[4:])
	if err != nil {
		return id, nil, err
	}
	ad.ByteOrder = binary.BigEndian
	for ad.Next() {
		switch ad.Type() {
		case unix.NFTA_RULE_TABLE:
			id.table = ad.String()
		case unix.NFTA_RULE_HANDLE:
			id.handle = ad.Uint64()
		case unix.NFTA_RULE_EXPRESSIONS:
			ad.Nested(func(list *netlink.AttributeDecoder) error {
				for list.Next() {
					list.Nested(func(e *netlink.AttributeDecoder) error {
						for e.Next() {
							if e.Type() == unix.NFTA_EXPR_NAME {
								names = append(names, e.String())
							}
						}
						return nil
					})
				}
				return nil
			})
		}
	}
	return id, names, ad.Err()
}

// missingExprs compares what the kernel holds for a rule with what the
// library decoded. It returns "" if nothing was lost, else a placeholder
// naming what we can't show.
func missingExprs(raw map[ruleID][]string, r *nftables.Rule) string {
	names, ok := raw[ruleID{r.Table.Family, r.Table.Name, r.Handle}]
	if !ok {
		// The rule appeared between the two dumps; the next refresh
		// will settle it.
		return "<expr:unverified>"
	}
	if len(names) == len(r.Exprs) {
		return ""
	}
	var lost []string
	for _, n := range names {
		if !slices.Contains(decodedExprs, n) && !slices.Contains(lost, filterIdent(n)) {
			lost = append(lost, filterIdent(n))
		}
	}
	return "<expr:unsupported " + strings.Join(lost, ",") + ">"
}
