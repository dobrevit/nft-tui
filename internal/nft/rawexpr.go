package nft

import (
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"slices"
	"strings"

	"github.com/google/nftables"
	"github.com/mdlayher/netlink"
	"golang.org/x/sys/unix"

	"github.com/dobrevit/nft-tui/internal/model"
	"github.com/dobrevit/nft-tui/internal/staged"
)

// google/nftables skips expression types it has no decoder for, without
// leaving any trace in Rule.Exprs: `socket transparent 1 accept` can
// come back looking like `accept`. That is unacceptable for a tool that
// shows and rewrites firewall rules, so we dump the rules a second time
// ourselves, reading only the expression *names*, and compare.
//
// The same dump gives each rule its model.RuleID.

// ruleKey locates a rule in a dump. Handles are unique within a table.
type ruleKey struct {
	family model.Family
	table  string
	handle uint64
}

// rawRule is what we read of a rule ourselves.
type rawRule struct {
	exprs []string // expression names, in order
	id    model.RuleID
}

// nftaTableHandle is NFTA_TABLE_HANDLE, which x/sys/unix lacks.
const nftaTableHandle = 4

// decodedExprs are the expression names google/nftables decodes. Used
// only to name the culprits; detection relies on the count.
var decodedExprs = []string{
	"bitwise", "cmp", "connlimit", "counter", "ct", "ctexpect", "cthelper",
	"cttimeout", "dynset", "exthdr", "fib", "flow_offload", "hash",
	"immediate", "limit", "log", "lookup", "masq", "match", "meta", "nat",
	"notrack", "numgen", "objref", "payload", "queue", "quota", "range",
	"redir", "reject", "secmark", "synproxy", "target",
}

// dumpRules reads every rule in the current network namespace.
func dumpRules() (map[ruleKey]rawRule, error) {
	c, err := netlink.Dial(unix.NETLINK_NETFILTER, nil)
	if err != nil {
		return nil, fmt.Errorf("open netlink: %w", err)
	}
	defer func() { _ = c.Close() }()

	type tableKey struct {
		family model.Family
		name   string
	}
	tables := map[tableKey]uint64{}
	msgs, err := dump(c, unix.NFT_MSG_GETTABLE)
	if err != nil {
		return nil, fmt.Errorf("dump tables: %w", err)
	}
	for _, m := range msgs {
		var (
			name   string
			handle uint64
		)
		family, err := decode(m.Data, func(ad *netlink.AttributeDecoder) {
			switch ad.Type() {
			case unix.NFTA_TABLE_NAME:
				name = ad.String()
			case nftaTableHandle:
				handle = ad.Uint64()
			}
		})
		if err != nil {
			return nil, fmt.Errorf("decode table: %w", err)
		}
		tables[tableKey{family, name}] = handle
	}

	if msgs, err = dump(c, unix.NFT_MSG_GETRULE); err != nil {
		return nil, fmt.Errorf("dump rules: %w", err)
	}
	out := make(map[ruleKey]rawRule, len(msgs))
	for _, m := range msgs {
		key, rule, err := parseRule(m.Data)
		if err != nil {
			return nil, fmt.Errorf("decode rule: %w", err)
		}
		rule.id.Table = tables[tableKey{key.family, key.table}]
		out[key] = rule
	}
	return out, nil
}

// dump requests all objects of one type, in all address families.
func dump(c *netlink.Conn, msgType uint16) ([]netlink.Message, error) {
	return c.Execute(netlink.Message{
		Header: netlink.Header{
			Type:  netlink.HeaderType(unix.NFNL_SUBSYS_NFTABLES<<8 | msgType),
			Flags: netlink.Request | netlink.Dump,
		},
		// struct nfgenmsg: family (all), version, resource id.
		Data: []byte{unix.NFPROTO_UNSPEC, unix.NFNETLINK_V0, 0, 0},
	})
}

// decode calls attr for each attribute of an nf_tables message.
func decode(data []byte, attr func(*netlink.AttributeDecoder)) (model.Family, error) {
	if len(data) < 4 {
		return "", fmt.Errorf("short nfgenmsg (%d bytes)", len(data))
	}
	ad, err := netlink.NewAttributeDecoder(data[4:])
	if err != nil {
		return "", err
	}
	ad.ByteOrder = binary.BigEndian
	for ad.Next() {
		attr(ad)
	}
	return model.Family(familyName(nftables.TableFamily(data[0]))), ad.Err()
}

func parseRule(data []byte) (ruleKey, rawRule, error) {
	var (
		key  ruleKey
		rule rawRule
		sum  = sha256.New()
	)
	// Length-prefixed, so that no two rules can produce the same input.
	add := func(b []byte) {
		sum.Write(binary.BigEndian.AppendUint32(nil, uint32(len(b)))) //nolint:gosec // netlink attributes are < 64 KiB
		sum.Write(b)
	}
	family, err := decode(data, func(ad *netlink.AttributeDecoder) {
		switch ad.Type() {
		case unix.NFTA_RULE_TABLE:
			key.table = ad.String()
		case unix.NFTA_RULE_CHAIN:
			add(ad.Bytes())
		case unix.NFTA_RULE_HANDLE:
			key.handle = ad.Uint64()
		case unix.NFTA_RULE_USERDATA: // the comment
			add(ad.Bytes())
		case unix.NFTA_RULE_EXPRESSIONS:
			ad.Nested(func(list *netlink.AttributeDecoder) error {
				for list.Next() {
					list.Nested(func(e *netlink.AttributeDecoder) error {
						var (
							name string
							data []byte
						)
						for e.Next() {
							switch e.Type() {
							case unix.NFTA_EXPR_NAME:
								name = e.String()
							case unix.NFTA_EXPR_DATA:
								data = e.Bytes()
							}
						}
						rule.exprs = append(rule.exprs, name)
						data, err := withoutState(name, data)
						add([]byte(name))
						add(data)
						return err
					})
				}
				return nil
			})
		}
	})
	key.family = family
	sum.Sum(rule.id.Sum[:0])
	return key, rule, err
}

// withoutState strips from an expression's attributes what traffic
// changes, leaving what the operator wrote.
func withoutState(name string, data []byte) ([]byte, error) {
	switch name {
	case "counter", "last":
		return nil, nil // nothing but state
	case "quota":
		attrs, err := netlink.UnmarshalAttributes(data)
		if err != nil {
			return nil, err
		}
		attrs = slices.DeleteFunc(attrs, func(a netlink.Attribute) bool {
			return a.Type == unix.NFTA_QUOTA_CONSUMED
		})
		return netlink.MarshalAttributes(attrs)
	}
	return data, nil
}

// StaleRuleError reports staged ops whose rule is not, or no longer, the
// one the operator picked.
type StaleRuleError struct{ Ops []staged.RuleOp }

func (e *StaleRuleError) Error() string {
	var b strings.Builder
	b.WriteString("the ruleset has changed underneath the staged edits; unstage and redo:")
	for _, op := range e.Ops {
		family, table, chain := op.Target()
		handle, _ := op.Rule()
		fmt.Fprintf(&b, "\n  %s %s %s: handle %d is not the rule you picked any more", family, table, chain, handle)
	}
	return b.String()
}

// checkRules makes sure that every rule ops refer to is still the one
// the operator picked. nft can't express that condition itself, so call
// this right before applying.
func checkRules(ops []staged.Op) error {
	var refs []staged.RuleOp
	for _, op := range ops {
		if ref, ok := op.(staged.RuleOp); ok {
			refs = append(refs, ref)
		}
	}
	if len(refs) == 0 {
		return nil
	}
	live, err := dumpRules()
	if err != nil {
		return fmt.Errorf("check staged rules: %w", err)
	}
	if stale := staleOps(refs, live); len(stale) > 0 {
		return &StaleRuleError{stale}
	}
	return nil
}

func staleOps(refs []staged.RuleOp, live map[ruleKey]rawRule) []staged.RuleOp {
	return slices.DeleteFunc(refs, func(op staged.RuleOp) bool {
		family, table, _ := op.Target()
		handle, want := op.Rule()
		got, ok := live[ruleKey{family, table, handle}]
		return ok && got.id == want && want != model.RuleID{}
	})
}

// missingExprs compares what the kernel holds for a rule with what the
// library decoded. It returns "" if nothing was lost, else a placeholder
// naming what we can't show.
func missingExprs(raw rawRule, r *nftables.Rule) string {
	names := raw.exprs
	if raw.id == (model.RuleID{}) {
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
