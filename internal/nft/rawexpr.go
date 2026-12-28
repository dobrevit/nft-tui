package nft

import (
	"bytes"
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
	exprs  []string // expression names, in order
	id     model.RuleID
	sets   []string // names of those it uses
	quotes int      // see countQuotes
	chain  string
}

// Attributes x/sys/unix lacks.
const (
	nftaTableHandle   = 4  // NFTA_TABLE_HANDLE
	nftaSetHandle     = 16 // NFTA_SET_HANDLE
	nftaObjrefSetName = 4  // NFTA_OBJREF_SET_NAME
)

// setRefs says which attribute of an expression names a set.
var setRefs = map[string]uint16{
	"lookup": unix.NFTA_LOOKUP_SET,
	"dynset": unix.NFTA_DYNSET_SET_NAME,
	"objref": nftaObjrefSetName,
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

// dumpRules reads every rule in the current network namespace.
func dumpRules() (map[ruleKey]rawRule, error) {
	c, err := netlink.Dial(unix.NETLINK_NETFILTER, nil)
	if err != nil {
		return nil, fmt.Errorf("open netlink: %w", err)
	}
	defer func() { _ = c.Close() }()

	tables, err := dumpHandles(c, unix.NFT_MSG_GETTABLE, 0, unix.NFTA_TABLE_NAME, nftaTableHandle)
	if err != nil {
		return nil, fmt.Errorf("dump tables: %w", err)
	}
	sets, err := dumpHandles(c, unix.NFT_MSG_GETSET, unix.NFTA_SET_TABLE, unix.NFTA_SET_NAME, nftaSetHandle)
	if err != nil {
		return nil, fmt.Errorf("dump sets: %w", err)
	}
	msgs, err := dump(c, unix.NFT_MSG_GETRULE)
	if err != nil {
		return nil, fmt.Errorf("dump rules: %w", err)
	}
	out := make(map[ruleKey]rawRule, len(msgs))
	for _, m := range msgs {
		key, rule, err := parseRule(m.Data, sets)
		if err != nil {
			return nil, fmt.Errorf("decode rule: %w", err)
		}
		rule.id.Table = tables[objectKey{key.family, "", key.table}]
		out[key] = rule
	}
	return out, nil
}

// objectKey locates a table (with table empty) or an object in one.
type objectKey struct {
	family      model.Family
	table, name string
}

// dumpHandles returns the kernel's handles of all tables or sets.
func dumpHandles(c *netlink.Conn, msgType, tableAttr, nameAttr, handleAttr uint16) (map[objectKey]uint64, error) {
	msgs, err := dump(c, msgType)
	if err != nil {
		return nil, err
	}
	out := make(map[objectKey]uint64, len(msgs))
	for _, m := range msgs {
		var (
			key    objectKey
			handle uint64
		)
		family, err := decode(m.Data, func(ad *netlink.AttributeDecoder) {
			switch ad.Type() {
			case nameAttr:
				key.name = ad.String()
			case handleAttr:
				handle = ad.Uint64()
			case tableAttr:
				key.table = ad.String()
			}
		})
		if err != nil {
			return nil, err
		}
		key.family = family
		out[key] = handle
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

func parseRule(data []byte, sets map[objectKey]uint64) (ruleKey, rawRule, error) {
	var (
		key  ruleKey
		used []string // sets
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
			rule.chain = ad.String()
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
						rule.quotes += countQuotes(data)
						set, err := setName(name, data)
						if err != nil {
							return err
						}
						if set != "" {
							used = append(used, set)
							if name == "objref" {
								// The set holds object names, which
								// the library doesn't show us.
								rule.quotes += 2
							}
						}
						data, err = withoutState(name, data)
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
	// The kernel reuses the names of anonymous sets, so `{ 1, 2 }` and
	// `{ 5, 6 }` can both be __set0. Their handles it doesn't reuse.
	for _, name := range used {
		add(binary.BigEndian.AppendUint64(nil, sets[objectKey{key.family, key.table, name}]))
	}
	sum.Sum(rule.id.Sum[:0])
	rule.sets = used
	return key, rule, err
}

// unconditional are the expressions that never keep the ones after them
// from being evaluated.
var unconditional = []string{"counter", "immediate", "last", "log", "masq", "nat", "redir", "reject"}

// conditional reports whether the rule may not apply to some packets.
func (r *rawRule) conditional() bool {
	return slices.ContainsFunc(r.exprs, func(name string) bool { return !slices.Contains(unconditional, name) })
}

// setName returns the set an expression uses, or "".
func setName(expr string, data []byte) (string, error) {
	attr, ok := setRefs[expr]
	if !ok {
		return "", nil
	}
	ad, err := netlink.NewAttributeDecoder(data)
	if err != nil {
		return "", err
	}
	for ad.Next() {
		if ad.Type() == attr {
			return ad.String(), nil
		}
	}
	return "", ad.Err()
}

// countQuotes counts the quotes in strings within data, which nft prints
// without escaping. A line break followed by the indentation of a rule
// counts as one, since it has the same effect: what's before it is cut
// off. Data is mostly binary, so an address such as 34.97.98.99 is
// counted too, but no string is missed.
func countQuotes(data []byte) int {
	text := func(i int) bool { return i >= 0 && i < len(data) && data[i] >= ' ' && data[i] != 0x7f }
	n := 0
	for i, b := range data {
		if b == '"' && (text(i-1) || text(i+1)) {
			n++
		}
	}
	if bytes.Contains(data, []byte("\n\t\t")) {
		n++
	}
	return n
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
type StaleRuleError struct {
	Ops  []staged.RuleOp
	live map[ruleKey]rawRule
}

// stale returns the rules op refers to that are not in e.live.
func (e *StaleRuleError) stale(op staged.RuleOp) []staged.PickedRule {
	return slices.DeleteFunc(op.Rules(), func(r staged.PickedRule) bool { return isLive(op, r, e.live) })
}

func (e *StaleRuleError) Error() string {
	var b strings.Builder
	b.WriteString("the ruleset has changed underneath the staged edits; unstage and redo:")
	for _, op := range e.Ops {
		family, table, chain := op.Target()
		for _, r := range e.stale(op) {
			fmt.Fprintf(&b, "\n  %s %s %s: handle %d is not the rule you picked any more", family, table, chain, r.Handle)
		}
	}
	return b.String()
}

// checkRules makes sure that every rule and map entry ops refer to is
// still the one the operator picked. nft can't express that condition itself, so call
// this right before applying.
func checkRules(ops []staged.Op) error {
	if err := checkElements(ops); err != nil {
		return err
	}
	var (
		refs     []staged.RuleOp
		contents []staged.ContentsOp
	)
	for _, op := range ops {
		switch op := op.(type) {
		case staged.RuleOp:
			refs = append(refs, op)
		case staged.ContentsOp:
			contents = append(contents, op)
		}
	}
	if len(refs) == 0 && len(contents) == 0 {
		return nil
	}
	live, err := dumpRules()
	if err != nil {
		return fmt.Errorf("check staged rules: %w", err)
	}
	if stale := staleOps(refs, live); len(stale) > 0 {
		return &StaleRuleError{stale, live}
	}
	for _, op := range contents {
		family, table, chain := op.Target()
		sums := map[uint64][32]byte{}
		for key, rule := range live {
			if key.family == family && key.table == table && (chain == "" || rule.chain == chain) {
				sums[key.handle] = rule.id.Sum
			}
		}
		if model.RulesDigest(sums) != op.Contents() {
			return &StaleContentsError{op}
		}
	}
	return nil
}

// StaleContentsError reports a staged op that would delete other rules
// than those the operator saw.
type StaleContentsError struct{ Op staged.ContentsOp }

func (e *StaleContentsError) Error() string {
	return "rules were added, changed or removed since you staged this; look again, then unstage and redo:\n  " + e.Op.Describe()
}

func staleOps(refs []staged.RuleOp, live map[ruleKey]rawRule) []staged.RuleOp {
	return slices.DeleteFunc(refs, func(op staged.RuleOp) bool {
		return !slices.ContainsFunc(op.Rules(), func(r staged.PickedRule) bool { return !isLive(op, r, live) })
	})
}

// isLive reports whether r, which op refers to, still exists.
func isLive(op staged.Op, r staged.PickedRule, live map[ruleKey]rawRule) bool {
	family, table, _ := op.Target()
	got, ok := live[ruleKey{family, table, r.Handle}]
	return ok && got.id == r.ID && r.ID != model.RuleID{}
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
