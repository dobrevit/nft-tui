package nft

import (
	"errors"
	"fmt"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/google/nftables"
	"github.com/google/nftables/expr"
	"github.com/google/nftables/userdata"
	"golang.org/x/sys/unix"

	"github.com/dobrevit/nft-tui/internal/model"
)

// Conn wraps a netlink connection to the kernel's nftables subsystem.
// The zero value is not usable; call NewConn.
//
// Methods on Conn are serialised by an internal mutex; the underlying
// netlink socket is not designed for concurrent use.
type Conn struct {
	mu    sync.Mutex
	c     *nftables.Conn
	texts *ruleTexts
}

// NewConn opens a netlink connection. On a host without CAP_NET_ADMIN this
// returns an error. For development, run inside an unshared netns:
//
//	unshare -rn ./nft-tui
func NewConn() (*Conn, error) {
	c, err := nftables.New()
	if err != nil {
		return nil, fmt.Errorf("open nftables netlink connection: %w", err)
	}
	return &Conn{c: c, texts: newRuleTexts()}, nil
}

// Close releases the netlink connection.
func (c *Conn) Close() error {
	if c == nil || c.c == nil {
		return nil
	}
	return c.c.CloseLasting()
}

// ListRuleset fetches the entire ruleset (all families, all tables) and
// renders rules into our model. Set elements are fetched eagerly so the
// renderer can inline anonymous sets (`__set%d`) into the rule text.
func (c *Conn) ListRuleset() (*model.Ruleset, error) {
	if c == nil {
		return nil, errors.New("nft.Conn is nil")
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.c == nil {
		return nil, errors.New("nft.Conn is closed")
	}

	families := []nftables.TableFamily{
		nftables.TableFamilyIPv4,
		nftables.TableFamilyIPv6,
		nftables.TableFamilyINet,
		nftables.TableFamilyARP,
		nftables.TableFamilyBridge,
		nftables.TableFamilyNetdev,
	}

	raw, err := dumpRules()
	if err != nil {
		return nil, err
	}
	c.texts.update(raw)

	rs := &model.Ruleset{FetchedAt: time.Now()}

	for _, fam := range families {
		tables, err := c.c.ListTablesOfFamily(fam)
		if err != nil {
			return nil, fmt.Errorf("list tables (family=%s): %w", familyName(fam), err)
		}
		for _, t := range tables {
			mt, err := c.readTable(t, fam, raw)
			if err != nil {
				return nil, err
			}
			rs.Tables = append(rs.Tables, mt)
		}
	}

	sort.SliceStable(rs.Tables, func(i, j int) bool {
		if rs.Tables[i].Family != rs.Tables[j].Family {
			return rs.Tables[i].Family < rs.Tables[j].Family
		}
		return rs.Tables[i].Name < rs.Tables[j].Name
	})

	return rs, nil
}

// readTable fetches one table's sets (with elements) and chains (with rules).
// Sets are fetched first so the rule renderer can resolve anonymous-set
// lookups against their element lists.
func (c *Conn) readTable(t *nftables.Table, fam nftables.TableFamily, raw map[ruleKey]rawRule) (*model.Table, error) {
	mt := &model.Table{
		Family: model.Family(familyName(fam)),
		Name:   t.Name,
	}

	sets, err := c.c.GetSets(t)
	if err != nil {
		return nil, fmt.Errorf("list sets (%s/%s): %w", mt.Family, t.Name, err)
	}
	setIndex := make(map[string]*model.Set, len(sets))
	setQuotes := map[string]int{} // anonymous sets, see countQuotes
	plainNames := true            // nft prints these without quotes
	for _, s := range sets {
		ms, els, err := c.readSet(s, mt)
		if err != nil {
			return nil, err
		}
		if s.Anonymous {
			for i := range els {
				e := &els[i]
				setQuotes[s.Name] += countQuotes(e.Key) + countQuotes(e.KeyEnd) + countQuotes(e.Val) + countQuotes([]byte(e.Comment))
			}
		}
		plainNames = plainNames && model.ValidIdent(s.Name)
		mt.Sets = append(mt.Sets, ms)
		setIndex[s.Name] = ms
	}

	if mt.FlowTables, err = c.readFlowTables(t, mt); err != nil {
		return nil, err
	}

	for _, ft := range mt.FlowTables {
		plainNames = plainNames && model.ValidIdent(ft.Name)
	}

	chains, err := c.c.ListChainsOfTableFamily(fam)
	if err != nil {
		return nil, fmt.Errorf("list chains (%s): %w", mt.Family, err)
	}
	for _, ch := range chains {
		if ch.Table.Name == t.Name {
			plainNames = plainNames && model.ValidIdent(ch.Name)
		}
	}
	for _, ch := range chains {
		if ch.Table.Name != t.Name {
			continue
		}
		mc := convertChain(ch, mt)
		rules, err := c.c.GetRules(t, ch)
		if err != nil {
			return nil, fmt.Errorf("list rules (%s/%s/%s): %w",
				mt.Family, t.Name, ch.Name, err)
		}
		for _, r := range rules {
			rr := raw[ruleKey{mt.Family, t.Name, r.Handle}]
			text, quotes := "", rr.quotes
			if plainNames {
				text = c.texts.known[rr.id].text
			}
			for _, e := range r.Exprs {
				if l, ok := e.(*expr.Lookup); ok {
					quotes += setQuotes[l.SetName]
				}
			}
			mr := convertRule(r, mc, setIndex, missingExprs(rr, r), text, quotes)
			mr.ID = rr.id
			mr.Conditional = rr.conditional()
			for _, name := range rr.sets {
				if s := setIndex[name]; s != nil {
					mr.Sets = append(mr.Sets, s)
				}
			}
			mc.Rules = append(mc.Rules, mr)
		}
		mt.Chains = append(mt.Chains, mc)
	}

	return mt, nil
}

func (c *Conn) readFlowTables(t *nftables.Table, mt *model.Table) ([]*model.FlowTable, error) {
	fts, err := c.c.ListFlowtables(t)
	if errors.Is(err, unix.EINVAL) || errors.Is(err, unix.EOPNOTSUPP) {
		return nil, nil // kernel older than 4.16: there can't be any
	}
	if err != nil {
		return nil, fmt.Errorf("list flowtables (%s/%s): %w", mt.Family, t.Name, err)
	}
	out := make([]*model.FlowTable, 0, len(fts))
	for _, f := range fts {
		mf := &model.FlowTable{Table: mt, Name: f.Name, Devices: f.Devices}
		if f.Hooknum != nil && *f.Hooknum == *nftables.FlowtableHookIngress {
			mf.Hook = "ingress" // the only hook the kernel accepts
		}
		if f.Priority != nil {
			mf.Priority = int32(*f.Priority)
		}
		out = append(out, mf)
	}
	return out, nil
}

// readSet fetches a set's metadata and elements. It also returns the
// elements as they came from the kernel.
func (c *Conn) readSet(s *nftables.Set, t *model.Table) (*model.Set, []nftables.SetElement, error) {
	ms := &model.Set{
		Table:   t,
		Name:    s.Name,
		KeyType: s.KeyType.Name,
		IsMap:   s.IsMap,

		Anonymous: s.Anonymous,
		Comment:   model.Printable(s.Comment),
		Flags: model.SetFlags{
			Constant: s.Constant,
			Dynamic:  s.Dynamic,
			Interval: s.Interval,
			Counter:  s.Counter,
			Timeout:  s.HasTimeout,
		},
		Timeout: s.Timeout,
	}
	if s.IsMap {
		ms.DataType = s.DataType.Name
		ms.ValueIsVerdict = s.DataType.Name == "verdict"
	}
	els, err := c.c.GetSetElements(s)
	if err != nil {
		// A set may legitimately have no elements; only surface real errors.
		return nil, nil, fmt.Errorf("list set elements (%s/%s/%s): %w",
			t.Family, t.Name, s.Name, err)
	}
	ms.Elements = convertSetElements(ms, els)
	ms.Size = len(ms.Elements)
	return ms, els, nil
}

func convertChain(c *nftables.Chain, t *model.Table) *model.Chain {
	mc := &model.Chain{
		Table: t,
		Name:  c.Name,
	}
	if c.Hooknum != nil {
		mc.IsBase = true
		mc.Hook = hookName(*c.Hooknum)
		mc.Type = string(c.Type)
		if c.Priority != nil {
			mc.Priority = int32(*c.Priority)
		}
		if c.Policy != nil {
			switch *c.Policy {
			case nftables.ChainPolicyAccept:
				mc.Policy = "accept"
			case nftables.ChainPolicyDrop:
				mc.Policy = "drop"
			}
		}
		mc.Device = c.Device
	}
	return mc
}

// convertRule builds our model of a rule. missing is a placeholder for
// expressions the netlink library couldn't decode, or "". text is nft's
// own listing of the rule, or "", and quotes is as for nftBody.
func convertRule(r *nftables.Rule, ch *model.Chain, sets map[string]*model.Set, missing, text string, quotes int) *model.Rule {
	rendered := RenderRule(r, sets)
	if missing != "" {
		// Up front, so a truncated listing can't hide it.
		rendered.NFT = strings.TrimSpace(missing + " " + rendered.NFT)
		rendered.HasUnknownExpr = true
	}
	comment, _ := userdata.GetString(r.UserData, userdata.TypeComment)
	if text != "" {
		if body, ok := nftBody(text, comment, r.Exprs, quotes); ok {
			rendered.NFT, rendered.HasUnknownExpr = body, false
			if rendered.Verdict == "" {
				rendered.Verdict = finalStatement(body)
			}
		}
	}
	mr := &model.Rule{
		Chain:   ch,
		Handle:  r.Handle,
		NFT:     rendered.NFT,
		IIfName: rendered.IIfName,
		OIfName: rendered.OIfName,
		SAddr:   rendered.SAddr,
		DAddr:   rendered.DAddr,
		SPort:   rendered.SPort,
		DPort:   rendered.DPort,
		Proto:   rendered.Proto,
		CTState: rendered.CTState,
		Verdict: rendered.Verdict,
	}
	if rendered.HasCounter {
		mr.Counter = model.Counter{
			Packets: rendered.CounterPackets,
			Bytes:   rendered.CounterBytes,
			Present: true,
		}
	}
	mr.HasUnknownExpr = rendered.HasUnknownExpr
	if comment != "" {
		// Kernel-supplied free text: it ends up on the terminal, in the
		// clipboard and in nft scripts. nft has no way to escape a
		// quote inside a string, so it can't be allowed to contain one.
		c := strings.ReplaceAll(model.Printable(comment), `"`, "'")
		mr.Comment = c
		// nft's textual form puts the comment at the end of the rule.
		mr.NFT = mr.NFT + ` comment "` + c + `"`
	}
	mr.RebuildSearchKey()
	return mr
}

// hookName converts a kernel hook number to its nft name.
func hookName(h nftables.ChainHook) string {
	switch h {
	case *nftables.ChainHookPrerouting:
		return "prerouting"
	case *nftables.ChainHookInput:
		return "input"
	case *nftables.ChainHookForward:
		return "forward"
	case *nftables.ChainHookOutput:
		return "output"
	case *nftables.ChainHookPostrouting:
		return "postrouting"
	case *nftables.ChainHookIngress:
		return "ingress"
	case *nftables.ChainHookEgress:
		return "egress"
	}
	return fmt.Sprintf("hook<%d>", h)
}

func familyName(f nftables.TableFamily) string {
	switch f {
	case nftables.TableFamilyIPv4:
		return "ip"
	case nftables.TableFamilyIPv6:
		return "ip6"
	case nftables.TableFamilyINet:
		return "inet"
	case nftables.TableFamilyARP:
		return "arp"
	case nftables.TableFamilyBridge:
		return "bridge"
	case nftables.TableFamilyNetdev:
		return "netdev"
	}
	return fmt.Sprintf("family<%d>", f)
}
