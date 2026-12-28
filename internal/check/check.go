// Package check looks for rules, chains and sets that do nothing: rules that
// no packet gets to, repeated ones, and what no rule uses.
//
// It would rather miss something than report a rule that does have an effect,
// as people will delete rules on the strength of it. So rules that it
// doesn't fully understand count as if they could do anything.
package check

import (
	"fmt"
	"math"
	"net/netip"
	"slices"
	"strings"

	"github.com/dobrevit/nft-tui/internal/model"
	"github.com/dobrevit/nft-tui/internal/nft"
)

// Kind is a kind of finding, from the most to the least serious.
type Kind int

const (
	// NeverRuns is a rule that would do something else than the one ahead
	// of it that takes all its packets.
	NeverRuns Kind = iota
	// Redundant is a rule that comes too late to do what has been done.
	Redundant
	// Repeated is a rule that does the same thing a second time.
	Repeated
	UnusedChain
	UnusedSet
	// NoHits is a rule whose counter is still zero.
	NoHits
)

func (k Kind) String() string {
	return [...]string{"never runs", "redundant", "repeated", "unused chain", "unused set", "no hits"}[k]
}

// Finding is about a rule, a chain or a set.
type Finding struct {
	Kind  Kind
	Table *model.Table
	Chain *model.Chain // nil for a set
	Rule  *model.Rule  // nil for a chain or set
	Set   *model.Set
	By    *model.Rule // the rule that is why
	Text  string      // the reason in a sentence
}

// Ruleset checks all tables.
func Ruleset(rs *model.Ruleset) []Finding {
	var out []Finding
	for _, t := range rs.Tables {
		c := newChecker(t)
		for _, ch := range t.Chains {
			out = append(out, c.rules(ch)...)
		}
		out = append(out, c.unusedChains()...)
		out = append(out, c.unusedSets()...)
	}
	slices.SortStableFunc(out, func(a, b Finding) int { return int(a.Kind) - int(b.Kind) })
	return out
}

// checker checks one table.
type checker struct {
	table  *model.Table
	chains map[string]*model.Chain
	parsed map[*model.Rule]*parsed
	about  map[string]*chainFacts
}

// chainFacts is what matters to a rule that jumps to the chain.
type chainFacts struct {
	effects effect
	ends    bool // no packet comes back
}

func newChecker(t *model.Table) *checker {
	c := &checker{
		table: t, chains: map[string]*model.Chain{}, parsed: map[*model.Rule]*parsed{}, about: map[string]*chainFacts{},
	}
	for _, ch := range t.Chains {
		c.chains[ch.Name] = ch
		for _, r := range ch.Rules {
			p := parse(r)
			c.parsed[r] = &p
		}
	}
	return c
}

func disabled(r *model.Rule) bool { return strings.HasPrefix(r.NFT, model.OffMark) }

// facts looks into a chain, and those it leads to.
func (c *checker) facts(name string) chainFacts {
	if f := c.about[name]; f != nil {
		return *f
	}
	ch := c.chains[name]
	if ch == nil {
		return chainFacts{effects: setsAny}
	}
	f := &chainFacts{}
	c.about[name] = f
	open := true // packets may get here, and none has returned
	for _, r := range ch.Rules {
		p := c.parsed[r]
		f.effects |= c.effects(p)
		if !open || f.ends {
			continue
		}
		switch {
		case c.always(p):
			f.ends = true
		case p.returns, slices.ContainsFunc(p.gotos, func(to string) bool { return !c.facts(to).ends }):
			// After a goto, packets don't come back here, but further up.
			open = false
		}
	}
	return *f
}

// effects returns what may change after p, including where it leads.
func (c *checker) effects(p *parsed) effect {
	out := p.effects
	for _, to := range p.targets {
		out |= c.facts(to).effects
	}
	return out
}

// always reports whether p ends the way of any packet through the table's
// chains, so that none returns to where the chain was called from.
func (c *checker) always(p *parsed) bool {
	for _, e := range p.ends {
		if len(e.when) > 0 || e.verdict == "return" {
			continue
		}
		if to, ok := strings.CutPrefix(e.verdict, "goto "); !ok || c.facts(to).ends {
			return true
		}
	}
	return c.jumpsForGood(p) && len(p.jump.when) == 0
}

// jumpsForGood reports whether p.jump is to a chain that no packet returns
// from.
func (c *checker) jumpsForGood(p *parsed) bool {
	return p.jump != nil && c.facts(strings.TrimPrefix(p.jump.verdict, "jump ")).ends
}

// rules checks the rules of a chain.
func (c *checker) rules(ch *model.Chain) []Finding {
	var (
		out  []Finding
		seen = newIndex()
		same = map[string]*model.Rule{}
	)
	for i, r := range ch.Rules {
		if disabled(r) {
			continue
		}
		p := c.parsed[r]
		found := Finding{Table: c.table, Chain: ch, Rule: r}
		text := nft.WithoutCounts(r.NFT)
		if r.Comment != "" {
			text = strings.TrimSuffix(text, ` comment "`+r.Comment+`"`)
		}
		if by := seen.find(p.pre); by != nil {
			found.By = by.rule
			found.Kind = NeverRuns
			if by.verdict == p.verdict {
				found.Kind = Redundant
			}
			found.Text = reason(by, len(by.when) == 0)
			out = append(out, found)
			continue
		}
		if first := same[text]; first != nil && p.repeats {
			found.Kind, found.By = Repeated, first
			found.Text = fmt.Sprintf("Rule #%d is the same.", first.Handle)
			out = append(out, found)
		} else if r.Counter.Present && r.Counter.Packets == 0 {
			found.Kind = NoHits
			found.Text = "No packet has matched since the rule was loaded or its counter was reset."
			out = append(out, found)
		}
		if same[text] == nil {
			same[text] = r
		}
		// Only then, as the rule's own changes come after its conditions.
		seen.forget(c.effects(p))
		for _, e := range p.ends {
			seen.add(&covering{end: e, rule: r, order: i})
		}
		if c.jumpsForGood(p) {
			seen.add(&covering{end: *p.jump, rule: r, order: i})
		}
	}
	return out
}

func reason(by *covering, all bool) string {
	what := "that this rule matches"
	if all {
		what = "that gets there"
	}
	does := map[string]string{
		"accept": "accepts", "drop": "drops", "reject": "rejects", "return": "returns from the chain with",
		"masquerade": "masquerades", "redirect": "redirects", "snat": "translates the source of", "dnat": "translates the destination of",
	}[by.verdict]
	if verb, chain, ok := strings.Cut(by.verdict, " "); ok {
		if verb == "jump" {
			return fmt.Sprintf("Rule #%d comes first and sends every packet %s to chain %s, from where none returns.", by.rule.Handle, what, chain)
		}
		return fmt.Sprintf("Rule #%d comes first and sends every packet %s to chain %s for good.", by.rule.Handle, what, chain)
	}
	return fmt.Sprintf("Rule #%d comes first and %s every packet %s.", by.rule.Handle, does, what)
}

// unusedChains finds the chains that no base chain leads to.
func (c *checker) unusedChains() []Finding {
	used := map[string]bool{}
	var visit func(string)
	visit = func(name string) {
		ch := c.chains[name]
		if ch == nil || used[name] {
			return
		}
		used[name] = true
		for _, r := range ch.Rules {
			for _, to := range c.parsed[r].targets {
				visit(to)
			}
		}
	}
	for _, ch := range c.table.Chains {
		if ch.IsBase {
			visit(ch.Name)
		}
	}
	// A map that no rule uses still keeps the kernel from deleting them.
	mentioned := map[string]string{}
	for _, s := range c.table.Sets {
		for i := range s.Elements {
			if verb, chain, ok := strings.Cut(s.Elements[i].Value, " "); ok && s.ValueIsVerdict && (verb == "jump" || verb == "goto") {
				mentioned[chain] = "map " + s.Name
			}
		}
	}
	for _, ch := range c.table.Chains {
		for _, r := range ch.Rules {
			for _, to := range c.parsed[r].targets {
				mentioned[to] = "chain " + ch.Name
			}
		}
	}
	var out []Finding
	for _, ch := range c.table.Chains {
		if used[ch.Name] || strings.HasPrefix(ch.Name, "__") { // part of a rule
			continue
		}
		text := "No rule leads there."
		if by := mentioned[ch.Name]; by != "" {
			text = "Only " + by + " leads there, which isn't used either."
		}
		out = append(out, Finding{Kind: UnusedChain, Table: c.table, Chain: ch, Text: text})
	}
	return out
}

func (c *checker) unusedSets() []Finding {
	used := map[*model.Set]bool{}
	for _, ch := range c.table.Chains {
		for _, r := range ch.Rules {
			if r.ID == (model.RuleID{}) {
				return nil // we don't know yet what it uses
			}
			for _, s := range r.Sets {
				used[s] = true
			}
		}
	}
	var out []Finding
	for _, s := range c.table.Sets {
		if s.Anonymous || used[s] {
			continue
		}
		what := "set"
		if s.IsMap {
			what = "map"
		}
		out = append(out, Finding{Kind: UnusedSet, Table: c.table, Set: s, Text: "No rule uses this " + what + "."})
	}
	return out
}

// --- finding the rule that covers another ------------------------------------

// covering is a rule that ends the chain for some packets.
type covering struct {
	end
	rule  *model.Rule
	order int
	void  bool // something it depends on may have changed since
}

// index finds the rules that take all packets of another, without comparing
// each with each: rulesets can have 50,000.
type index struct {
	any  *covering // takes every packet
	by   map[string][]*covering
	wide []*covering // those that don't fit in by
	all  []*covering

	compared int // how many rules find looked at, for the test
}

func newIndex() *index { return &index{by: map[string][]*covering{}} }

// key identifies a value that a packet, or another value, can be looked up by.
func key(sel string, v value) string { return sel + "\x00" + v.text + "\x00" + v.lo + "\x00" + v.hi }

func (x *index) add(c *covering) {
	if len(c.when) == 0 {
		x.any = c // the only one, as the rules after it never run
		return
	}
	x.all = append(x.all, c)
	// Any one of the conditions will do, so take the rarest.
	var (
		best []string
		size = math.MaxInt
	)
	for i := range c.when {
		if keys := keysOf(&c.when[i]); keys != nil {
			most := 0
			for _, k := range keys {
				most = max(most, len(x.by[k]))
			}
			if most < size {
				best, size = keys, most
			}
		}
	}
	if best == nil {
		x.wide = append(x.wide, c)
		return
	}
	for _, k := range best {
		x.by[k] = append(x.by[k], c)
	}
}

// keysOf returns the keys to store a condition under, or nil if a value
// can satisfy it that isn't found by its own key or a network around it.
func keysOf(c *clause) []string {
	if c.vals == nil {
		return []string{textKey(c)}
	}
	if c.neg {
		return nil
	}
	var out []string
	for _, v := range c.vals {
		switch {
		case v.lo == "":
			out = append(out, key(c.sel, value{text: v.text}))
		case v.lo == v.hi || isPrefix(c.sel, v):
			out = append(out, key(c.sel, value{lo: v.lo, hi: v.hi}))
		default:
			return nil
		}
	}
	return out
}

func textKey(c *clause) string { return fmt.Sprintf("%s\x01%v%s", c.sel, c.neg, c.text) }

func isAddr(sel string) bool {
	return strings.HasPrefix(sel, "ip") && strings.HasSuffix(sel, "addr") && !strings.Contains(sel, " . ")
}

func isPrefix(sel string, v value) bool {
	if !isAddr(sel) {
		return false
	}
	addr, _ := netip.AddrFromSlice([]byte(v.lo))
	for bits := addr.BitLen(); bits >= 0; bits-- {
		p, _ := addr.Prefix(bits)
		if lo, hi := prefixRange(p); lo != v.lo {
			return false
		} else if hi == v.hi {
			return true
		}
	}
	return false
}

// find returns the first rule that takes every packet that all of when hold
// for, or nil.
func (x *index) find(when []clause) *covering {
	best := x.any
	try := func(list []*covering) {
		for _, c := range list {
			if best != nil && c.order >= best.order {
				return // they are in order
			}
			x.compared++
			if !c.void && coversAll(c.when, when) {
				best = c
				return
			}
		}
	}
	when = withImplied(when)
	for i := range when {
		c := &when[i]
		try(x.by[textKey(c)])
		if c.neg || c.vals == nil {
			continue
		}
		// One value is enough: a condition that covers c covers them all.
		v := c.vals[0]
		if v.lo == "" {
			try(x.by[key(c.sel, value{text: v.text})])
			continue
		}
		try(x.by[key(c.sel, value{lo: v.lo, hi: v.hi})])
		if isAddr(c.sel) {
			addr, _ := netip.AddrFromSlice([]byte(v.lo))
			for bits := range addr.BitLen() + 1 {
				p, _ := addr.Prefix(bits)
				lo, hi := prefixRange(p)
				try(x.by[key(c.sel, value{lo: lo, hi: hi})])
			}
		}
	}
	try(x.wide)
	return best
}

func coversAll(as, bs []clause) bool {
	for i := range as {
		if !slices.ContainsFunc(bs, func(b clause) bool { return as[i].covers(&b) }) {
			return false
		}
	}
	return true
}

// withImplied adds what follows from the conditions: `tcp dport 22` holds
// only for TCP.
func withImplied(when []clause) []clause {
	out := slices.Clone(when)
	for i := range when {
		c := &when[i]
		if strings.Contains(c.sel, " . ") {
			continue
		}
		proto, field, _ := strings.Cut(c.sel, " ")
		switch proto {
		case "tcp", "udp", "udplite", "sctp", "dccp":
			out = append(out, word("meta l4proto", proto))
			if slices.Contains(portFields, field) {
				th := *c
				th.sel = "th " + field
				out = append(out, th)
			}
		case "icmp", "icmpv6":
			out = append(out, word("meta l4proto", proto))
		case "ip":
			out = append(out, word("meta nfproto", "ipv4"))
		case "ip6":
			out = append(out, word("meta nfproto", "ipv6"))
		}
	}
	return out
}

// forget voids the rules whose conditions may give another result now.
func (x *index) forget(e effect) {
	if e == 0 {
		return
	}
	if e&setsAny != 0 {
		x.by, x.wide, x.all = map[string][]*covering{}, nil, nil
		return
	}
	depends := func(c *clause) bool {
		// The routing table may be chosen by mark.
		if e&setsMark != 0 && (strings.Contains(c.sel, "mark") || strings.HasPrefix(c.sel, "fib")) {
			return true
		}
		return e&setsSets != 0 && strings.HasPrefix(c.text, "@")
	}
	for _, c := range x.all {
		for i := range c.when {
			c.void = c.void || depends(&c.when[i])
		}
	}
}
