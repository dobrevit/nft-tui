package check

import (
	"encoding/binary"
	"net/netip"
	"slices"
	"strconv"
	"strings"

	"github.com/dobrevit/nft-tui/internal/model"
	"github.com/dobrevit/nft-tui/internal/nft"
)

// This file reads the text of a rule as far as needed to compare it with
// others. What it doesn't know it calls opaque, and nothing is concluded
// from that part.

// clause is a condition on a packet, such as `tcp dport { 22, 80 }`. Within
// a rule all of them have to hold.
type clause struct {
	sel  string // what is compared: "tcp dport"
	text string // the rest of it, as written
	neg  bool   // !=
	vals []value
	// With vals nil, all we know is that the same text means the same.
}

// value is one of the values that a packet may have, or a range of them.
type value struct {
	text   string
	lo, hi string // comparable if not empty
}

func (v value) contains(w value) bool {
	if v.lo == "" || w.lo == "" {
		return v.text == w.text
	}
	return v.lo <= w.lo && w.hi <= v.hi
}

// apart reports whether no packet can have both. False if unsure.
func (v value) apart(w value) bool {
	return v.lo != "" && w.lo != "" && (v.hi < w.lo || w.hi < v.lo)
}

// covers reports whether a holds for any packet that b holds for.
func (a *clause) covers(b *clause) bool {
	if a.sel != b.sel {
		return false
	}
	if a.neg == b.neg && a.text == b.text {
		return true
	}
	if a.vals == nil || b.vals == nil {
		return false
	}
	// within reports whether each of xs is in one of ys.
	within := func(xs, ys []value) bool {
		return !slices.ContainsFunc(xs, func(x value) bool {
			return !slices.ContainsFunc(ys, func(y value) bool { return y.contains(x) })
		})
	}
	switch {
	case !a.neg && !b.neg:
		return within(b.vals, a.vals)
	case a.neg && b.neg:
		return within(a.vals, b.vals)
	case a.neg:
		return !slices.ContainsFunc(b.vals, func(x value) bool {
			return slices.ContainsFunc(a.vals, func(y value) bool { return !y.apart(x) })
		})
	}
	return false
}

// effect is what a rule changes that later conditions may look at.
type effect uint8

const (
	setsMark effect = 1 << iota
	setsSets        // elements of sets
	setsAny
)

// end is a way in which a rule ends the evaluation of its chain.
type end struct {
	verdict string // "accept", "goto x", …
	when    []clause
}

// parsed is what we understand of a rule.
type parsed struct {
	// pre are the conditions ahead of anything the rule does. If they
	// can't all hold, it has no effect at all.
	pre []clause
	// ends is empty if the rule doesn't always end the chain when its
	// conditions hold, or if we can't tell.
	ends []end
	// jump is set if the rule always jumps when its conditions hold.
	jump *end
	// verdict is the final statement, "" if there is none.
	verdict string
	// repeats is set if a second rule like this makes no sense. That isn't
	// so for counters, nor for rate limits.
	repeats bool
	effects effect
	targets []string // chains it may jump or go to
	gotos   []string // those of them it may go to
	returns bool     // it may return from the chain
}

var (
	// changers are words in statements that change the packet, its
	// connection or a set.
	changers = []string{
		"set", "add", "update", "delete", "destroy", "reset", "notrack", "tproxy", "synproxy", "flow", "secmark", "dup", "xt",
	}
	verdicts = []string{"accept", "drop", "return"}

	addrFields = []string{"saddr", "daddr"}
	portFields = []string{"sport", "dport"}
	fieldsOf   = map[string][]string{
		"ip":      {"saddr", "daddr", "protocol", "ttl", "dscp", "length"},
		"ip6":     {"saddr", "daddr", "nexthdr", "hoplimit", "dscp", "length"},
		"tcp":     {"sport", "dport", "flags"},
		"udp":     portFields,
		"udplite": portFields,
		"sctp":    portFields,
		"dccp":    portFields,
		"th":      portFields,
		"icmp":    {"type", "code"},
		"icmpv6":  {"type", "code"},
		"ether":   {"saddr", "daddr", "type"},
		"vlan":    {"id"},
		"meta": {
			"l4proto", "nfproto", "protocol", "mark", "skuid", "skgid", "pkttype", "iiftype", "oiftype",
			"iif", "oif", "iifname", "oifname",
		},
		"ct": {"state", "status", "mark", "direction"},
	}
	// bitFields hold several flags at once, so that `x` is no value but
	// asks for a flag.
	bitFields = []string{"tcp flags", "ct status"}
)

type parser struct {
	words []string
	i     int
}

func (p *parser) peek(n int) string {
	if p.i+n < len(p.words) {
		return p.words[p.i+n]
	}
	return ""
}

func (p *parser) next() string {
	w := p.peek(0)
	p.i++
	return w
}

// take consumes w if it is next.
func (p *parser) take(w string) bool {
	if p.peek(0) != w || w == "" {
		return false
	}
	p.i++
	return true
}

// parse reads a rule.
func parse(r *model.Rule) parsed {
	text := nft.WithoutCounts(r.NFT)
	if r.Comment != "" {
		text = strings.TrimSuffix(text, ` comment "`+r.Comment+`"`)
	}
	p := &parser{words: nft.Words(text)}
	out := parsed{}
	leads := func(verb, chain string) {
		switch verb {
		case "return":
			out.returns = true
		case "goto":
			out.gotos = append(out.gotos, chain)
			fallthrough
		case "jump":
			if !slices.Contains(out.targets, chain) {
				out.targets = append(out.targets, chain)
			}
		}
	}
	for i, w := range p.words {
		chain := ""
		if i+1 < len(p.words) {
			chain = strings.TrimSuffix(p.words[i+1], ",")
		}
		leads(strings.TrimSuffix(w, ","), chain)
	}
	for _, s := range r.Sets { // what a map may tell it to do
		if s.Anonymous || !s.ValueIsVerdict {
			continue
		}
		for i := range s.Elements {
			verb, chain, _ := strings.Cut(s.Elements[i].Value, " ")
			leads(verb, chain)
		}
	}

	// With an unknown expression, the text isn't all there is.
	known := !r.HasUnknownExpr && out.statements(p, r.Chain.Table.Family)
	if !known {
		out.repeats = false
		if r.HasUnknownExpr || slices.ContainsFunc(p.words, func(w string) bool { return slices.Contains(changers, w) }) {
			out.effects = setsAny
		}
		out.verdict = r.Verdict
	}
	// The kernel's idea of the rule has the last word on whether it
	// has conditions.
	out.ends = slices.DeleteFunc(out.ends, func(e end) bool { return len(e.when) == 0 && r.Conditional })
	if out.jump != nil && len(out.jump.when) == 0 && r.Conditional {
		out.jump = nil
	}
	return out
}

// statements reads the rule from p. It returns false when it comes to
// something it doesn't know.
func (out *parsed) statements(p *parser, family model.Family) bool {
	var (
		all    []clause
		acted  bool   // pre is complete
		always = true // when all hold, the rule gets this far
		does   bool   // more than counting
	)
	defer func() { out.repeats = out.repeats && does }()
	out.repeats = true
	finish := func(verdict string, extra ...clause) {
		if always {
			out.ends = append(out.ends, end{verdict, append(slices.Clone(all), extra...)})
		}
	}
	for p.i < len(p.words) {
		word := p.peek(0)
		start := p.i
		if sel, ok := p.selector(); ok {
			switch {
			case p.peek(0) == "set":
				if sel != "meta mark" && sel != "ct mark" {
					p.i = start
					return false
				}
				acted, does = true, true
				out.effects |= setsMark
				p.i++
				if _, err := strconv.ParseUint(p.next(), 0, 32); err != nil {
					out.effects = setsAny // whatever comes next
					return false
				}
				continue
			case p.take("vmap"):
				acted, does = true, true
				group, ok := p.primary()
				if !ok {
					return false
				}
				for verdict, keys := range vmapEnds(sel, group) {
					finish(verdict, keys)
				}
				always = false // a packet that isn't in the map goes to the next rule
				continue
			}
			c, ok := p.condition(sel)
			if !ok {
				return false
			}
			if out.effects != 0 {
				always = false // it may look at what the rule itself changed
			}
			all = append(all, c)
			if !acted {
				out.pre = append(out.pre, c)
			}
			continue
		}

		acted = true
		p.i++
		switch word {
		case "counter":
			if p.take("name") {
				p.i++
			}
		case "log":
			p.log()
		case "limit":
			always, out.repeats = false, false
			if p.take("name") {
				p.i++
				continue
			}
			if !p.take("rate") {
				return false
			}
			p.take("over")
			if !strings.Contains(p.next(), "/") { // 10 mbytes/second
				p.i++
			}
			if p.take("burst") {
				p.i += 2
			}
		case "meta": // only this one isn't a selector
			if !p.take("nftrace") || !p.take("set") {
				return false
			}
			p.i++
			does = true
		case "add", "update", "delete":
			does = true
			always = false // the set may be full, or have a limit of its own
			out.effects |= setsSets
			p.i++ // the set
			if _, ok := p.primary(); !ok {
				return false
			}
		case "jump", "goto":
			does = true
			out.verdict = word + " " + p.next()
			if word == "goto" {
				finish(out.verdict)
			} else if always {
				out.jump = &end{out.verdict, all}
			}
			return p.i == len(p.words)
		case "accept", "drop", "return":
			does = true
			out.verdict = word
			finish(word)
			return p.i == len(p.words)
		case "reject", "snat", "dnat", "masquerade", "redirect":
			does = true
			out.verdict = word
			rest := p.words[p.i:]
			p.i = len(p.words)
			extra, ok := needs(word, rest, family)
			if !ok {
				return false
			}
			finish(word, extra...)
			return true
		default:
			return false
		}
	}
	return p.i == len(p.words)
}

// needs returns the conditions that a statement brings along, which nft
// doesn't list. ok is false if the statement doesn't always work.
func needs(statement string, args []string, family model.Family) (extra []clause, ok bool) {
	version := func(v string) []clause {
		if family != model.FamilyINet && family != model.FamilyBridge && family != model.FamilyNetdev {
			return nil
		}
		return []clause{word("meta nfproto", v)}
	}
	if len(args) == 0 {
		return nil, true
	}
	if statement == "reject" {
		if args[0] != "with" || len(args) < 2 {
			return nil, false
		}
		switch args[1] {
		case "tcp":
			return []clause{word("meta l4proto", "tcp")}, true
		case "icmp":
			return version("ipv4"), true
		case "icmpv6":
			return version("ipv6"), true
		case "icmpx":
			return nil, true
		}
		return nil, false
	}
	// With a map, there may be no address for the packet.
	if slices.ContainsFunc(args, func(a string) bool { return strings.Contains(a, "{") || strings.HasPrefix(a, "@") || a == "map" }) {
		return nil, false
	}
	switch args[0] {
	case "ip":
		return version("ipv4"), true
	case "ip6":
		return version("ipv6"), true
	}
	return nil, statement == "masquerade" || statement == "redirect" || family != model.FamilyINet
}

func (p *parser) log() {
	for {
		switch p.peek(0) {
		case "prefix", "level", "group", "snaplen", "queue-threshold":
			p.i += 2
		case "flags":
			p.i += 2
			if w := p.peek(-1); w == "tcp" || w == "ip" {
				p.i++
			}
		default:
			return
		}
	}
}

// selector reads what a condition looks at: `ip saddr`, or several joined
// by dots. It leaves p alone if there is none.
func (p *parser) selector() (string, bool) {
	start := p.i
	if p.take("fib") { // fib saddr . iif oif missing
		sel := []string{"fib"}
		for p.i < len(p.words) {
			w := p.next()
			sel = append(sel, w)
			switch p.peek(0) {
			case ".":
				sel = append(sel, p.next())
				continue
			case "oif", "oifname", "type", "check":
				return strings.Join(append(sel, p.next()), " "), true
			}
			break
		}
		p.i = start
		return "", false
	}
	var parts []string
	for {
		w := p.next()
		switch {
		case w == "iif" || w == "oif" || w == "iifname" || w == "oifname":
		case slices.Contains(fieldsOf[w], p.peek(0)):
			field := p.next()
			w += " " + field
			if strings.HasPrefix(w, "meta iif") || strings.HasPrefix(w, "meta oif") {
				if !strings.HasSuffix(w, "type") {
					w = field
				}
			}
		default:
			p.i = start
			return "", false
		}
		parts = append(parts, w)
		if !p.take(".") {
			return strings.Join(parts, " . "), true
		}
	}
}

// primary reads one value, which may be a list in braces or brackets.
func (p *parser) primary() ([]string, bool) {
	start, depth := p.i, 0
	for p.i < len(p.words) {
		w := p.next()
		if !strings.HasPrefix(w, `"`) {
			depth += strings.Count(w, "{") + strings.Count(w, "(") - strings.Count(w, "}") - strings.Count(w, ")")
		}
		if depth == 0 {
			got := p.words[start:p.i]
			return got, len(got) > 1 || !slices.Contains(verdicts, w)
		}
	}
	return nil, false
}

// condition reads the comparison that follows a selector.
func (p *parser) condition(sel string) (clause, bool) {
	c := clause{sel: sel}
	start := p.i
	plain := true // a value or a list of them
	switch p.peek(0) {
	case "==":
		p.i++
		start++
	case "!=":
		p.i++
		start++
		c.neg = true
	case "<", ">", "<=", ">=", "!":
		p.i++
		plain = false
	}
	if p.peek(0) == "&" || p.peek(0) == "/" { // ... & mask == value
		plain = false
		p.i++
	}
	first, ok := p.primary()
	if !ok {
		return c, false
	}
	for slices.Contains([]string{"&", "|", "^", "/", "<<", ">>", "==", "!=", "<", ">", "<=", ">=", "."}, p.peek(0)) {
		if p.next() != "." {
			plain = false
		}
		if _, ok := p.primary(); !ok {
			return c, false
		}
	}
	c.text = strings.Join(p.words[start:p.i], " ")
	if !plain || slices.Contains(bitFields, sel) || strings.HasPrefix(c.text, "@") {
		return c, true
	}
	items := []string{c.text}
	if first[0] == "{" {
		if len(first) != p.i-start {
			return c, true
		}
		items = elements(first)
	} else if strings.Contains(c.text, ",") && !strings.HasPrefix(c.text, `"`) {
		// A packet has just one state, so this is as good as a list. But
		// != doesn't mean the opposite.
		if sel != "ct state" || c.neg {
			return c, true
		}
		items = strings.Split(c.text, ",")
	}
	for _, item := range items {
		c.vals = append(c.vals, parseValue(sel, item))
	}
	return c, true
}

// elements splits a list in braces.
func elements(group []string) []string {
	var out []string
	cur := make([]string, 0, 1)
	for _, w := range group[1 : len(group)-1] {
		w, last := strings.CutSuffix(w, ",")
		cur = append(cur, w)
		if last {
			out = append(out, strings.Join(cur, " "))
			cur = cur[:0]
		}
	}
	return append(out, strings.Join(cur, " "))
}

// vmapEnds returns for which keys a map in a rule ends the chain, by verdict.
func vmapEnds(sel string, group []string) map[string]clause {
	if group[0] != "{" {
		return nil // a named one may change at any time
	}
	out := map[string]clause{}
	for _, el := range elements(group) {
		key, verdict, ok := strings.Cut(el, " : ")
		if !ok {
			return nil
		}
		if !slices.Contains(verdicts, verdict) && !strings.HasPrefix(verdict, "goto ") {
			continue
		}
		c := out[verdict]
		c.sel = sel
		c.vals = append(c.vals, parseValue(sel, key))
		c.text += key + "," // just has to differ from others
		out[verdict] = c
	}
	return out
}

func word(sel, text string) clause {
	return clause{sel: sel, text: text, vals: []value{parseValue(sel, text)}}
}

// parseValue makes values comparable where it can.
func parseValue(sel, text string) value {
	v := value{text: text}
	_, field, _ := strings.Cut(sel, " ")
	switch {
	case sel == "iifname" || sel == "oifname":
		name := strings.Trim(text, `"`)
		if len(text) != len(name)+2 || strings.Contains(name, `\`) {
			break
		}
		v.lo, v.hi = name, name
		if prefix, ok := strings.CutSuffix(name, "*"); ok {
			v.lo, v.hi = prefix, prefix+strings.Repeat("\xff", 16)
		}
	case sel == "meta l4proto" && (text == "icmpv6" || text == "ipv6-icmp"):
		v.text = "icmpv6" // depends on /etc/protocols
	case (sel == "ip "+field || sel == "ip6 "+field) && slices.Contains(addrFields, field):
		v.lo, v.hi = addrRange(text)
	case slices.Contains(portFields, field), sel == "meta mark", sel == "ct mark", sel == "ip ttl", sel == "ip length",
		sel == "ip6 hoplimit", sel == "ip6 length", sel == "meta skuid", sel == "meta skgid", sel == "vlan id":
		lo, hi, isRange := strings.Cut(text, "-")
		if !isRange {
			hi = lo
		}
		a, err1 := strconv.ParseUint(lo, 0, 64)
		b, err2 := strconv.ParseUint(hi, 0, 64)
		if err1 == nil && err2 == nil {
			v.lo, v.hi = number(a), number(b)
		}
	}
	return v
}

func number(n uint64) string { return string(binary.BigEndian.AppendUint64(nil, n)) }

// addrRange returns the first and last address, in network byte order.
func addrRange(text string) (lo, hi string) {
	if prefix, err := netip.ParsePrefix(text); err == nil {
		return prefixRange(prefix.Masked())
	}
	from, to, isRange := strings.Cut(text, "-")
	if !isRange {
		to = from
	}
	a, err1 := netip.ParseAddr(from)
	b, err2 := netip.ParseAddr(to)
	if err1 != nil || err2 != nil || a.BitLen() != b.BitLen() {
		return "", ""
	}
	return string(a.AsSlice()), string(b.AsSlice())
}

func prefixRange(p netip.Prefix) (lo, hi string) {
	first := p.Addr().AsSlice()
	last := slices.Clone(first)
	for i := p.Bits(); i < 8*len(last); i++ {
		last[i/8] |= 0x80 >> (i % 8)
	}
	return string(first), string(last)
}
