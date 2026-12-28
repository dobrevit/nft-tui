package nft

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"os/exec"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/google/nftables/expr"

	"github.com/dobrevit/nft-tui/internal/model"
)

// Our own renderer covers the common expressions; nft covers all of them
// and spells them the way admins expect. So if nft is installed, rules
// are shown in its words. Everything else (counters, the columns, which
// rules exist) keeps coming from netlink, and so does the text of any
// rule whose listing we can't trust or don't have.

const (
	listTimeout = 10 * time.Second
	// listRetry is how long to leave nft alone after it failed. Without
	// it a broken nft would be started on every refresh.
	listRetry = time.Minute
)

// ruleTexts remembers nft's text for each rule, so that nft runs only
// for tables that have changed.
type ruleTexts struct {
	list func(family model.Family, table string) (string, error)
	dump func() (map[ruleKey]rawRule, error)

	links func() (string, error)

	known  map[model.RuleID]ruleText
	paused time.Time // don't run nft before
}

type ruleText struct {
	text string // "" if nft's isn't usable
	// links is the interfaces that existed when nft printed text, if text
	// depends on them: `iif "eth0"` is only a number in the kernel.
	links string
}

var usesLinks = regexp.MustCompile(`\b(iif|oif|sdif|device|fwd)\b`)

func newRuleTexts() *ruleTexts {
	return &ruleTexts{list: listTable, dump: dumpRules, links: linkNames}
}

// linkNames returns the index and name of every network interface.
func linkNames() (string, error) {
	links, err := net.Interfaces()
	if err != nil {
		return "", err
	}
	var sb strings.Builder
	for _, l := range links {
		fmt.Fprintf(&sb, "%d %s\n", l.Index, l.Name)
	}
	return sb.String(), nil
}

// listTable runs nft for one table: with handles, without counter values
// (they come from netlink) and without the contents of named sets (which
// can be huge).
func listTable(family model.Family, table string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), listTimeout)
	defer cancel()
	out, err := exec.CommandContext(ctx, "nft", "-a", "-s", "-t", "list", "table", string(family), table).Output()
	if err != nil {
		return "", exitDetail(err)
	}
	return string(out), nil
}

// update brings known in line with the rules in raw.
func (rt *ruleTexts) update(raw map[ruleKey]rawRule) {
	links, linkErr := rt.links()
	known := make(map[model.RuleID]ruleText, len(raw))
	type tableRules map[uint64]rawRule
	changed := map[tableRef]tableRules{}
	for key, rule := range raw {
		if text, ok := rt.known[rule.id]; ok && (text.links == "" || linkErr == nil && text.links == links) {
			known[rule.id] = text
		} else if rule.id.Table != 0 && model.ValidIdent(key.table) {
			changed[tableRef{key.family, key.table}] = nil
		}
	}
	rt.known = known
	if len(changed) == 0 || time.Now().Before(rt.paused) {
		return
	}
	for key, rule := range raw {
		ref := tableRef{key.family, key.table}
		if rules, ok := changed[ref]; ok {
			if rules == nil {
				rules = tableRules{}
				changed[ref] = rules
			}
			rules[key.handle] = rule
		}
	}

	found := map[ruleKey]string{}
	for ref, rules := range changed {
		listing, err := rt.list(ref.family, ref.name)
		if err != nil {
			if !errors.Is(err, exec.ErrNotFound) {
				slog.Warn("nft list failed; using the built-in renderer", "table", ref.name, "err", err.Error())
			}
			rt.paused = time.Now().Add(listRetry)
			return
		}
		texts, err := parseListing(listing)
		if err == nil && len(texts) != len(rules) {
			err = fmt.Errorf("%d rules listed, %d expected", len(texts), len(rules))
		}
		if err != nil {
			slog.Warn("can't use nft's listing", "table", ref.name, "err", err.Error())
		}
		for handle, rule := range rules {
			if text, ok := texts[handle]; err == nil && ok {
				found[ruleKey{ref.family, ref.name, handle}] = text
			} else {
				known[rule.id] = ruleText{}
			}
		}
	}

	// nft read the kernel later than we did. Only a rule that was the same
	// before and after was also that rule in between.
	after, err := rt.dump()
	if err != nil {
		return
	}
	for key, text := range found {
		if id := raw[key].id; after[key].id == id {
			rt := ruleText{text: text}
			if usesLinks.MatchString(text) {
				if linkErr != nil {
					continue
				}
				rt.links = links
			}
			known[id] = rt
		}
	}
}

// parseListing extracts the text of each rule, by handle, from the
// output of `nft -a list table`.
//
// Names and comments in there were chosen by whoever created them and may
// contain line breaks, so any line can be a forgery. But nft puts every
// rule on one line of its own, so the real line is always there as well:
// if no handle is listed twice, nothing was forged. The caller checks that
// there are no rules too many.
func parseListing(listing string) (map[uint64]string, error) {
	out := map[uint64]string{}
	for _, line := range strings.Split(listing, "\n") {
		text, ok := strings.CutPrefix(line, "\t\t")
		if !ok {
			continue
		}
		text, handle, ok := cutHandle(text)
		if !ok {
			continue // hook, policy, comment, contents of a set
		}
		if _, dup := out[handle]; dup {
			return nil, fmt.Errorf("handle %d listed twice", handle)
		}
		out[handle] = text
	}
	return out, nil
}

// cutHandle splits a trailing `# handle N` off line.
func cutHandle(line string) (text string, handle uint64, ok bool) {
	i := strings.LastIndex(line, "# handle ")
	if i < 0 {
		return line, 0, false
	}
	handle, err := strconv.ParseUint(line[i+len("# handle "):], 10, 64)
	if err != nil {
		return line, 0, false
	}
	return strings.TrimSpace(line[:i]), handle, true
}

// nftBody turns nft's text for a rule into the body we show: without the
// comment, which the caller adds in sanitised form, and with counter
// values. quotes is the number of quotes found inside the rule's strings.
// ok is false if the text isn't fit to be shown as the rule, let alone to
// be fed back to nft.
func nftBody(text, comment string, exprs []expr.Any, quotes int) (body string, ok bool) {
	if comment != "" {
		if text, ok = strings.CutSuffix(text, `comment "`+comment+`"`); !ok {
			return "", false
		}
	}
	// A string can pass for rule syntax: an interface called `a" accept "b`
	// is printed as `iifname "a" accept "b"`. That takes two quotes, as
	// with an odd number the text doesn't add up.
	if quotes > 1 && strings.Contains(text, `"`) {
		return "", false
	}
	var counters []*expr.Counter
	for _, e := range exprs {
		if c, ok := e.(*expr.Counter); ok {
			counters = append(counters, c)
		}
	}

	var (
		out   []string
		depth int
		words = splitQuoted(text)
	)
	for i, w := range words {
		out = append(out, w)
		switch {
		case w != model.Printable(w):
			return "", false
		case quotedWord.MatchString(w), isComparison(w):
			continue
		case strings.ContainsAny(w, ";#\\$`<>\""):
			return "", false
		case w == "xt": // an iptables extension: nft can't parse those
			return "", false
		case w == "cgroupv2": // names a directory, which may contain quotes
			return "", false
		}
		if depth += strings.Count(w, "{") - strings.Count(w, "}"); depth < 0 {
			return "", false
		}
		if w == "counter" && depth == 0 && (i+1 == len(words) || words[i+1] != "name") {
			if len(counters) == 0 {
				return "", false
			}
			out = append(out, fmt.Sprintf("packets %d bytes %d", counters[0].Packets, counters[0].Bytes))
			counters = counters[1:]
		}
	}
	return strings.Join(out, " "), len(out) > 0 && depth == 0 && len(counters) == 0
}

// finalStatement returns the statement in body that settles a packet's
// fate without being a verdict to the kernel, for the verdict column.
func finalStatement(body string) string {
	words := splitQuoted(body)
	for i, w := range words {
		switch w {
		case "masquerade", "redirect", "reject", "queue":
			return w
		case "snat", "dnat": // but not `ct status dnat`
			if i+1 < len(words) && (words[i+1] == "to" || words[i+1] == "ip" || words[i+1] == "ip6") {
				return w
			}
		}
	}
	return ""
}

// quotedWord is a string as nft prints it, perhaps as part of a list.
var quotedWord = regexp.MustCompile(`^"[^"]*",?$`)

func isComparison(w string) bool {
	switch w {
	case "<", ">", "<=", ">=", "<<", ">>":
		return true
	}
	return false
}

// splitQuoted is strings.Fields, but keeps quoted strings in one piece.
func splitQuoted(s string) []string {
	var (
		words  []string
		start  = -1
		quoted bool
	)
	for i, r := range s {
		if r == '"' {
			quoted = !quoted
		}
		if r == ' ' && !quoted {
			if start >= 0 {
				words = append(words, s[start:i])
			}
			start = -1
		} else if start < 0 {
			start = i
		}
	}
	if start >= 0 {
		words = append(words, s[start:])
	}
	return words
}
