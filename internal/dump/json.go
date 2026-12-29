package dump

import (
	"bufio"
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"time"
	"unicode"
	"unicode/utf16"

	"github.com/dobrevit/nft-tui/internal/model"
	"github.com/dobrevit/nft-tui/internal/nft"
)

// Schema is the version of the JSON format. Scripts rely on the format:
// adding a field is fine, but removing or changing one needs a new version.
// It is described in the man page.
const Schema = 1

// The types below are the format. They are apart from those in model so that
// changes there can't alter it by accident.
//
// Lists are always there, even if empty. Other fields are left out if there
// is nothing to say.

type ruleset struct {
	Schema    int       `json:"schema"`
	FetchedAt time.Time `json:"fetched_at"`
	Tables    []table   `json:"tables"`
}

type table struct {
	Family     model.Family `json:"family"`
	Name       string       `json:"name"`
	Comment    string       `json:"comment,omitempty"`
	Chains     []chain      `json:"chains"`
	Sets       []set        `json:"sets"`
	Maps       []set        `json:"maps"`
	FlowTables []flowTable  `json:"flowtables"`
}

type chain struct {
	Name    string `json:"name"`
	Comment string `json:"comment,omitempty"`

	// Only base chains have these.
	Type     string   `json:"type,omitempty"`
	Hook     string   `json:"hook,omitempty"`
	Devices  []string `json:"devices,omitempty"`
	Priority *int32   `json:"priority,omitempty"`
	Policy   string   `json:"policy,omitempty"`

	Rules []rule `json:"rules"`
}

// The addresses and ports of our rule list aren't in here: it leaves them empty
// if they are in a set, which a script would take for "any".
type rule struct {
	Handle   uint64   `json:"handle"`
	Text     string   `json:"text"`              // changes only if the rule does
	Partial  bool     `json:"partial,omitempty"` // the text lacks something
	Disabled bool     `json:"disabled,omitempty"`
	Comment  string   `json:"comment,omitempty"`
	Verdict  string   `json:"verdict,omitempty"`
	Counter  *counter `json:"counter,omitempty"`
}

type counter struct {
	Packets uint64 `json:"packets"`
	Bytes   uint64 `json:"bytes"`
}

type set struct {
	Name      string    `json:"name"`
	Comment   string    `json:"comment,omitempty"`
	Type      string    `json:"type"`
	ValueType string    `json:"value_type,omitempty"` // maps only
	Flags     []string  `json:"flags"`
	TimeoutMS int64     `json:"timeout_ms,omitempty"`
	Elements  []element `json:"elements"`
}

type element struct {
	Key       string   `json:"key"`
	Value     string   `json:"value,omitempty"` // maps only
	Comment   string   `json:"comment,omitempty"`
	TimeoutMS int64    `json:"timeout_ms,omitempty"` // if not the set's
	ExpiresMS int64    `json:"expires_ms,omitempty"`
	Counter   *counter `json:"counter,omitempty"`
}

type flowTable struct {
	Name     string   `json:"name"`
	Hook     string   `json:"hook"`
	Priority int32    `json:"priority"`
	Devices  []string `json:"devices"`
}

// JSON writes the ruleset as one JSON document. Sets that are part of a rule
// are left out, as the rule's text contains them.
func JSON(w io.Writer, rs *model.Ruleset) error {
	out := ruleset{Schema: Schema, FetchedAt: rs.FetchedAt.UTC().Truncate(time.Second), Tables: make([]table, 0, len(rs.Tables))}
	for _, t := range rs.Tables {
		out.Tables = append(out.Tables, jsonTable(t))
	}
	var b bytes.Buffer
	enc := json.NewEncoder(&b)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	if err := enc.Encode(out); err != nil {
		return err
	}
	return escapeUnprintable(w, b.String())
}

func jsonTable(t *model.Table) table {
	out := table{
		Family: t.Family, Name: t.Name, Comment: t.Comment,
		Chains: make([]chain, 0, len(t.Chains)), Sets: []set{}, Maps: []set{},
		FlowTables: make([]flowTable, 0, len(t.FlowTables)),
	}
	for _, c := range t.Chains {
		out.Chains = append(out.Chains, jsonChain(c))
	}
	for _, s := range t.Sets {
		switch {
		case s.Anonymous:
		case s.IsMap:
			out.Maps = append(out.Maps, jsonSet(s))
		default:
			out.Sets = append(out.Sets, jsonSet(s))
		}
	}
	for _, f := range t.FlowTables {
		out.FlowTables = append(out.FlowTables, flowTable{
			Name: f.Name, Hook: f.Hook, Priority: f.Priority, Devices: append([]string{}, f.Devices...),
		})
	}
	return out
}

func jsonChain(c *model.Chain) chain {
	out := chain{Name: c.Name, Comment: c.Comment, Rules: make([]rule, 0, len(c.Rules))}
	if c.IsBase {
		out.Type, out.Hook, out.Devices, out.Priority, out.Policy = c.Type, c.Hook, c.Devices, &c.Priority, c.Policy
	}
	for _, r := range c.Rules {
		out.Rules = append(out.Rules, rule{
			Handle: r.Handle, Text: nft.DropState(r.NFT), Partial: r.HasUnknownExpr, Disabled: r.Disabled(),
			Comment: r.Comment, Verdict: r.Verdict, Counter: jsonCounter(r.Counter),
		})
	}
	return out
}

func jsonSet(s *model.Set) set {
	out := set{
		Name: s.Name, Comment: s.Comment, Type: s.KeyType, ValueType: s.DataType, Flags: []string{},
		TimeoutMS: s.Timeout.Milliseconds(), Elements: make([]element, 0, len(s.Elements)),
	}
	for _, f := range []struct {
		on   bool
		name string
	}{
		{s.Flags.Constant, "constant"}, {s.Flags.Dynamic, "dynamic"},
		{s.Flags.Interval, "interval"}, {s.Flags.Timeout, "timeout"},
	} {
		if f.on {
			out.Flags = append(out.Flags, f.name)
		}
	}
	for i := range s.Elements {
		el := &s.Elements[i]
		out.Elements = append(out.Elements, element{
			Key: el.Key, Value: el.Value, Comment: el.Comment,
			TimeoutMS: el.Timeout.Milliseconds(), ExpiresMS: el.TimeoutLeft.Milliseconds(),
			Counter: jsonCounter(el.Counter),
		})
	}
	return out
}

func jsonCounter(c model.Counter) *counter {
	if !c.Present {
		return nil
	}
	return &counter{Packets: c.Packets, Bytes: c.Bytes}
}

// escapeUnprintable writes the JSON document doc with everything escaped that
// could upset a terminal. encoding/json only does so for ASCII. Names must
// come out exactly as they are: without the odd character, one could be taken
// for another. See model.Printable for why they may contain any.
func escapeUnprintable(w io.Writer, doc string) error {
	b := bufio.NewWriter(w) // keeps the first error for Flush
	for _, r := range doc {
		switch {
		case r == '\n' || unicode.IsPrint(r):
			_, _ = b.WriteRune(r)
		case r > 0xffff:
			hi, lo := utf16.EncodeRune(r)
			fmt.Fprintf(b, `\u%04x\u%04x`, hi, lo)
		default:
			fmt.Fprintf(b, `\u%04x`, r)
		}
	}
	return b.Flush()
}
