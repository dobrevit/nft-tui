package staged

import (
	"fmt"
	"strings"

	"github.com/dobrevit/nft-tui/internal/model"
)

// Move takes a rule out of a chain and puts it next to another one there.
type Move struct {
	Rule PickedRule
	// Body and Comment are what the rule says afterwards. nft can't move
	// a rule, only write it anew elsewhere, so this has its counters too.
	Body    string
	Comment string
	// To is the rule it goes next to: after it, or else before it. It must
	// not be one that is itself moved.
	To    PickedRule
	After bool
}

// MoveRules changes the order of the rules in a chain.
type MoveRules struct {
	ChainRef
	Moves []Move // in the order to apply them
}

// NFT implements Op.
func (o *MoveRules) NFT() string {
	var b strings.Builder
	for i := range o.Moves {
		m := &o.Moves[i]
		if i > 0 {
			b.WriteByte('\n')
		}
		add := InsertRule{
			Family: o.Family, Table: o.Table, Chain: o.Chain,
			Position: m.To.Handle, After: m.After, Body: m.Body, Comment: m.Comment,
		}
		fmt.Fprintf(&b, "delete rule %s handle %d\n%s", o.ChainRef, m.Rule.Handle, add.NFT())
	}
	return b.String()
}

// Describe implements Op.
func (o *MoveRules) Describe() string {
	handles := make([]string, len(o.Moves))
	for i := range o.Moves {
		handles[i] = fmt.Sprint(o.Moves[i].Rule.Handle)
	}
	return fmt.Sprintf("~ chain %s move rule %s", o.ChainRef, strings.Join(handles, ", "))
}

// Rules implements RuleOp.
func (o *MoveRules) Rules() []PickedRule {
	out := make([]PickedRule, 0, 2*len(o.Moves))
	for i := range o.Moves {
		out = append(out, o.Moves[i].Rule, o.Moves[i].To)
	}
	return out
}

// PickedRule is a rule the operator picked.
type PickedRule struct {
	Handle uint64
	ID     model.RuleID
}
