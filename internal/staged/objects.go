package staged

import (
	"fmt"
	"strings"

	"github.com/dobrevit/nft-tui/internal/model"
)

// Ops on whole tables, chains and sets. All of their fields are names and
// keywords the UI has checked; none is free-form nft text.

// ContentsOp is an Op that removes all rules in a chain, or in a table if
// Target names no chain.
type ContentsOp interface {
	Op
	// Contents is the model.RulesDigest of the rules the operator saw
	// there. The op must not be applied to any others.
	Contents() [32]byte
}

// TableRef names a table.
type TableRef struct {
	Family model.Family
	Table  string
}

// Target implements Op.
func (t TableRef) Target() (family model.Family, table, chain string) { return t.Family, t.Table, "" }

func (t TableRef) String() string { return fmt.Sprintf("%s %s", t.Family, t.Table) }

// ChainRef names a chain.
type ChainRef struct {
	Family model.Family
	Table  string
	Chain  string
}

// Target implements Op.
func (c ChainRef) Target() (family model.Family, table, chain string) {
	return c.Family, c.Table, c.Chain
}

func (c ChainRef) String() string { return fmt.Sprintf("%s %s %s", c.Family, c.Table, c.Chain) }

// CreateTable creates a table. Like the other Create ops it fails if there
// is one of that name.
type CreateTable struct{ TableRef }

// NFT implements Op.
func (o *CreateTable) NFT() string { return "create table " + o.String() }

// Describe implements Op.
func (o *CreateTable) Describe() string { return "+ table " + o.String() }

// DeleteTable deletes a table with everything in it.
type DeleteTable struct {
	TableRef
	Seen [32]byte // see ContentsOp
}

// NFT implements Op.
func (o *DeleteTable) NFT() string { return "delete table " + o.String() }

// Describe implements Op.
func (o *DeleteTable) Describe() string { return "- table " + o.String() }

// Contents implements ContentsOp.
func (o *DeleteTable) Contents() [32]byte { return o.Seen }

// FlushTable deletes all rules in a table, but not its chains and sets.
type FlushTable struct {
	TableRef
	Seen [32]byte // see ContentsOp
}

// NFT implements Op.
func (o *FlushTable) NFT() string { return "flush table " + o.String() }

// Describe implements Op.
func (o *FlushTable) Describe() string { return "flush table " + o.String() }

// Contents implements ContentsOp.
func (o *FlushTable) Contents() [32]byte { return o.Seen }

// CreateChain creates a chain: a base chain if Hook is set, else one that
// is only reached by jump or goto.
type CreateChain struct {
	ChainRef
	Type, Hook string
	Device     string // for hooks ingress and egress
	Priority   string // a number, or a name such as `filter` or `dstnat + 10`
	Policy     string
}

// NFT implements Op.
func (o *CreateChain) NFT() string {
	s := "create chain " + o.String()
	if o.Hook == "" {
		return s
	}
	device := ""
	if o.Device != "" {
		device = fmt.Sprintf(" device %q", o.Device)
	}
	return fmt.Sprintf("%s { type %s hook %s%s priority %s; policy %s; }", s, o.Type, o.Hook, device, o.Priority, o.Policy)
}

// Describe implements Op.
func (o *CreateChain) Describe() string { return "+ chain " + o.String() }

// FlushChain deletes all rules in a chain.
type FlushChain struct {
	ChainRef
	Seen [32]byte // see ContentsOp
}

// NFT implements Op.
func (o *FlushChain) NFT() string { return "flush chain " + o.String() }

// Describe implements Op.
func (o *FlushChain) Describe() string { return "flush chain " + o.String() }

// Contents implements ContentsOp.
func (o *FlushChain) Contents() [32]byte { return o.Seen }

// DeleteChain deletes a chain with its rules.
type DeleteChain struct {
	ChainRef
	Seen [32]byte // see ContentsOp
}

// NFT implements Op.
func (o *DeleteChain) NFT() string {
	// Older versions of nft refuse to delete a chain that has rules.
	return "flush chain " + o.String() + "\ndelete chain " + o.String()
}

// Describe implements Op.
func (o *DeleteChain) Describe() string { return "- chain " + o.String() }

// Contents implements ContentsOp.
func (o *DeleteChain) Contents() [32]byte { return o.Seen }

// SetPolicy changes the policy of a base chain.
type SetPolicy struct {
	ChainRef
	Policy string
}

// NFT implements Op.
func (o *SetPolicy) NFT() string {
	// Without the hook, so that this can't create the chain if it's gone.
	return fmt.Sprintf("add chain %s { policy %s; }", o.ChainRef, o.Policy)
}

// Describe implements Op.
func (o *SetPolicy) Describe() string {
	return fmt.Sprintf("~ chain %s policy %s", o.ChainRef, o.Policy)
}

func setKind(isMap bool) string {
	if isMap {
		return "map"
	}
	return "set"
}

// CreateSet creates a set, or a map if DataType is set.
type CreateSet struct {
	SetRef
	KeyType, DataType string
	Interval, Timeout bool
	DefaultTimeout    string // for elements added without one
}

// NFT implements Op.
func (o *CreateSet) NFT() string {
	typ := o.KeyType
	if o.DataType != "" {
		typ += " : " + o.DataType
	}
	var flags []string
	if o.Interval {
		flags = append(flags, "interval")
	}
	if o.Timeout {
		flags = append(flags, "timeout")
	}
	s := fmt.Sprintf("create %s %s { type %s;", setKind(o.DataType != ""), o.SetRef, typ)
	if len(flags) > 0 {
		s += " flags " + strings.Join(flags, ",") + ";"
	}
	if o.DefaultTimeout != "" {
		s += " timeout " + o.DefaultTimeout + ";"
	}
	return s + " }"
}

// Describe implements Op.
func (o *CreateSet) Describe() string {
	return fmt.Sprintf("+ %s %s", setKind(o.DataType != ""), o.SetRef)
}

// DeleteSet deletes a set or map.
type DeleteSet struct {
	SetRef
	IsMap bool
}

// NFT implements Op.
func (o *DeleteSet) NFT() string { return fmt.Sprintf("delete %s %s", setKind(o.IsMap), o.SetRef) }

// Describe implements Op.
func (o *DeleteSet) Describe() string { return fmt.Sprintf("- %s %s", setKind(o.IsMap), o.SetRef) }

// FlushSet deletes all elements of a set or map.
type FlushSet struct {
	SetRef
	IsMap bool
}

// NFT implements Op.
func (o *FlushSet) NFT() string { return fmt.Sprintf("flush %s %s", setKind(o.IsMap), o.SetRef) }

// Describe implements Op.
func (o *FlushSet) Describe() string { return fmt.Sprintf("flush %s %s", setKind(o.IsMap), o.SetRef) }
