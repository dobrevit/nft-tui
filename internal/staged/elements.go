package staged

import (
	"fmt"
	"strings"

	"github.com/dobrevit/nft-tui/internal/model"
)

// SetRef names a set or map. It is the common part of the ops on elements.
type SetRef struct {
	Family model.Family
	Table  string
	Set    string
}

// Target returns the set's table. Sets live beside chains, not in them.
func (s SetRef) Target() (family model.Family, table, chain string) {
	return s.Family, s.Table, ""
}

// SetName returns the set's name.
func (s SetRef) SetName() string { return s.Set }

func (s SetRef) String() string {
	return fmt.Sprintf("%s %s %s", s.Family, s.Table, s.Set)
}

// SetOp is an Op on the elements of a set or map.
type SetOp interface {
	Op
	SetName() string
}

// ElementOp is a SetOp on an element that exists.
type ElementOp interface {
	SetOp
	// Element returns the key of the element the operator picked, and
	// what it mapped to (empty in a plain set).
	Element() (key, value string)
}

// AddElements adds elements to a set. Each is in nft syntax, including
// options and value: `10.0.0.1 timeout 1h comment "x"`, `22 : accept`.
type AddElements struct {
	SetRef
	Elements []string
}

// NFT implements Op.
func (o *AddElements) NFT() string {
	return fmt.Sprintf("add element %s { %s }", o.SetRef, strings.Join(o.Elements, ", "))
}

// Describe implements Op.
func (o *AddElements) Describe() string {
	return fmt.Sprintf("+ %d element(s) %s", len(o.Elements), o.SetRef)
}

// DeleteElement removes one element.
type DeleteElement struct {
	SetRef
	Key, Value string
}

// NFT implements Op.
func (o *DeleteElement) NFT() string {
	// Without the value: nft would accept any and ignore it.
	return fmt.Sprintf("delete element %s { %s }", o.SetRef, o.Key)
}

// Describe implements Op.
func (o *DeleteElement) Describe() string {
	return fmt.Sprintf("- element %s   %s", o.SetRef, o.Key)
}

// Element implements ElementOp.
func (o *DeleteElement) Element() (key, value string) { return o.Key, o.Value }

// ReplaceElement removes one element and adds another in its place.
// nft can't change an element.
type ReplaceElement struct {
	SetRef
	Key, Value string // the element to remove
	New        string // as in AddElements
}

// NFT implements Op.
func (o *ReplaceElement) NFT() string {
	return fmt.Sprintf("delete element %s { %s }\nadd element %s { %s }", o.SetRef, o.Key, o.SetRef, o.New)
}

// Describe implements Op.
func (o *ReplaceElement) Describe() string {
	return fmt.Sprintf("~ element %s   %s -> %s", o.SetRef, o.Key, o.New)
}

// Element implements ElementOp.
func (o *ReplaceElement) Element() (key, value string) { return o.Key, o.Value }
