package nft

import (
	"fmt"
	"slices"
	"strings"

	"github.com/google/nftables"

	"github.com/dobrevit/nft-tui/internal/model"
	"github.com/dobrevit/nft-tui/internal/staged"
)

// StaleElementError reports staged ops on map entries that are gone or
// map to something else than when the operator picked them.
type StaleElementError struct{ Ops []staged.ElementOp }

func (e *StaleElementError) Error() string {
	var b strings.Builder
	b.WriteString("a map has changed underneath the staged edits; unstage and redo:")
	for _, op := range e.Ops {
		family, table, _ := op.Target()
		key, value := op.Element()
		fmt.Fprintf(&b, "\n  %s %s %s: %s : %s is not there any more", family, table, op.SetName(), key, value)
	}
	return b.String()
}

// checkElements does for map entries what checkRules does for rules: the
// kernel deletes them by key, whatever they map to by then. In a plain
// set the key is all there is, and nft complains if it's gone.
func checkElements(ops []staged.Op) error {
	type setKey struct {
		tableRef
		set string
	}
	refs := slices.DeleteFunc(slices.Clone(ops), func(op staged.Op) bool {
		ref, ok := op.(staged.ElementOp)
		if !ok {
			return true
		}
		_, value := ref.Element()
		return value == ""
	})
	if len(refs) == 0 {
		return nil
	}
	conn, err := NewConn()
	if err != nil {
		return err
	}
	defer func() { _ = conn.Close() }()
	var (
		live  = map[setKey]map[string]string{}
		stale []staged.ElementOp
	)
	for _, op := range refs {
		ref := op.(staged.ElementOp)
		key, value := ref.Element()
		family, table, _ := op.Target()
		k := setKey{tableRef{family, table}, ref.SetName()}
		if _, ok := live[k]; !ok {
			entries, err := conn.mapEntries(k.tableRef, k.set)
			if err != nil {
				return fmt.Errorf("check staged map entries: %w", err)
			}
			live[k] = entries
		}
		if got, ok := live[k][key]; !ok || got != value {
			stale = append(stale, ref)
		}
	}
	if len(stale) > 0 {
		return &StaleElementError{stale}
	}
	return nil
}

// mapEntries reads one map. A map that doesn't exist has no entries.
func (c *Conn) mapEntries(ref tableRef, name string) (map[string]string, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	tables, err := c.c.ListTables()
	if err != nil {
		return nil, err
	}
	out := map[string]string{}
	for _, t := range tables {
		if t.Name != ref.name || model.Family(familyName(t.Family)) != ref.family {
			continue
		}
		sets, err := c.c.GetSets(&nftables.Table{Name: t.Name, Family: t.Family})
		if err != nil {
			return nil, err
		}
		for _, s := range sets {
			if s.Name != name {
				continue
			}
			ms, _, err := c.readSet(s, &model.Table{Family: ref.family, Name: ref.name})
			if err != nil {
				return nil, err
			}
			for _, el := range ms.Elements {
				out[el.Key] = el.Value
			}
		}
	}
	return out, nil
}
