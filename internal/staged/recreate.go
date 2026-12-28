package staged

import (
	"encoding/json"
	"fmt"
	"reflect"
	"strings"

	"github.com/dobrevit/nft-tui/internal/model"
)

// Recreate brings back a table, chain, set or map that was deleted. It
// fails if there is one of that name again.
type Recreate struct {
	TableRef
	Kind string // "table", "chain", "set" or "map"
	Name string // unless Kind is "table"
	// Text is nft's own listing of it: `table inet t { … }`, with only the
	// object in question inside. A chain comes without its rules.
	Text string
}

// Target implements Op.
func (o *Recreate) Target() (family model.Family, table, chain string) {
	if o.Kind == "chain" {
		chain = o.Name
	}
	return o.Family, o.Table, chain
}

func (o *Recreate) path() string { return strings.TrimSpace(o.String() + " " + o.Name) }

// NFT implements Op.
func (o *Recreate) NFT() string {
	// Text would add to an existing object. This finds out if there is one.
	kind, spec := o.Kind, ""
	if kind == "set" || kind == "map" {
		kind, spec = "set", " { type mark; }"
	}
	return fmt.Sprintf("create %[1]s %[2]s%[3]s\ndelete %[1]s %[2]s\n%[4]s", kind, o.path(), spec, o.Text)
}

// Describe implements Op.
func (o *Recreate) Describe() string { return fmt.Sprintf("+ %s %s (as it was)", o.Kind, o.path()) }

// opTypes are the ops that can be saved to a file, by name.
var opTypes = func() map[string]reflect.Type {
	out := map[string]reflect.Type{}
	for _, op := range []Op{
		&AddRule{}, &InsertRule{}, &DeleteRule{}, &ReplaceRule{}, &MoveRules{},
		&FlushChain{}, &DeleteChain{}, &SetPolicy{}, &DeleteTable{}, &DeleteSet{},
		&AddElements{}, &DeleteElement{}, &ReplaceElement{}, &Recreate{},
	} {
		t := reflect.TypeOf(op).Elem()
		out[t.Name()] = t
	}
	return out
}()

type savedOp struct {
	Type string
	Op   json.RawMessage
}

// MarshalOps turns ops into JSON.
func MarshalOps(ops []Op) ([]byte, error) {
	out := make([]savedOp, 0, len(ops))
	for _, op := range ops {
		name := reflect.TypeOf(op).Elem().Name()
		if _, ok := opTypes[name]; !ok {
			return nil, fmt.Errorf("can't save a %s", name)
		}
		raw, err := json.Marshal(op)
		if err != nil {
			return nil, err
		}
		out = append(out, savedOp{name, raw})
	}
	return json.Marshal(out)
}

// UnmarshalOps is the inverse of MarshalOps.
func UnmarshalOps(data []byte) ([]Op, error) {
	var saved []savedOp
	if err := json.Unmarshal(data, &saved); err != nil {
		return nil, err
	}
	out := make([]Op, 0, len(saved))
	for _, s := range saved {
		t, ok := opTypes[s.Type]
		if !ok {
			return nil, fmt.Errorf("unknown change %q", s.Type)
		}
		v := reflect.New(t)
		if err := json.Unmarshal(s.Op, v.Interface()); err != nil {
			return nil, err
		}
		out = append(out, v.Interface().(Op))
	}
	return out, nil
}
