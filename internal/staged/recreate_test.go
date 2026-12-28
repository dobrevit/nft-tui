package staged

import (
	"reflect"
	"testing"

	"github.com/dobrevit/nft-tui/internal/model"
)

func TestSavedOps(t *testing.T) {
	c := ChainRef{Family: model.FamilyINet, Table: "t", Chain: "c"}
	s := SetRef{Family: model.FamilyINet, Table: "t", Set: "s"}
	id := model.RuleID{Table: 3, Sum: [32]byte{1, 2, 255}}
	p := PickedRule{Handle: 7, ID: id}
	ops := []Op{
		&AddRule{Family: "ip", Table: "t", Chain: "c", Body: `log prefix "<&>"`, Comment: "x"},
		&InsertRule{Family: "ip", Table: "t", Chain: "c", Position: 7, After: true, Body: "drop", RuleID: id},
		&DeleteRule{Family: "ip", Table: "t", Chain: "c", Handle: 1 << 60, RuleID: id},
		&ReplaceRule{Family: "ip", Table: "t", Chain: "c", Handle: 7, Body: "drop", RuleID: id},
		&MoveRules{ChainRef: c, Moves: []Move{{Rule: p, Body: "drop", To: p, After: true}}},
		&FlushChain{ChainRef: c, Seen: id.Sum}, &DeleteChain{ChainRef: c, Seen: id.Sum}, &SetPolicy{ChainRef: c, Policy: "drop"},
		&DeleteTable{TableRef: TableRef{Family: "ip", Table: "t"}, Seen: id.Sum}, &DeleteSet{SetRef: s, IsMap: true},
		&AddElements{SetRef: s, Elements: []string{"1", "2 : x"}}, &DeleteElement{SetRef: s, Key: "1", Value: "x"},
		&ReplaceElement{SetRef: s, Key: "1", Value: "x", New: "2"},
		&Recreate{TableRef: TableRef{Family: "ip", Table: "t"}, Kind: "chain", Name: "c", Text: "table ip t {\n\tchain c {\n\t}\n}"},
	}
	if len(ops) != len(opTypes) {
		t.Errorf("testing %d of %d types", len(ops), len(opTypes))
	}
	data, err := MarshalOps(ops)
	if err != nil {
		t.Fatal(err)
	}
	got, err := UnmarshalOps(data)
	if err != nil || !reflect.DeepEqual(got, ops) {
		t.Errorf("%v: got %+v", err, got)
	}
	for _, bad := range []string{`[{"Type":"Exec","Op":{}}]`, `{`, `[{"Type":"AddRule","Op":[]}]`} {
		if ops, err := UnmarshalOps([]byte(bad)); err == nil {
			t.Errorf("%s: got %+v", bad, ops)
		}
	}
}
