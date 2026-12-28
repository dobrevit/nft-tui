package nft

import (
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/dobrevit/nft-tui/internal/model"
	"github.com/dobrevit/nft-tui/internal/staged"
)

func TestStaleOps(t *testing.T) {
	id := model.RuleID{Table: 3, Sum: [32]byte{1}}
	reloaded, edited := id, id
	reloaded.Table = 4
	edited.Sum = [32]byte{2}
	del := func(family model.Family, table string, handle uint64, id model.RuleID) staged.RuleOp {
		return &staged.DeleteRule{Family: family, Table: table, Chain: "c", Handle: handle, RuleID: id}
	}
	live := map[ruleKey]rawRule{
		{model.FamilyINet, "t", 7}: {id: id},
		{model.FamilyINet, "t", 8}: {}, // couldn't be identified
	}
	ok := del(model.FamilyINet, "t", 7, id)
	bad := []staged.RuleOp{
		del(model.FamilyINet, "t", 7, reloaded),
		del(model.FamilyINet, "t", 7, edited),
		del(model.FamilyINet, "t", 9, id),
		del(model.FamilyIP, "t", 7, id),
		del(model.FamilyINet, "t", 7, model.RuleID{}),
		del(model.FamilyINet, "t", 8, model.RuleID{}), // unknown never matches
		&staged.ReplaceRule{Family: model.FamilyINet, Table: "t", Handle: 7, RuleID: edited},
		&staged.InsertRule{Family: model.FamilyINet, Table: "t", Position: 7, RuleID: edited},
	}
	if got := staleOps(append([]staged.RuleOp{ok}, bad...), live); !slices.Equal(got, bad) {
		t.Errorf("got %d stale ops, want %d: %v", len(got), len(bad), got)
	}
	err := error(&StaleRuleError{Ops: bad[:1]})
	if !strings.Contains(err.Error(), "inet t c: handle 7") || !errors.As(err, new(*StaleRuleError)) {
		t.Errorf("unhelpful error %q", err)
	}
}
