package nft

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/google/nftables"
	"github.com/google/nftables/expr"
	"github.com/google/nftables/userdata"

	"github.com/dobrevit/nft-tui/internal/model"
	"github.com/dobrevit/nft-tui/internal/staged"
)

// Names are kernel-supplied; one that smuggles in a statement must stop
// the script from being built, not reach nft.
func TestCommitRefusesInjectedNames(t *testing.T) {
	marker := filepath.Join(t.TempDir(), "ran")
	fake := filepath.Join(t.TempDir(), "nft")
	if err := os.WriteFile(fake, []byte("#!/bin/sh\ntouch "+marker+"\n"), 0o700); err != nil { //nolint:gosec // must be executable
		t.Fatal(err)
	}
	c := &Committer{NFTPath: fake}
	for _, op := range []staged.Op{
		&staged.DeleteRule{Family: model.FamilyINet, Table: "t", Chain: "x; flush ruleset", Handle: 1},
		&staged.AddRule{Family: model.FamilyINet, Table: "t\nflush ruleset", Chain: "c", Body: "accept"},
	} {
		if err := c.DryRun(context.Background(), []staged.Op{op}); err == nil {
			t.Errorf("DryRun accepted %q", op.NFT())
		}
		if _, err := c.Commit(context.Background(), []staged.Op{op}); err == nil {
			t.Errorf("Commit accepted %q", op.NFT())
		}
	}
	if _, err := os.Stat(marker); err == nil {
		t.Error("nft was executed")
	}
}

func TestRenderUnsafeChainName(t *testing.T) {
	r := RenderRule(&nftables.Rule{Exprs: []expr.Any{
		&expr.Verdict{Kind: expr.VerdictJump, Chain: "x; flush ruleset"},
	}}, nil)
	if strings.Contains(r.NFT, ";") || !r.HasUnknownExpr {
		t.Errorf("unsafe name rendered as %q (unknown=%v)", r.NFT, r.HasUnknownExpr)
	}
}

func TestConvertRuleSanitisesComment(t *testing.T) {
	ch := &model.Chain{Table: &model.Table{Family: model.FamilyINet, Name: "t"}, Name: "c"}
	r := &nftables.Rule{
		Exprs:    []expr.Any{&expr.Verdict{Kind: expr.VerdictAccept}},
		UserData: userdata.Append(nil, userdata.TypeComment, []byte("a\"\nflush ruleset\x1b[2J\x00")),
	}
	got := convertRule(r, ch, nil, "", "", 0).NFT
	if want := `accept comment "a'flush ruleset[2J"`; got != want {
		t.Errorf("got %q, want %q", got, want)
	}
}

// Expressions the netlink library drops must be visible.
func TestConvertRuleMissingExprs(t *testing.T) {
	tb := &nftables.Table{Family: nftables.TableFamilyINet, Name: "t"}
	r := &nftables.Rule{Table: tb, Handle: 7, Exprs: []expr.Any{&expr.Verdict{Kind: expr.VerdictAccept}}}
	id := model.RuleID{Table: 1}
	if got := missingExprs(rawRule{exprs: []string{"immediate"}, id: id}, r); got != "" {
		t.Errorf("complete rule reported %q", got)
	}
	m := missingExprs(rawRule{exprs: []string{"socket", "immediate"}, id: id}, r)
	if m != "<expr:unsupported socket>" {
		t.Errorf("got %q", m)
	}
	ch := &model.Chain{Table: &model.Table{Family: model.FamilyINet, Name: "t"}, Name: "c"}
	if mr := convertRule(r, ch, nil, m, "", 0); !mr.HasUnknownExpr || !strings.HasPrefix(mr.NFT, m) {
		t.Errorf("got %q unknown=%v", mr.NFT, mr.HasUnknownExpr)
	}
}

func TestWriteFileAtomicDoesNotFollowSymlink(t *testing.T) {
	dir := t.TempDir()
	victim := filepath.Join(dir, "victim")
	link := filepath.Join(dir, "snap.nft")
	if err := os.WriteFile(victim, []byte("precious"), 0o644); err != nil { //nolint:gosec // deliberately loose
		t.Fatal(err)
	}
	if err := os.Symlink(victim, link); err != nil {
		t.Fatal(err)
	}
	if err := writeFileAtomic(link, []byte("rules")); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(victim); string(b) != "precious" {
		t.Errorf("wrote through the symlink: %q", b)
	}
	fi, err := os.Lstat(link)
	if err != nil || !fi.Mode().IsRegular() || fi.Mode().Perm() != 0o600 {
		t.Errorf("snapshot mode %v, err %v", fi.Mode(), err)
	}
}

func TestAuditRefusesSymlink(t *testing.T) {
	dir := t.TempDir()
	victim := filepath.Join(dir, "victim")
	if err := os.WriteFile(victim, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(victim, filepath.Join(dir, auditFilename)); err != nil {
		t.Fatal(err)
	}
	if err := (&Committer{AuditDir: dir}).Audit(AuditEntry{Action: "restore", File: "x"}); err == nil {
		t.Error("audit log followed a symlink")
	}
}

func TestAuditEntryCannotForgeLines(t *testing.T) {
	got := AuditEntry{Action: "restore", File: "a\n# forged", SudoUser: "alice"}.format()
	if strings.Count(got, "\n") != 2 || !strings.Contains(got, "sudo_user=alice") {
		t.Errorf("got %q", got)
	}
}

func TestCommitReportsAuditFailureDistinctly(t *testing.T) {
	fake := filepath.Join(t.TempDir(), "nft")
	if err := os.WriteFile(fake, []byte("#!/bin/sh\n"), 0o700); err != nil { //nolint:gosec // must be executable
		t.Fatal(err)
	}
	notADir := filepath.Join(t.TempDir(), "file")
	if err := os.WriteFile(notADir, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	c := &Committer{NFTPath: fake, AuditDir: filepath.Join(notADir, "sub")}
	_, err := c.Commit(context.Background(), []staged.Op{
		&staged.AddRule{Family: model.FamilyINet, Table: "t", Chain: "c", Body: "accept"},
	})
	if _, ok := err.(*AuditError); !ok { //nolint:errorlint // returned unwrapped by contract
		t.Errorf("got %T %v, want *AuditError", err, err)
	}
}
