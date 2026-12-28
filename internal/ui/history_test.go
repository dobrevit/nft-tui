package ui

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/dobrevit/nft-tui/internal/model"
	"github.com/dobrevit/nft-tui/internal/nft"
)

const undoTestLog = `# 2026-01-01T10:00:00Z  uid=0 (root)  action=restore  file=/x/a.nft  saved=rollback-1.nft

# 2026-01-01T11:00:00Z  uid=0 (root)  sudo_user=ann  action=commit  ops=1  file=audit-2.nft  saved=rollback-2.nft
add rule inet t c drop

# 2026-01-01T12:00:00Z  uid=0 (root)  action=commit  ops=1  file=audit-3.nft  saved=rollback-3.nft
flush chain inet t d

# 2026-01-01T12:01:00Z  uid=0 (root)  action=rollback  file=/x/rollback-3.nft

`

// historyExplorer has a history whose latest commit added rule 2, "drop".
func historyExplorer(t *testing.T) *Explorer {
	t.Helper()
	e := rulesExplorer(t, "accept", "drop")
	dir := t.TempDir()
	e.committer = &nft.Committer{AuditDir: dir}
	e.fetch = func() (*model.Ruleset, error) { return ruleList("accept", "drop"), nil }
	for name, text := range map[string]string{
		"audit.log":      undoTestLog,
		"rollback-1.nft": "", "rollback-2.nft": "",
		"audit-2.undo.json": `{"Version":1,"Texts":{"inet t c 77":"drop"},
			"Ops":[{"Type":"DeleteRule","Op":{"Family":"inet","Table":"t","Chain":"c","Handle":77}}]}`,
	} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return e
}

func front(e *Explorer) string {
	name, _ := e.pages.GetFrontPage()
	return name
}

func TestUndoLast(t *testing.T) {
	e := historyExplorer(t)
	press(e, "Z")
	if got := script(e); got != "delete rule inet t c handle 2" || front(e) != "diff" {
		t.Fatalf("staged %q, page %s, hint %s", got, front(e), e.historyHint.GetText(true))
	}
	ops := e.staged.Ops()
	if got := e.undoes(ops); got != "audit-2.nft" {
		t.Errorf("undoes %q", got)
	}
	if got := e.undoes(nil); got != "" {
		t.Errorf("part of an undo counts as %q", got)
	}
	// Not on top of other changes.
	e.closeDiff()
	press(e, "Z")
	if e.staged.Len() != 1 || front(e) != "history" || !strings.Contains(e.historyHint.GetText(true), "staged changes") {
		t.Errorf("staged %q, page %s, hint %s", script(e), front(e), e.historyHint.GetText(true))
	}
}

func TestHistoryPage(t *testing.T) {
	e := historyExplorer(t)
	press(e, "H")
	draw(e)
	text := ""
	for row := range e.historyTable.GetRowCount() {
		for col := range 4 {
			text += e.historyTable.GetCell(row, col).Text + "|"
		}
		text += "\n"
	}
	for _, want := range []string{"root|1 change(s)|rolled back|", "ann|1 change(s)||", "root|restore a.nft||"} {
		if !strings.Contains(text, want) {
			t.Errorf("no %q in\n%s", want, text)
		}
	}
	if got := e.historyScript.GetText(true); got != "flush chain inet t d" {
		t.Errorf("script %q", got)
	}
	for i, want := range []string{"rolled back", "", ""} {
		e = historyExplorer(t)
		press(e, "H")
		e.undo(i)
		switch hint := e.historyHint.GetText(true); {
		case want != "" && (!strings.Contains(hint, want) || e.staged.Len() > 0):
			t.Errorf("entry %d: hint %q, staged %q", i, hint, script(e))
		case i == 1 && e.staged.Len() != 1:
			t.Errorf("nothing staged: %s", hint)
		case i == 2 && (e.deadman == nil || e.deadman.phase != dmConfirm || !strings.HasSuffix(e.deadman.snapshotPath, "rollback-1.nft")):
			t.Errorf("undoing a restore doesn't ask: %+v", e.deadman)
		}
	}
}

func TestUndoRefusals(t *testing.T) {
	e := historyExplorer(t)
	e.fetch = func() (*model.Ruleset, error) { return ruleList("accept"), nil } // rule 2 is gone
	press(e, "Z")
	hint := e.historyHint.GetText(true)
	if e.staged.Len() != 0 || front(e) != "history" || !strings.Contains(hint, `"drop"`) || !strings.Contains(hint, "rollback-2.nft") {
		t.Errorf("staged %q, page %s, hint %s", script(e), front(e), hint)
	}

	e = historyExplorer(t)
	e.writeMode = false
	press(e, "Z")
	if e.staged.Len() != 0 || front(e) != "main" {
		t.Error("undo in read-only mode")
	}
	press(e, "H")
	e.undo(1)
	if e.staged.Len() != 0 || front(e) != "history" {
		t.Error("undo in read-only mode")
	}

	e, _ = testExplorer(true) // no audit directory
	press(e, "ZH")
	if front(e) != "main" {
		t.Errorf("page %s", front(e))
	}
	e.committer = &nft.Committer{AuditDir: t.TempDir()}
	press(e, "Z")
	if front(e) != "main" || !strings.Contains(e.status.GetText(true), "nothing to undo") {
		t.Errorf("page %s, status %s", front(e), e.status.GetText(true))
	}
	press(e, "H")
	draw(e)
}

func TestUndoTwice(t *testing.T) {
	e := historyExplorer(t)
	log := undoTestLog + "# 2026-01-01T13:00:00Z  uid=0 (root)  action=commit  ops=1  file=audit-4.nft  saved=rollback-4.nft  undoes=audit-2.nft\nx\n\n"
	if err := os.WriteFile(filepath.Join(e.committer.AuditDir, "audit.log"), []byte(log), 0o600); err != nil {
		t.Fatal(err)
	}
	press(e, "H")
	e.undo(2)
	if e.staged.Len() != 0 || !strings.Contains(e.historyHint.GetText(true), "undone already") {
		t.Errorf("staged %q, hint %s", script(e), e.historyHint.GetText(true))
	}
	// Z goes on with the one before: here, the restore.
	e.closeHistory()
	press(e, "Z")
	if e.deadman == nil || !strings.HasSuffix(e.deadman.snapshotPath, "rollback-1.nft") {
		t.Errorf("%+v", e.deadman)
	}
}
