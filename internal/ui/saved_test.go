package ui

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/gdamore/tcell/v2"

	"github.com/dobrevit/nft-tui/internal/model"
	"github.com/dobrevit/nft-tui/internal/nft"
	"github.com/dobrevit/nft-tui/internal/staged"
)

func savedText(name, body string) nft.TableText {
	return nft.TableText{Family: model.FamilyIP, Name: name, Text: "table ip " + name + " {\n" + body + "}"}
}

// savedExplorer shows the page for a file with tables same, changed and
// gone, and live tables same, changed and new.
func savedExplorer(t *testing.T) *Explorer {
	t.Helper()
	e, _ := testExplorer(true)
	e.savePath = "/x/nftables.conf"
	s := &nft.Saved{Path: "/x/nftables.conf", Exists: true, Loses: []string{"2 comments"}}
	s.Tables = []nft.TableText{savedText("same", ""), savedText("changed", "\tchain c {\n\t\tdrop [red]\n\t}\n"), savedText("gone", "")}
	live := []nft.TableText{savedText("same", ""), savedText("changed", "\tchain c {\n\t\taccept\n\t}\n"), savedText("new", "")}
	live[1].Temporary = 3
	e.pages.ShowPage("saved")
	e.showSaved(s, s.Compare(live), "nftables.service is disabled", nil)
	draw(e)
	return e
}

func pageKey(e *Explorer, key tcell.Key, r rune) {
	e.savedInputCapture(tcell.NewEventKey(key, r, tcell.ModNone))
}

func savedCells(e *Explorer) string {
	out := ""
	for row := 1; row < e.savedTable.GetRowCount(); row++ {
		out += e.savedTable.GetCell(row, 1).Text + "=" + e.savedTable.GetCell(row, 0).Text + "/" + e.savedTable.GetCell(row, 2).Text + "\n"
	}
	return out
}

func TestSavedPage(t *testing.T) {
	e := savedExplorer(t)
	want := "ip same=as it is/saved\nip changed=live version/differs: +1 -1\nip new=live version/not in the file\nip gone=remove/not live\n"
	if got := savedCells(e); got != want {
		t.Errorf("got\n%s\nwant\n%s", got, want)
	}
	if row, _ := e.savedTable.GetSelection(); row != 2 {
		t.Errorf("row %d selected, not the first that differs", row)
	}
	if got := e.savedDiff.GetText(true); !strings.Contains(got, "-    drop [red]\n+    accept\n") {
		t.Errorf("diff\n%s", got)
	}
	hint := e.savedHint.GetText(true)
	for _, want := range []string{"nftables.service is disabled", "2 comments", "3 element(s) that expire"} {
		if !strings.Contains(hint, want) {
			t.Errorf("no %q in %q", want, hint)
		}
	}
	if !strings.Contains(e.header.GetText(true), "differs from saved") {
		t.Errorf("header %q", e.header.GetText(true))
	}

	pageKey(e, tcell.KeyRune, ' ')
	if got := savedCells(e); !strings.Contains(got, "ip changed=keep old version/") || e.savedDiff.GetText(true) != "nothing" {
		t.Errorf("%s\n%s", got, e.savedDiff.GetText(true))
	}
	pageKey(e, tcell.KeyRune, ' ')
	if got := savedCells(e); !strings.Contains(got, "ip changed=remove/") || strings.Contains(e.savedDiff.GetText(true), "accept") {
		t.Errorf("%s\n%s", got, e.savedDiff.GetText(true))
	}
	pageKey(e, tcell.KeyRune, ' ')
	if got := savedCells(e); got != want {
		t.Errorf("got\n%s\nwant\n%s", got, want)
	}
	e.stage(&staged.AddRule{Family: "ip", Table: "same", Chain: "c", Body: "drop"})
	e.refreshSaved()
	if hint := e.savedHint.GetText(true); !strings.Contains(hint, "aren't live yet") {
		t.Errorf("hint %q", hint)
	}
}

func TestSaveAsksFirst(t *testing.T) {
	e := savedExplorer(t)
	pageKey(e, tcell.KeyF2, 0)
	if front(e) != "confirm-save" {
		t.Errorf("page %s", front(e))
	}

	e = savedExplorer(t)
	e.writeMode = false
	pageKey(e, tcell.KeyF2, 0)
	if front(e) != "saved" || !strings.Contains(e.savedHint.GetText(true), "read-only") {
		t.Errorf("read-only: page %s, hint %s", front(e), e.savedHint.GetText(true))
	}

	e = savedExplorer(t)
	e.saveRows = e.saveRows[:1]
	e.refreshSaved()
	if !strings.Contains(e.savedHint.GetText(true), "up to date") {
		t.Errorf("hint %s", e.savedHint.GetText(true))
	}
	pageKey(e, tcell.KeyF2, 0)
	if front(e) != "saved" {
		t.Error("asks to save nothing")
	}

	e = savedExplorer(t)
	e.showSaved(nil, nil, "", errors.New("[red]why"))
	if !strings.Contains(e.savedHint.GetText(true), "[red]why") {
		t.Errorf("hint %s", e.savedHint.GetText(true))
	}
	e.saved = nil
	pageKey(e, tcell.KeyF2, 0)
	if front(e) != "saved" {
		t.Error("asks to save without having compared")
	}
}

func TestFinishSave(t *testing.T) {
	e := savedExplorer(t)
	s := e.saved
	e.saved = nil
	e.finishSave(s, e.saveRows, "", nft.ErrSavedChanged)
	if e.saved != s || front(e) != "saved" || !e.unsaved || !strings.Contains(e.savedHint.GetText(true), "Press R") {
		t.Errorf("page %s, hint %s", front(e), e.savedHint.GetText(true))
	}
	e.finishSave(s, e.saveRows, "/a/replaced-1.nft", nil)
	if front(e) != "main" || e.unsaved || !strings.Contains(e.status.GetText(true), "saved to /x/nftables.conf") || !strings.Contains(e.status.GetText(true), "replaced-1") {
		t.Errorf("page %s, status %s", front(e), e.status.GetText(true))
	}
	e.saveRows[1].Choice = nft.SaveKeep
	e.finishSave(s, e.saveRows, "", &nft.AuditError{Err: errors.New("x")})
	if !e.unsaved || !strings.Contains(e.status.GetText(true), "isn't in the audit log") {
		t.Errorf("unsaved %v, status %s", e.unsaved, e.status.GetText(true))
	}
}

func TestSavedSignature(t *testing.T) {
	base := savedSignature(setRuleset("1", "2"))
	if savedSignature(setRuleset("1", "2")) != base {
		t.Error("not stable")
	}
	if savedSignature(setRuleset("1", "3")) == base {
		t.Error("misses an element")
	}
	rs := setRuleset("1", "2", "3")
	rs.Tables[0].Sets[0].Elements[2].TimeoutLeft = 5
	if savedSignature(rs) != base {
		t.Error("a temporary element counts")
	}
	rs = setRuleset("1", "2")
	rs.Tables[0].Chains[0].Rules[0].ID.Sum[0]++
	if savedSignature(rs) == base {
		t.Error("misses a rule")
	}
}

func TestSavesInHistory(t *testing.T) {
	e := historyExplorer(t)
	log := undoTestLog + "# 2026-01-01T13:00:00Z  uid=0 (root)  action=save  file=/etc/nftables.conf  saved=replaced-1.nft\n\n"
	if err := os.WriteFile(filepath.Join(e.committer.AuditDir, "audit.log"), []byte(log), 0o600); err != nil {
		t.Fatal(err)
	}
	press(e, "H")
	if got := e.historyTable.GetCell(1, 2).Text; got != "saved to /etc/nftables.conf" {
		t.Errorf("row %q", got)
	}
	e.undo(0)
	if e.staged.Len() != 0 || !strings.Contains(e.historyHint.GetText(true), "replaced-1.nft") {
		t.Errorf("hint %s", e.historyHint.GetText(true))
	}
	e.closeHistory()
	press(e, "Z") // the commit before it
	if script(e) != "delete rule inet t c handle 2" {
		t.Errorf("staged %q", script(e))
	}
}
