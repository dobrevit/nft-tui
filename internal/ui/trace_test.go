package ui

import (
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/gdamore/tcell/v2"

	"github.com/dobrevit/nft-tui/internal/model"
	"github.com/dobrevit/nft-tui/internal/nft"
)

var traceStart = time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)

// traced makes events of "table chain handle verdict [src dst]", with
// "ours" for our own table.
func traced(id uint32, after time.Duration, lines ...string) []nft.TraceEvent {
	var out []nft.TraceEvent
	for _, line := range lines {
		f := strings.Split(line, " ")
		ev := nft.TraceEvent{ID: id, At: traceStart.Add(after), Family: model.FamilyINet, Table: f[0], Chain: f[1], Verdict: strings.ReplaceAll(f[3], "_", " ")}
		_, _ = fmt.Sscan(f[2], &ev.Handle)
		if ev.Table == "ours" {
			ev.Table = nft.TraceTable()
		}
		if len(f) > 4 {
			ev.Packet = &nft.TracedPacket{Proto: "udp", In: "lo", Src: f[4], Dst: f[5], Length: 30}
		}
		out = append(out, ev)
	}
	return out
}

// ways describes what is in the log.
func ways(l *traceLog) string {
	var out []string
	for _, p := range l.packets {
		line := fmt.Sprintf("%d %s:", p.id, p.result)
		for _, s := range p.steps {
			line += fmt.Sprintf(" %s/%d/%s", s.ev.Chain, s.ev.Handle, s.ev.Verdict)
			if s.note != "" {
				line += "(" + s.note + ")"
			}
		}
		out = append(out, line)
	}
	return strings.Join(out, "\n")
}

func TestTraceLog(t *testing.T) {
	mark := []string{"ours pre 4 continue a b", "ours pre 0 end", "ours pre 0 accept"}
	with := func(lines ...string) []string { return append(append([]string{}, mark...), lines...) }
	for name, tc := range map[string]struct {
		table  string
		events [][]nft.TraceEvent
		want   string
	}{
		"path": {"ours", [][]nft.TraceEvent{traced(1, 0, with(
			"t in 1 jump_svc a b", "t svc 0 end", "t in 0 end", "t in 0 drop")...)},
			"1 drop: in/1/jump svc svc/0/end in/0/drop"},
		"nothing":  {"ours", [][]nft.TraceEvent{traced(1, 0, mark...)}, "1 accept:"},
		"not ours": {"ours", [][]nft.TraceEvent{traced(1, 0, "t in 1 drop a b"), traced(2, 0, "ours pre 0 end a b", "t in 1 drop a b")}, ""},
		"two at once": {"ours", [][]nft.TraceEvent{traced(1, 0, mark...), traced(2, 0, mark...), traced(1, 1, "t in 1 drop a b"), traced(2, 2, "t in 2 accept a b")},
			"1 drop: in/1/drop\n2 accept: in/2/accept"},
		"same ID again": {"ours", [][]nft.TraceEvent{traced(1, 0, with("t in 1 accept a b")...), traced(1, time.Second, with("t in 2 drop a b")...)},
			"1 accept: in/1/accept\n1 drop: in/2/drop"},
		"changed on the way": {"ours", [][]nft.TraceEvent{traced(1, 0, with("t nat 1 accept a b", "t fwd 0 end a c", "t fwd 0 accept")...)},
			"1 accept: nat/1/accept fwd/0/accept(now a → c)"},
		"after a drop": {"ours", [][]nft.TraceEvent{traced(1, 0, with("t in 1 drop a b")...), traced(1, 1, "t in 2 accept a b")}, "1 drop: in/1/drop"},
		"listen": {"", [][]nft.TraceEvent{traced(1, 0, "t in 1 continue a b", "t in 2 accept"), traced(1, time.Second, "t in 1 continue a b", "t in 3 drop"),
			traced(1, 2*time.Second, "t in 1 continue a b"), traced(1, 9*time.Second, "t out 1 accept a b")},
			"1 accept: in/1/continue in/2/accept\n1 drop: in/1/continue in/3/drop\n1 accept: in/1/continue\n1 accept: out/1/accept"},
	} {
		t.Run(name, func(t *testing.T) {
			var l traceLog
			if tc.table != "" {
				l.table = nft.TraceTable()
			}
			for _, events := range tc.events {
				for i := range events {
					l.add(&events[i], nil, false)
				}
			}
			if got := ways(&l); got != tc.want {
				t.Errorf("got\n%s\nwant\n%s", got, tc.want)
			}
		})
	}
}

func TestTraceLogLimits(t *testing.T) {
	var l traceLog
	for id := range uint32(maxTraced + 5) {
		ev := traced(id, 0, "t in 1 accept a b")[0]
		l.add(&ev, nil, false)
	}
	if len(l.packets) != maxTraced || l.packets[0].id != 5 {
		t.Errorf("%d packets from %d", len(l.packets), l.packets[0].id)
	}
	for range maxSteps + 5 {
		ev := traced(maxTraced, 0, "t in 1 continue")[0]
		l.add(&ev, nil, false)
	}
	for _, p := range l.packets {
		if len(p.steps) > maxSteps {
			t.Errorf("%d steps", len(p.steps))
		}
	}
}

func TestTraceLogFrozen(t *testing.T) {
	l := traceLog{table: nft.TraceTable()}
	add := func(frozen bool, events []nft.TraceEvent) {
		for i := range events {
			l.add(&events[i], nil, frozen)
		}
	}
	add(false, traced(1, 0, "ours pre 4 continue a b"))
	add(true, traced(1, 1, "t in 1 accept a b"))                          // completes the packet
	add(true, traced(1, 2, "ours pre 4 continue a b", "t in 2 drop a b")) // another one
	if got := ways(&l); got != "1 accept: in/1/accept" {
		t.Error(got)
	}
}

func traceExplorer(t *testing.T) *Explorer {
	t.Helper()
	e := rulesExplorer(t, "tcp dport 1 counter packets 5 bytes 6 [red] accept", "reject")
	e.rs.Tables[0].Chains[0].Rules[1].Verdict = "reject"
	e.committer = &nft.Committer{}
	e.openTrace()
	e.trace.log.table = nft.TraceTable()
	return e
}

func traceKey(e *Explorer, key tcell.Key, r rune) {
	ev := tcell.NewEventKey(key, r, tcell.ModNone)
	if e.traceInputCapture(ev) == nil {
		return
	}
	if e.trace.steps.HasFocus() {
		e.trace.steps.InputHandler()(ev, nil)
	}
}

func cells(table interface {
	GetRowCount() int
}, get func(row, col int) string, cols ...int,
) string {
	var out []string
	for row := 1; row < table.GetRowCount(); row++ {
		var line []string
		for _, col := range cols {
			line = append(line, get(row, col))
		}
		out = append(out, strings.Join(line, "|"))
	}
	return strings.Join(out, "\n")
}

func stepCells(e *Explorer) string {
	return cells(e.trace.steps, func(r, c int) string { return e.trace.steps.GetCell(r, c).Text }, 0, 1, 2)
}

func packetCells(e *Explorer) string {
	return cells(e.trace.packets, func(r, c int) string { return e.trace.packets.GetCell(r, c).Text }, 1, 2, 3, 4)
}

func TestTracePage(t *testing.T) {
	e := traceExplorer(t)
	if front(e) != "trace" || !e.trace.input.HasFocus() {
		t.Fatalf("on %q", front(e))
	}
	draw(e)
	e.addTraceEvents(traced(1, 0, "ours pre 4 continue a b", "t c 1 jump_d a b", "t d 0 end", "t c 9 continue", "t c 0 end", "t c 0 drop"))
	want := "inet t › c|jump d|#1 tcp dport 1 counter [red[] accept\ninet t › d||end of the chain\ninet t › c|continue|#9\ninet t › c|drop|policy"
	if got := stepCells(e); got != want {
		t.Errorf("got\n%s\nwant\n%s", got, want)
	}
	// The cursor follows new packets while it is on the last one.
	e.addTraceEvents(traced(2, 0, "ours pre 4 continue c d", "t c 2 drop c d"))
	if got := packetCells(e); got != "drop|udp|a|b\nreject|udp|c|d" {
		t.Errorf("got\n%s", got)
	}
	if row, _ := e.trace.packets.GetSelection(); row != 2 || e.trace.shown.id != 2 {
		t.Errorf("on row %d", row)
	}
	e.trace.packets.Select(1, 0)
	e.addTraceEvents(traced(3, 0, "ours pre 4 continue e f"))
	if row, _ := e.trace.packets.GetSelection(); row != 1 || e.trace.shown.id != 1 {
		t.Errorf("on row %d", row)
	}
	e.trace.packets.Select(3, 0)
	if got := stepCells(e); got != "[muted]<no chain saw it>[-]||" {
		t.Errorf("got\n%s", got)
	}

	// To the rule, even if the filter hides it.
	e.filter = "nothing"
	e.trace.packets.Select(2, 0)
	e.jumpToStep(0)
	if r := e.selectedRule(); front(e) != "main" || r == nil || r.Handle != 2 {
		t.Errorf("on %q, rule %+v", front(e), r)
	}
	// What was found is still there afterwards.
	press(e, "T")
	if got := packetCells(e); !strings.HasPrefix(got, "drop|udp|a|b\nreject") {
		t.Errorf("got\n%s", got)
	}
	e.trace.packets.Select(1, 0)
	e.jumpToStep(2) // rule 9 doesn't exist
	if front(e) != "trace" || !strings.Contains(e.trace.hint.GetText(true), "any more") {
		t.Errorf("on %q: %s", front(e), e.trace.hint.GetText(true))
	}
	e.jumpToStep(3) // the policy
	if front(e) != "main" || e.currentChain.Name != "c" {
		t.Errorf("on %q, chain %v", front(e), e.currentChain)
	}
}

func TestTraceKeys(t *testing.T) {
	e := traceExplorer(t)
	draw(e)
	order := ""
	for range 4 {
		switch {
		case e.trace.input.HasFocus():
			order += "i"
		case e.trace.packets.HasFocus():
			order += "p"
		case e.trace.steps.HasFocus():
			order += "s"
		}
		traceKey(e, tcell.KeyTab, 0)
	}
	if order != "ipsi" {
		t.Errorf("Tab goes %q", order)
	}
	traceKey(e, tcell.KeyBacktab, 0)
	if !e.trace.input.HasFocus() {
		t.Error("Backtab")
	}
	// A space is part of the filter there.
	if e.traceInputCapture(tcell.NewEventKey(tcell.KeyRune, ' ', tcell.ModNone)) == nil {
		t.Error("ate the space")
	}
	e.trace.tr, e.trace.filter = &nft.Trace{}, "tcp dport 1 [red]"
	e.refreshTraceHint()
	if got := e.trace.hint.GetText(true); !strings.HasPrefix(got, "Tracing tcp dport 1 [red], up to 10 a second") {
		t.Error(got)
	}
	e.app.SetFocus(e.trace.packets)
	traceKey(e, tcell.KeyRune, ' ')
	e.addTraceEvents(traced(1, 0, "ours pre 4 continue a b"))
	if got := e.trace.hint.GetText(true); !strings.HasPrefix(got, "Paused") || len(e.trace.log.packets) != 0 {
		t.Error(got)
	}
	e.trace.tr = nil

	e.showTrace(nil, errors.New("syntax error, unexpected drop [red]"))
	if got := e.trace.hint.GetText(true); got != "syntax error, unexpected drop [red]" || e.trace.tr != nil {
		t.Error(got)
	}
	traceKey(e, tcell.KeyEsc, 0)
	if front(e) != "main" {
		t.Errorf("on %q", front(e))
	}
}

// Only the table that is ours is hidden, and only while we need it.
func TestTraceTableIsHidden(t *testing.T) {
	names := func(e *Explorer) string {
		rs := &model.Ruleset{Tables: []*model.Table{
			{Family: model.FamilyINet, Name: nft.TraceTable()}, {Family: model.FamilyIP, Name: nft.TraceTable()},
			{Family: model.FamilyINet, Name: nft.TraceTable() + "0"}, {Family: model.FamilyINet, Name: "fw"},
		}}
		return fmt.Sprint(len(e.withoutTraceTable(rs).Tables))
	}
	e, _ := testExplorer(true)
	if got := names(e); got != "4" {
		t.Errorf("without a trace: %s", got)
	}
	e.tracing.Store(true)
	if got := names(e); got != "3" {
		t.Errorf("with a trace: %s", got)
	}
}
