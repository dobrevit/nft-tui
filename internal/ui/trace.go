package ui

import (
	"context"
	"fmt"
	"log/slog"
	"slices"
	"strings"
	"time"

	"github.com/gdamore/tcell/v2"
	"github.com/rivo/tview"

	"github.com/dobrevit/nft-tui/internal/model"
	"github.com/dobrevit/nft-tui/internal/nft"
)

// Packet tracing: pick packets with a filter, and see which rules each of
// them met and what became of it.

const (
	maxTraced    = 200                    // packets kept
	maxSteps     = 500                    // kept of each
	traceBatch   = 200 * time.Millisecond // between updates of the screen
	traceIDReuse = 5 * time.Second        // the same ID is another packet after this
	traceHelp    = "[gray]Filter as in a rule: tcp dport 22, ip saddr 10.0.0.0/8, iifname \"eth0\", … Empty: any packets.[-]"
)

// --- packets -----------------------------------------------------------------

type traceStep struct {
	ev   nft.TraceEvent
	rule string // its text at the time, "" if unknown
	note string // how the packet changed before this
}

type tracedPacket struct {
	id      uint32
	at      time.Time
	last    time.Time
	headers nft.TracedPacket // as first seen
	now     nft.TracedPacket // as last seen
	seen    map[string]bool  // base chains
	steps   []traceStep
	result  string // "accept" as long as nothing else is known
}

// traceLog sorts events by packet.
type traceLog struct {
	// table is the one of ours that marks packets. Without one we show all
	// that others mark.
	table   string
	packets []*tracedPacket
}

// add notes an event. rule is the one it is about, if we know it. With
// frozen set, it starts no new packets.
func (l *traceLog) add(ev *nft.TraceEvent, rule *model.Rule, frozen bool) {
	ours := l.table != "" && ev.Table == l.table && ev.Family == model.FamilyINet
	p := l.find(ev)
	if ours && ev.Handle == 0 {
		return // the end of our chain says nothing
	}
	chain := fmt.Sprintf("%s %q %q", ev.Family, ev.Table, ev.Chain)
	// IDs come from addresses in memory, so they are soon used again. But
	// no packet meets the same base chain twice, and there the kernel sends
	// the headers.
	if ours || (l.table == "" && (p == nil || (ev.Packet != nil && p.seen[chain]))) {
		p = nil
		if frozen {
			l.forget(ev.ID)
			return
		}
	} else if p == nil {
		return // not one that our filter picked
	}
	if p == nil {
		p = &tracedPacket{id: ev.ID, at: ev.At, seen: map[string]bool{}, result: "accept"}
		if ev.Packet != nil {
			p.headers, p.now = *ev.Packet, *ev.Packet
		}
		l.packets = append(l.packets, p)
		if len(l.packets) > maxTraced {
			l.packets = slices.Delete(l.packets, 0, len(l.packets)-maxTraced)
		}
	}
	p.last = ev.At
	if ours {
		return
	}

	step := traceStep{ev: *ev}
	if rule != nil {
		step.rule = nft.WithoutCounts(rule.NFT)
	}
	if ev.Packet != nil {
		p.seen[chain] = true
		if h := ev.Packet; h.Src != p.now.Src || h.Dst != p.now.Dst {
			step.note = "now " + h.Src + " → " + h.Dst
		}
		p.now = *ev.Packet
		if p.headers.Out == "" {
			p.headers.Out = p.now.Out // known after routing
		}
	}
	switch ev.Verdict {
	case "drop", "stolen", "queue":
		p.result = ev.Verdict
		if rule != nil && rule.Verdict == "reject" {
			p.result = "reject"
		}
	}
	// The policy tells what the end of the same chain means.
	if n := len(p.steps); n > 0 && ev.Handle == 0 && ev.Verdict != nft.TraceEnd {
		if last := &p.steps[n-1].ev; last.Verdict == nft.TraceEnd && last.Family == ev.Family && last.Table == ev.Table && last.Chain == ev.Chain {
			step.note = p.steps[n-1].note
			p.steps = p.steps[:n-1]
		}
	}
	if len(p.steps) < maxSteps {
		p.steps = append(p.steps, step)
	}
}

// find returns the packet that ev is about, if it isn't a new one.
func (l *traceLog) find(ev *nft.TraceEvent) *tracedPacket {
	for _, p := range slices.Backward(l.packets) {
		if p.id == ev.ID {
			if ev.At.Sub(p.last) > traceIDReuse || p.result == "drop" || p.result == "reject" {
				return nil
			}
			return p
		}
	}
	return nil
}

// forget makes sure that no more events count for the packets with an ID.
func (l *traceLog) forget(id uint32) {
	for _, p := range l.packets {
		if p.id == id {
			p.last = time.Time{}
		}
	}
}

// --- page --------------------------------------------------------------------

// tracePage is the page and the trace that runs there.
type tracePage struct {
	layout  *tview.Flex
	input   *tview.InputField
	packets *tview.Table
	steps   *tview.Table
	hint    *tview.TextView

	log    traceLog
	shown  *tracedPacket // whose steps are in the table
	paused bool
	filter string // of the trace that runs

	run  int           // counts traces, to ignore what is left of old ones
	turn chan struct{} // held while starting or stopping one: there is one table
	tr   *nft.Trace    // the one that runs
}

func (e *Explorer) buildTracePage() tview.Primitive {
	p := &e.trace
	p.turn = make(chan struct{}, 1)
	p.input = tview.NewInputField().SetLabel("Filter: ")
	p.input.SetDoneFunc(func(key tcell.Key) {
		if key == tcell.KeyEnter {
			e.startTrace(p.input.GetText())
		}
	})
	p.packets = tview.NewTable().SetSelectable(true, false).SetFixed(1, 0)
	p.packets.SetBorder(true).SetTitle(" Packets ").SetTitleAlign(tview.AlignLeft)
	attachTableScrollHints(p.packets)
	p.packets.SetSelectionChangedFunc(func(row, _ int) { e.showSteps(row - 1) })
	p.packets.SetSelectedFunc(func(_, _ int) { e.app.SetFocus(p.steps) })
	p.steps = tview.NewTable().SetSelectable(true, false).SetFixed(1, 0)
	p.steps.SetBorder(true).SetTitle(" Way of the packet ").SetTitleAlign(tview.AlignLeft)
	attachTableScrollHints(p.steps)
	p.steps.SetSelectedFunc(func(row, _ int) { e.jumpToStep(row - 1) })
	p.hint = tview.NewTextView().SetDynamicColors(true).SetWordWrap(true)
	footer := tview.NewTextView().SetDynamicColors(true).
		SetText("[yellow]Enter[-] start / go to the rule   [yellow]Space[-] pause   [yellow]Tab[-] pane   [yellow]Esc[-] stop and back")

	p.layout = tview.NewFlex().SetDirection(tview.FlexRow).
		AddItem(p.input, 1, 0, true).
		AddItem(p.packets, 0, 1, false).
		AddItem(p.steps, 0, 1, false).
		AddItem(p.hint, 2, 0, false).
		AddItem(footer, 1, 0, false)
	p.layout.SetBorder(true).SetTitle(" Packet tracing ").SetTitleAlign(tview.AlignLeft)
	p.layout.SetInputCapture(e.traceInputCapture)
	return p.layout
}

func (e *Explorer) traceInputCapture(ev *tcell.EventKey) *tcell.EventKey {
	p := &e.trace
	switch {
	case ev.Key() == tcell.KeyEsc:
		e.closeTrace()
	case ev.Key() == tcell.KeyTab, ev.Key() == tcell.KeyBacktab:
		panes := []tview.Primitive{p.packets, p.steps}
		if e.writeMode {
			panes = append(panes, p.input)
		}
		i := slices.IndexFunc(panes, tview.Primitive.HasFocus)
		step := 1
		if ev.Key() == tcell.KeyBacktab {
			step = len(panes) - 1
		}
		e.app.SetFocus(panes[(i+step)%len(panes)])
	case ev.Rune() == ' ' && !p.input.HasFocus():
		if p.tr != nil {
			p.paused = !p.paused
			e.refreshTraceHint()
		}
	default:
		return ev
	}
	return nil
}

// openTrace shows the page, with what the last trace found.
func (e *Explorer) openTrace() {
	if e.committer == nil {
		e.notify("[yellow]tracing isn't available[-]")
		return
	}
	e.refreshTrace()
	e.pages.ShowPage("trace")
	if e.writeMode {
		e.setTraceHint(traceHelp)
		e.app.SetFocus(e.trace.input)
		return
	}
	// Picking packets takes rules of our own.
	e.trace.input.SetLabel("").SetText("read-only: only packets that rules mark with meta nftrace set 1").SetDisabled(true)
	e.app.SetFocus(e.trace.packets)
	e.startTrace("")
}

func (e *Explorer) closeTrace() {
	e.stopTrace()
	e.pages.HidePage("trace")
	e.app.SetFocus(e.tree)
}

// stopTrace ends the trace that runs, if there is one, without waiting.
func (e *Explorer) stopTrace() {
	p := &e.trace
	old := p.tr
	p.tr = nil
	p.run++
	if old != nil {
		go func() {
			p.turn <- struct{}{}
			e.endTrace(old)
			<-p.turn
		}()
	}
}

// endTrace stops tr. The caller has its turn.
func (e *Explorer) endTrace(tr *nft.Trace) {
	tr.Stop()
	e.tracing.Store(false)
	e.TriggerRefresh()
}

// startTrace starts a trace in place of the one that runs.
func (e *Explorer) startTrace(filter string) {
	e.stopTrace()
	p := &e.trace
	p.filter = strings.TrimSpace(filter)
	p.log = traceLog{}
	if e.writeMode {
		p.log.table = nft.TraceTable()
	}
	p.paused = false
	e.refreshTrace()
	e.setTraceHint("[gray]starting…[-]")
	run := p.run
	filter, listen := p.filter, !e.writeMode
	go func() {
		p.turn <- struct{}{}
		defer func() { <-p.turn }()
		e.tracing.Store(!listen)
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		tr, err := e.committer.StartTrace(ctx, filter, listen)
		if err != nil {
			e.tracing.Store(false)
		}
		wanted := false
		e.app.QueueUpdateDraw(func() {
			if wanted = run == p.run; wanted {
				e.showTrace(tr, err)
			}
		})
		switch {
		case tr == nil:
		case wanted:
			go e.followTrace(run, tr)
		default:
			e.endTrace(tr)
		}
	}()
}

// showTrace shows that a trace started, or why not.
func (e *Explorer) showTrace(tr *nft.Trace, err error) {
	p := &e.trace
	if err != nil {
		slog.Warn("trace failed", "err", err.Error())
		e.setTraceHint("[red]" + escLines(err.Error()) + "[-]")
		return
	}
	p.tr = tr
	e.refreshTraceHint()
	if p.input.HasFocus() {
		e.app.SetFocus(p.packets)
	}
}

// followTrace brings the events of tr to the page until it ends.
func (e *Explorer) followTrace(run int, tr *nft.Trace) {
	for ev := range tr.Events {
		batch := []nft.TraceEvent{ev}
		timeout := time.After(traceBatch)
	more:
		for {
			select {
			case ev, ok := <-tr.Events:
				if !ok {
					break more
				}
				batch = append(batch, ev)
			case <-timeout:
				break more
			}
		}
		e.app.QueueUpdateDraw(func() {
			if run == e.trace.run {
				e.addTraceEvents(batch)
			}
		})
	}
	e.app.QueueUpdateDraw(func() {
		if run == e.trace.run { // it wasn't us who ended it
			e.stopTrace()
			e.setTraceHint("[red]The trace ended unexpectedly.[-]")
		}
	})
}

func (e *Explorer) addTraceEvents(events []nft.TraceEvent) {
	p := &e.trace
	for i := range events {
		ev := &events[i]
		p.log.add(ev, e.tracedRule(ev), p.paused)
	}
	e.refreshTrace()
	e.refreshTraceHint()
}

// tracedRule returns the rule that ev is about, or nil if we don't know it.
func (e *Explorer) tracedRule(ev *nft.TraceEvent) *model.Rule {
	if ev.Handle == 0 {
		return nil
	}
	return e.ruleIdx[ruleKey(&model.Rule{
		Chain:  &model.Chain{Name: ev.Chain, Table: &model.Table{Family: ev.Family, Name: ev.Table}},
		Handle: ev.Handle,
	})]
}

// refreshTrace fills the list. The cursor stays on its packet, or on the
// last one if it was there.
func (e *Explorer) refreshTrace() {
	p := &e.trace
	row, _ := p.packets.GetSelection()
	follow := p.shown == nil || row >= p.packets.GetRowCount()-1
	shown := p.shown
	p.packets.Clear()
	for col, h := range []string{"TIME", "RESULT", "PROTO", "FROM", "TO", "IN", "OUT", ""} {
		p.packets.SetCell(0, col, headerCell(h).SetExpansion(0))
	}
	selected := len(p.log.packets)
	for i, tp := range p.log.packets {
		h := &tp.headers
		for col, text := range []string{
			tp.at.Format("15:04:05.000"), tp.result, h.Proto, h.Src, h.Dst, blankDash(h.In), blankDash(h.Out),
			strings.TrimSpace(fmt.Sprintf("%s %dB", h.Info, h.Length)),
		} {
			cell := tview.NewTableCell(esc(text))
			if col == 1 {
				cell.SetTextColor(verdictColor(text))
			}
			p.packets.SetCell(i+1, col, cell)
		}
		if tp == shown && !follow {
			selected = i + 1
		}
	}
	if len(p.log.packets) == 0 {
		p.packets.SetCell(1, 0, tview.NewTableCell("[gray]<none>[-]"))
		selected = 1
	}
	p.packets.Select(selected, 0)
	e.showSteps(selected - 1)
}

func verdictColor(verdict string) tcell.Color {
	switch verdict {
	case "accept":
		return tcell.ColorGreen
	case "drop", "reject":
		return tcell.ColorRed
	case "queue", "stolen":
		return tcell.ColorYellow
	}
	return tcell.ColorWhite
}

// showSteps shows the way of packet i.
func (e *Explorer) showSteps(i int) {
	p := &e.trace
	var tp *tracedPacket
	if i >= 0 && i < len(p.log.packets) {
		tp = p.log.packets[i]
	}
	other := tp != p.shown
	p.shown = tp
	p.steps.Clear()
	for col, h := range []string{"CHAIN", "RESULT", "RULE"} {
		p.steps.SetCell(0, col, headerCell(h).SetExpansion(0))
	}
	if tp == nil {
		return
	}
	for i := range tp.steps {
		s := &tp.steps[i]
		what := "policy"
		switch {
		case s.ev.Handle != 0 && s.rule == "":
			what = fmt.Sprintf("#%d", s.ev.Handle)
		case s.ev.Handle != 0:
			what = fmt.Sprintf("#%d %s", s.ev.Handle, s.rule)
		case s.ev.Verdict == nft.TraceEnd:
			what = "end of the chain"
		}
		if s.note != "" {
			what = "(" + s.note + ") " + what
		}
		verdict := s.ev.Verdict
		if verdict == nft.TraceEnd {
			verdict = ""
		}
		for col, text := range []string{fmt.Sprintf("%s %s › %s", s.ev.Family, s.ev.Table, s.ev.Chain), verdict, what} {
			cell := tview.NewTableCell(esc(text))
			if col == 1 {
				cell.SetTextColor(verdictColor(verdict))
			}
			p.steps.SetCell(i+1, col, cell)
		}
	}
	if len(tp.steps) == 0 {
		p.steps.SetCell(1, 0, tview.NewTableCell("[gray]<no chain saw it>[-]"))
	}
	if other {
		p.steps.Select(1, 0).ScrollToBeginning()
	}
}

// jumpToStep closes the page and selects the rule or chain of a step.
func (e *Explorer) jumpToStep(i int) {
	tp := e.trace.shown
	if tp == nil || i < 0 || i >= len(tp.steps) {
		return
	}
	ev := &tp.steps[i].ev
	rule := e.tracedRule(ev)
	var chain *model.Chain
	for c := range e.nodeByChain {
		if c.Name == ev.Chain && c.Table.Name == ev.Table && c.Table.Family == ev.Family {
			chain = c
		}
	}
	if chain == nil || (rule == nil && ev.Handle != 0) {
		e.setTraceHint("[yellow]That isn't in the ruleset any more.[-]")
		return
	}
	e.closeTrace()
	if e.filter != "" { // it might hide the rule
		e.filterInput.SetText("")
		e.filter = ""
	}
	e.jumpToChain(chain)
	if rule != nil {
		e.selectRule(rule)
	}
}

func (e *Explorer) setTraceHint(text string) { e.trace.hint.SetText(text).ScrollToBeginning() }

// refreshTraceHint says what the trace does.
func (e *Explorer) refreshTraceHint() {
	p := &e.trace
	if p.tr == nil {
		return
	}
	if p.paused {
		e.setTraceHint("[yellow]Paused.[-] Space to go on.")
		return
	}
	text := "[green]Tracing[-] "
	switch {
	case !e.writeMode:
		text += "packets that rules mark"
	case p.filter == "":
		text += "any packets"
	default:
		text += esc(p.filter)
	}
	if e.writeMode {
		text += fmt.Sprintf("[gray], up to %d a second coming in and %d sent by this host[-]", nft.TraceRate, nft.TraceRate)
	}
	if p.tr.Lost() {
		text += "\n[yellow]Too many: some are missing or incomplete.[-]"
	}
	e.setTraceHint(text)
}

// withoutTraceTable leaves out the table that a trace of ours needs. It is
// gone when the trace ends, and nobody else can change it.
func (e *Explorer) withoutTraceTable(rs *model.Ruleset) *model.Ruleset {
	if rs != nil && e.tracing.Load() {
		rs.Tables = slices.DeleteFunc(rs.Tables, func(t *model.Table) bool {
			return t.Family == model.FamilyINet && t.Name == nft.TraceTable()
		})
	}
	return rs
}
