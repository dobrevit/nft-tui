// Package ui owns the tview widgets and the per-screen wiring.
//
// The Explorer is the default screen: a left tree of families/tables/chains
// and a right pane that shows the contents of whatever is selected.
package ui

import (
	"fmt"
	"log/slog"
	"os"
	"strings"
	"sync/atomic"
	"time"

	"github.com/gdamore/tcell/v2"
	"github.com/rivo/tview"

	"github.com/dobrevit/nft-tui/internal/model"
	"github.com/dobrevit/nft-tui/internal/nft"
	"github.com/dobrevit/nft-tui/internal/staged"
)

// Explorer is the main screen. Build it with NewExplorer, then call Root
// to get the widget to mount on the Application.
type Explorer struct {
	app *tview.Application
	rs  *model.Ruleset

	header *tview.TextView
	tree   *tview.TreeView
	detail *tview.Pages
	rules  *tview.Table
	info   *tview.TextView
	status *tview.TextView
	root   *tview.Flex

	// pages stacks the explorer body and modal-style overlays (search, help).
	pages *tview.Pages
	// rulesFlex wraps the rules Table with the filter InputField so the
	// filter can collapse without rebuilding the page.
	rulesFlex   *tview.Flex
	filterInput *tview.InputField
	filter      string

	// Search overlay (`:` modal).
	searchInput   *tview.InputField
	searchResults *tview.List
	// cmdHistory is the `:` recall buffer (Up/Down arrow inside the
	// modal). cmdHistIdx is -1 when not currently browsing the
	// history; 0..len-1 marks the position.
	cmdHistory []string
	cmdHistIdx int

	// nodeByChain maps a chain into the TreeView so jumpToChain can find
	// the corresponding node. Refreshed on every refreshTree call.
	nodeByChain map[*model.Chain]*tview.TreeNode
	nodeBySet   map[*model.Set]*tview.TreeNode
	nodeByTable map[*model.Table]*tview.TreeNode

	// displayedRules mirrors the rule rows currently in the rules Table
	// (post-filter), so a selected row index maps unambiguously to a rule
	// for actions like yank.
	displayedRules []*model.Rule

	// columnsIdx selects which preset from columnPresets() the rules
	// table renders. Cycle with `c` at runtime; initial value comes
	// from --columns at startup.
	columnsIdx int

	// Rule-list sort. Default is natural (kernel-evaluation) order;
	// `s` cycles to packets/bytes, `S` reverses. The title bar shows
	// a non-natural sort so the operator can't accidentally read out-
	// of-order rules as the live firewall semantics.
	ruleSort        ruleSortMode
	ruleSortReverse bool

	// Phase 3 write-path state.
	writeMode bool
	staged    staged.ChangeList
	committer *nft.Committer

	// Editor widgets. Built once in build(), reused on every open.
	editorTitle   *tview.TextView
	editorBody    *tview.TextArea
	editorForm    *tview.Form
	editorComment *tview.InputField
	editorPreview *tview.TextView
	// editorViews is the Flex that contains both the form and the raw
	// TextArea; ResizeItem on one of them switches which is visible
	// (and gives the size to the other).
	editorViews  *tview.Flex
	editorView   editorViewMode
	editorMode   editorMode
	editorTarget editorTarget
	formFields   *formFields

	// Set page, and the dialog to edit elements.
	setFlex   *tview.Flex
	setInfo   *tview.TextView
	setTable  *tview.Table
	elements  *elementTable
	shownSet  string // setKey of the set in setTable
	elemTitle *tview.TextView
	elemInput *tview.TextArea
	elemHint  *tview.TextView
	elemSet   *model.Set
	elemOld   *model.SetElement // the one being changed, nil when adding

	// Dialog to create a table, chain or set.
	objKinds *tview.Modal
	objForm  *tview.Form
	objHint  *tview.TextView
	obj      *newObject

	// Diff/commit widgets.
	diffSummary   *tview.TextView
	diffScript    *tview.TextView
	diffStatus    *tview.TextView
	diffLayout    *tview.Flex
	commitConfirm *tview.Modal
	dryRun        dryRunState
	dryRunErr     string
	staleOps      string // which staged ops were stale, see checkStaged

	// Live monitor.
	monitorTable  *tview.Table
	monitorSpark  *tview.TextView
	monitorSort   sortMetric
	monitorPaused bool

	// Dead-man's switch state (restore and commit).
	deadmanView *tview.TextView
	deadman     *deadmanState
	// activeGuard is the most recent guarded change. Shutdown reads it
	// from other goroutines, hence atomic.
	activeGuard atomic.Pointer[nft.Guard]
	// notice is how the last guarded change ended. It holds the status
	// bar until the next key press: refreshes would wipe it at once, and
	// a rollback may well happen while the operator is away.
	notice string

	// sparkBuffers is the per-rule ring buffer of pps samples used by
	// the monitor sparkline. Keyed by ruleKey; trimmed to sparkSamples
	// on every push. Entries for rules that disappear are pruned in
	// indexRules.
	sparkBuffers map[string][]float64

	host string

	// Refresh state.
	fetch    func() (*model.Ruleset, error)
	interval time.Duration
	stop     chan struct{}
	// refreshTrigger lets external sources (the netlink Watch from
	// Phase 4.3) request a fetch outside the ticker cadence. Buffer
	// of 1 collapses bursts into a single refresh.
	refreshTrigger chan struct{}

	// ruleIdx points to every Rule in the current Ruleset, keyed by
	// (family, table, chain, handle). Used to merge fresh counters in
	// place on each tick without disturbing tree state.
	ruleIdx map[string]*model.Rule

	// currentChain is the chain currently being shown in the right pane,
	// or nil if the right pane shows a Table/Set/empty info view. Tracked
	// so the refresh tick can re-render the visible rule table.
	currentChain *model.Chain
	// currentSet is the same for sets. At most one of the two is set.
	currentSet *model.Set
	// History page.
	historyTable  *tview.Table
	historyScript *tview.TextView
	historyHint   *tview.TextView
	history       []nft.HistoryEntry
	stagedUndo    stagedUndo

	// Page to save the ruleset, and what the header says about that.
	savePath      string
	saveCheck     chan struct{} // see watchSaved
	saveSignature [32]byte
	unsaved       bool
	savedLayout   *tview.Flex
	savedTable    *tview.Table
	savedDiff     *tview.TextView
	savedHint     *tview.TextView
	saveConfirm   *tview.Modal
	saved         *nft.Saved // nil while that is being read
	saveRows      []nft.SaveRow
	saveBoot      string // why the file isn't loaded at boot
	saveRun       int    // counts reads, to drop the result of old ones

	checks checksPage
	trace  tracePage
	// tracing is set while our table for tracing may exist.
	tracing atomic.Bool

	// copied is the rule that putRule inserts, without counter values.
	copied *model.Rule
	// currentTable is set if a table itself is selected.
	currentTable *model.Table

	// kernelDrift is set when a refresh detected a structural change that
	// the in-place merge couldn't apply. The status bar surfaces it; the
	// tree is rebuilt on the next refresh after the user opens a new node.
	kernelDrift bool

	// refreshDelta is the time between the most recent two successful
	// refreshes. Used by the live monitor and any view that needs to
	// convert Counter deltas into pps / bps.
	refreshDelta time.Duration
}

// NewExplorer builds the explorer screen against the supplied ruleset.
// app is used so global key handlers can call QueueUpdateDraw later.
// fetch and interval drive the live-counter refresh; pass a nil fetch
// to disable refresh (e.g. for tests or one-shot rendering).
// writeMode toggles the Phase 3 edit affordances (a / e / d keys, the
// rule editor page, the diff/commit screen). False means read-only.
// committer may be set in read-only mode too (`:w` snapshots use it), so
// it says nothing about whether writes are allowed — check writeMode.
// columnsIdx is the initial rule-list column preset; cycle at runtime with c.
func NewExplorer(
	app *tview.Application,
	rs *model.Ruleset,
	fetch func() (*model.Ruleset, error),
	interval time.Duration,
	writeMode bool,
	committer *nft.Committer,
	columnsIdx int,
) *Explorer {
	e := &Explorer{
		app:        app,
		rs:         rs,
		host:       hostname(),
		fetch:      fetch,
		interval:   interval,
		writeMode:  writeMode,
		committer:  committer,
		columnsIdx: columnsIdx,
	}
	if fetch != nil {
		e.fetch = func() (*model.Ruleset, error) {
			rs, err := fetch()
			return e.withoutTraceTable(rs), err
		}
	}
	e.indexRules()
	e.build()
	return e
}

// indexRules rebuilds the (family, table, chain, handle) → *Rule index from
// the current Ruleset. Called after every full reload. Also prunes
// sparkBuffers entries for rules that no longer exist.
func (e *Explorer) indexRules() {
	e.ruleIdx = make(map[string]*model.Rule)
	for _, t := range e.rs.Tables {
		for _, c := range t.Chains {
			for _, r := range c.Rules {
				e.ruleIdx[ruleKey(r)] = r
			}
		}
	}
	if e.sparkBuffers != nil {
		for k := range e.sparkBuffers {
			if _, alive := e.ruleIdx[k]; !alive {
				delete(e.sparkBuffers, k)
			}
		}
	} else {
		e.sparkBuffers = make(map[string][]float64)
	}
}

// ruleKey returns the canonical key for a rule across refresh ticks.
// It says where a rule is, not which one it is: compare Rule.ID for that.
func ruleKey(r *model.Rule) string {
	return fmt.Sprintf("%s|%s|%s|%d",
		r.Chain.Table.Family, r.Chain.Table.Name, r.Chain.Name, r.Handle)
}

// StartRefresh launches the background loop that fetches the ruleset every
// interval, if there is one, and whenever TriggerRefresh asks for it. Safe to
// call once; subsequent calls are no-ops.
func (e *Explorer) StartRefresh() {
	if e.fetch == nil || e.stop != nil {
		return
	}
	e.stop = make(chan struct{})
	e.refreshTrigger = make(chan struct{}, 1)
	go e.refreshLoop(e.stop)
	if e.savePath != "" && e.committer != nil {
		e.saveCheck = make(chan struct{}, 1)
		go e.watchSaved(e.stop)
	}
}

// TriggerRefresh asks the refresh loop to fetch immediately. Safe to
// call from any goroutine. Non-blocking: if a refresh is already
// queued the call is a no-op.
func (e *Explorer) TriggerRefresh() {
	if e.refreshTrigger == nil {
		return
	}
	select {
	case e.refreshTrigger <- struct{}{}:
	default:
	}
}

// StopRefresh stops the background ticker. Idempotent.
func (e *Explorer) StopRefresh() {
	if e.stop == nil {
		return
	}
	close(e.stop)
	e.stop = nil
}

func (e *Explorer) refreshLoop(stop <-chan struct{}) {
	var tick <-chan time.Time // without an interval, never
	if e.interval > 0 {
		t := time.NewTicker(e.interval)
		defer t.Stop()
		tick = t.C
	}
	for {
		select {
		case <-stop:
			return
		case <-tick:
			e.doRefresh()
		case <-e.refreshTrigger:
			e.doRefresh()
		}
	}
}

func (e *Explorer) doRefresh() {
	start := time.Now()
	rs, err := e.fetch()
	e.app.QueueUpdateDraw(func() {
		if err != nil {
			slog.Warn("refresh failed", "err", err.Error())
			e.setStatus("[bad]refresh error: " + esc(err.Error()) + "[-]")
			return
		}
		// Verbose by design — operators turn on the log file for
		// "why isn't this refreshing?" diagnostics; this is the
		// breadcrumb that says yes the loop is running.
		slog.Debug("refresh ok",
			"tables", len(rs.Tables),
			"elapsed_ms", time.Since(start).Milliseconds(),
		)
		e.applyRuleset(rs)
	})
}

// applyRuleset merges a freshly-fetched ruleset into the live UI. If the
// structure matches (the same rules in the same places), counters are
// updated in place — tree expansion, selection, and scroll positions are
// preserved. Structural changes automatically trigger a tree rebuild
// that does its best to preserve the user's current selection.
func (e *Explorer) applyRuleset(rs *model.Ruleset) {
	newRules := map[string]*model.Rule{}
	for _, t := range rs.Tables {
		for _, c := range t.Chains {
			for _, r := range c.Rules {
				newRules[ruleKey(r)] = r
			}
		}
	}

	defer e.queueSaveCheck()
	structural := len(newRules) != len(e.ruleIdx) || outline(rs) != outline(e.rs)
	if !structural {
		for k, nr := range newRules {
			// Same place, different rule: someone reloaded or replaced it.
			if old, ok := e.ruleIdx[k]; !ok || old.ID != nr.ID {
				structural = true
				break
			}
		}
	}

	if structural {
		e.rebuildPreservingSelection(rs)
		if front, _ := e.pages.GetFrontPage(); front == "checks" {
			e.runChecks() // the findings were about the old one
		}
		return
	}

	// In-place counter merge — keeps every pointer in e.rs valid and
	// updates DeltaPackets / DeltaBytes via the model helper.
	for k, old := range e.ruleIdx {
		if nr, ok := newRules[k]; ok {
			old.MergeCountersFrom(nr)
			old.NFT = nr.NFT // has the counters, too
		}
	}
	for i, t := range e.rs.Tables {
		for j, s := range t.Sets {
			s.Elements, s.Size = rs.Tables[i].Sets[j].Elements, rs.Tables[i].Sets[j].Size
		}
	}
	e.checkStaged()
	e.refreshDelta = rs.FetchedAt.Sub(e.rs.FetchedAt)
	e.rs.FetchedAt = rs.FetchedAt
	e.recordSparkSamples()
	e.refreshHeader()
	e.refreshStatusBar(rs.FetchedAt)
	e.refreshDetail()
	if e.monitorVisible() {
		e.refreshMonitor()
	}
}

// outline describes everything in the tree: which tables, chains and sets
// there are, in order, but not their rules or elements.
func outline(rs *model.Ruleset) string {
	var b strings.Builder
	for _, t := range rs.Tables {
		fmt.Fprintf(&b, "%s %q\n", t.Family, t.Name)
		for _, c := range t.Chains {
			fmt.Fprintf(&b, "c %q %q %q %d %q %q\n", c.Name, c.Type, c.Hook, c.Priority, c.Policy, c.Devices)
		}
		for _, s := range t.Sets {
			fmt.Fprintf(&b, "s %q %q %q %v %v %s %q\n", s.Name, s.KeyType, s.DataType, s.IsMap, s.Flags, s.Timeout, s.Comment)
		}
		for _, f := range t.FlowTables {
			fmt.Fprintf(&b, "f %q %q %d %q\n", f.Name, f.Hook, f.Priority, f.Devices)
		}
	}
	return b.String()
}

// refreshDetail redraws the chain or set in the right pane.
func (e *Explorer) refreshDetail() {
	switch {
	case e.currentChain != nil:
		e.showChain(e.currentChain)
	case e.currentSet != nil:
		e.showSet(e.currentSet)
	}
}

// detailFocus is what to focus in the right pane.
func (e *Explorer) detailFocus() tview.Primitive {
	switch {
	case e.currentChain != nil:
		return e.rules
	case e.currentSet != nil:
		return e.setTable
	}
	return e.info
}

// checkStaged voids a passed dry-run if a staged op refers to a rule or
// element that is gone, and shows that on the diff page. That page is left
// alone if nothing changed, or the reason for a failed dry-run would vanish
// with the next refresh.
func (e *Explorer) checkStaged() {
	stale := ""
	for i, op := range e.staged.Ops() {
		if e.isStale(op) {
			stale += fmt.Sprintf("%d ", i)
		}
	}
	void := stale != "" && e.dryRun == dryRunPass
	if stale == e.staleOps && !void {
		return
	}
	if void {
		e.dryRun = dryRunNotRun
	}
	e.staleOps = stale
	e.refreshDiff()
}

// FullRebuild reloads the ruleset from scratch and rebuilds the tree.
// Called from the `R` keybinding (manual override) or after a successful
// commit (where the new handles need re-indexing).
func (e *Explorer) FullRebuild() {
	if e.fetch == nil {
		return
	}
	rs, err := e.fetch()
	if err != nil {
		e.setStatus("[bad]rebuild failed: " + esc(err.Error()) + "[-]")
		return
	}
	e.rebuildPreservingSelection(rs)
}

// rebuildPreservingSelection swaps in rs as the live ruleset, rebuilds
// the tree, and tries to re-select whatever the user had open. Tree
// expansion state is lost (a new node tree replaces the old) but the
// currently-viewed chain (if it still exists by family/table/name)
// stays selected so the user's mental focus is preserved.
func (e *Explorer) rebuildPreservingSelection(rs *model.Ruleset) {
	// Capture the lightweight identity of the currently-shown node
	// BEFORE we swap the model pointers out from under us.
	type nodeID struct {
		family model.Family
		table  string
		kind   string
		name   string
	}
	var prev *nodeID
	switch {
	case e.currentChain != nil:
		c := e.currentChain
		prev = &nodeID{c.Table.Family, c.Table.Name, "chain", c.Name}
	case e.currentSet != nil:
		s := e.currentSet
		prev = &nodeID{s.Table.Family, s.Table.Name, "set", s.Name}
	case e.currentTable != nil:
		t := e.currentTable
		prev = &nodeID{t.Family, t.Name, "table", t.Name}
	}

	e.rs = rs
	e.currentChain, e.currentSet, e.currentTable = nil, nil, nil
	e.kernelDrift = false
	e.indexRules()
	e.refreshHeader()
	e.refreshTree()
	e.checkStaged()

	// Try to re-locate the previously-viewed chain or set in the new tree.
	if prev != nil {
		for _, t := range rs.Tables {
			if t.Family != prev.family || t.Name != prev.table {
				continue
			}
			if prev.kind == "table" {
				e.tree.SetCurrentNode(e.nodeByTable[t])
				return
			}
			for _, c := range t.Chains {
				if prev.kind == "chain" && c.Name == prev.name {
					e.tree.SetCurrentNode(e.nodeByChain[c])
					return
				}
			}
			for _, s := range t.Sets {
				if prev.kind == "set" && s.Name == prev.name {
					e.tree.SetCurrentNode(e.nodeBySet[s])
					return
				}
			}
		}
		// What was shown is gone.
		where := prev.table
		if prev.kind != "table" {
			where += " › " + prev.name
		}
		e.detail.SwitchToPage("info")
		e.info.SetText(fmt.Sprintf(
			"[warn]The %s %s %s no longer exists.[-]", prev.kind, prev.family, esc(where)))
		e.refreshStatusBar(rs.FetchedAt)
		return
	}
	e.detail.SwitchToPage("info")
	e.info.SetText("[muted]Reloaded. Select a chain, table, or set on the left.[-]")
	e.refreshStatusBar(rs.FetchedAt)
}

func (e *Explorer) refreshHeader() {
	unsaved := ""
	if e.unsaved {
		unsaved = "   [warn]differs from saved: W[-]"
	}
	e.header.SetText(fmt.Sprintf(
		"[::b]nft-tui[::-]  host: %s   ruleset @ %s%s",
		esc(e.host), e.rs.FetchedAt.Format("15:04:05"), unsaved,
	))
}

func (e *Explorer) refreshStatusBar(fetched time.Time) {
	if e.notice != "" {
		e.setStatus(e.notice)
		return
	}
	drift := ""
	if e.kernelDrift {
		drift = "  [warn]auto-rebuild failed — press R to retry[-]"
	}
	mode := "RO"
	if e.writeMode {
		mode = "RW"
	}
	stagedHint := ""
	if e.staged.Len() > 0 {
		stagedHint = fmt.Sprintf("   [good]staged: %d[-]", e.staged.Len())
	}
	e.setStatus(fmt.Sprintf(
		"MODE: %s   refreshed %s%s%s   [accent]q[-] quit   [accent]?[-] help   [accent]Tab[-] switch pane",
		mode, fetched.Format("15:04:05"), stagedHint, drift,
	))
}

// Root returns the top-level widget for mounting.
func (e *Explorer) Root() tview.Primitive { return e.root }

func (e *Explorer) build() {
	newKind, newForm := e.buildObjectPages()
	e.buildHeader()
	e.buildTree()
	e.buildDetail()
	e.buildStatus()

	body := tview.NewFlex().
		SetDirection(tview.FlexColumn).
		AddItem(e.tree, 32, 0, true).
		AddItem(e.detail, 0, 1, false)

	main := tview.NewFlex().
		SetDirection(tview.FlexRow).
		AddItem(e.header, 1, 0, false).
		AddItem(body, 0, 1, true).
		AddItem(e.status, 1, 0, false)

	e.pages = tview.NewPages().
		AddPage("main", main, true, true).
		AddPage("search", e.buildSearchPage(), true, false).
		AddPage("help", e.buildHelpPage(), true, false).
		AddPage("editor", e.buildEditorPage(), true, false).
		AddPage("elements", e.buildElementPage(), true, false).
		AddPage("new-kind", newKind, false, false).
		AddPage("new", newForm, true, false).
		AddPage("history", e.buildHistoryPage(), true, false).
		AddPage("saved", e.buildSavedPage(), true, false).
		AddPage("confirm-save", e.buildSaveConfirm(), false, false).
		AddPage("checks", e.buildChecksPage(), true, false).
		AddPage("trace", e.buildTracePage(), true, false).
		AddPage("diff", e.buildDiffPage(), true, false).
		AddPage("monitor", e.buildMonitorPage(), true, false).
		AddPage("deadman", e.buildDeadmanPage(), true, false).
		AddPage("confirm-commit", e.buildCommitConfirm(), false, false)

	e.root = tview.NewFlex().SetDirection(tview.FlexRow).AddItem(e.pages, 0, 1, true)
	e.root.SetInputCapture(e.handleKey)
}

func (e *Explorer) buildHeader() {
	e.header = tview.NewTextView().
		SetDynamicColors(true).
		SetTextAlign(tview.AlignLeft)
	e.refreshHeader()
}

func (e *Explorer) buildTree() {
	e.tree = tview.NewTreeView().
		SetTopLevel(0).
		SetGraphics(true).
		SetGraphicsColor(theme.Border)
	e.tree.SetBorder(true).SetTitle(" Ruleset ").SetTitleAlign(tview.AlignLeft)
	e.tree.SetChangedFunc(e.onTreeChange)
	e.tree.SetSelectedFunc(func(n *tview.TreeNode) {
		n.SetExpanded(!n.IsExpanded())
	})
	e.refreshTree()
}

// refreshTree rebuilds the TreeNode hierarchy from the current Ruleset
// and swaps it into the existing TreeView. The TreeView widget identity
// is preserved so its place in the layout is stable.
func (e *Explorer) refreshTree() {
	e.nodeByChain = make(map[*model.Chain]*tview.TreeNode)
	e.nodeBySet = make(map[*model.Set]*tview.TreeNode)
	e.nodeByTable = make(map[*model.Table]*tview.TreeNode)
	rootNode := tview.NewTreeNode(fmt.Sprintf("Ruleset (%d tables)", len(e.rs.Tables))).
		SetColor(theme.Accent).
		SetSelectable(false)
	for _, t := range e.rs.Tables {
		rootNode.AddChild(e.buildTableNode(t))
	}
	e.tree.SetRoot(rootNode).SetCurrentNode(rootNode)
}

func (e *Explorer) buildTableNode(t *model.Table) *tview.TreeNode {
	tnode := tview.NewTreeNode(esc(fmt.Sprintf("%s %s", t.Family, t.Name))).
		SetReference(t).
		SetSelectable(true).
		SetColor(theme.Header)
	e.nodeByTable[t] = tnode
	for _, c := range t.Chains {
		label := c.Name
		if c.IsBase {
			label = fmt.Sprintf("%s   {%s, %s, prio %d, %s}",
				c.Name, c.Type, c.Hook, c.Priority, c.Policy)
		}
		cnode := tview.NewTreeNode(esc(label)).
			SetReference(c).
			SetSelectable(true)
		e.nodeByChain[c] = cnode
		tnode.AddChild(cnode)
	}
	// Split into sets (key only) and maps (key→value) for clearer grouping.
	var plainSets, maps []*model.Set
	for _, s := range t.Sets {
		if s.IsMap {
			maps = append(maps, s)
		} else {
			plainSets = append(plainSets, s)
		}
	}
	if len(plainSets) > 0 {
		group := tview.NewTreeNode(fmt.Sprintf("sets (%d)", len(plainSets))).
			SetSelectable(false).
			SetColor(theme.Muted)
		for _, s := range plainSets {
			group.AddChild(e.buildSetNode(s, fmt.Sprintf("%s : %s", s.Name, s.KeyType)))
		}
		tnode.AddChild(group)
	}
	if len(maps) > 0 {
		group := tview.NewTreeNode(fmt.Sprintf("maps (%d)", len(maps))).
			SetSelectable(false).
			SetColor(theme.Muted)
		for _, s := range maps {
			group.AddChild(e.buildSetNode(s, fmt.Sprintf("%s : %s → %s", s.Name, s.KeyType, s.DataType)))
		}
		tnode.AddChild(group)
	}
	return tnode
}

func (e *Explorer) buildSetNode(s *model.Set, label string) *tview.TreeNode {
	node := tview.NewTreeNode(esc(label)).SetReference(s).SetSelectable(true)
	e.nodeBySet[s] = node
	return node
}

func (e *Explorer) buildDetail() {
	e.rules = tview.NewTable().
		SetSelectable(true, false).
		SetFixed(1, 0)
	e.rules.SetBorder(true).SetTitle(" Rules ").SetTitleAlign(tview.AlignLeft)

	e.info = tview.NewTextView().
		SetDynamicColors(true).
		SetWordWrap(true)
	e.info.SetBorder(true).SetTitle(" Info ").SetTitleAlign(tview.AlignLeft)

	e.filterInput = e.buildFilterInput()
	e.rulesFlex = tview.NewFlex().SetDirection(tview.FlexRow).
		AddItem(e.rules, 0, 1, true).
		AddItem(e.filterInput, 0, 0, false)

	e.detail = tview.NewPages().
		AddPage("rules", e.rulesFlex, true, false).
		AddPage("set", e.buildSetPage(), true, false).
		AddPage("info", e.info, true, true)
}

func (e *Explorer) buildStatus() {
	e.status = tview.NewTextView().
		SetDynamicColors(true).
		SetTextAlign(tview.AlignLeft)
	e.refreshStatusBar(e.rs.FetchedAt)
}

func (e *Explorer) handleKey(ev *tcell.EventKey) *tcell.EventKey {
	// When an overlay page is on top (editor, diff, monitor, search,
	// help, deadman, confirm-commit) let it handle ITS OWN keys —
	// including Tab for form-field cycling, Esc for close, q for a
	// quote in a text input, etc. The explorer's global bindings
	// only apply to the main page. The previous form of this check
	// enumerated specific input widgets (filterInput / searchInput),
	// which missed the editor's TextArea and Form fields and caused
	// Tab inside the form to bounce focus between the tree and rule
	// table — the bug this guard now fixes.
	if name, _ := e.pages.GetFrontPage(); name != "main" {
		return ev
	}
	e.notice = ""

	if ev.Key() == tcell.KeyTab {
		if e.app.GetFocus() == e.tree {
			e.app.SetFocus(e.detailFocus())
		} else {
			e.app.SetFocus(e.tree)
		}
		return nil
	}
	if e.currentSet != nil && e.handleSetKey(ev.Rune()) {
		return nil
	}
	switch ev.Rune() {
	case 'q':
		e.app.Stop()
		return nil
	case 'R':
		e.FullRebuild()
		return nil
	case '/':
		e.showFilter()
		return nil
	case ':':
		e.searchInput.SetText("")
		e.searchResults.Clear()
		e.cmdHistIdx = -1 // start a fresh recall session
		e.pages.ShowPage("search")
		e.app.SetFocus(e.searchInput)
		return nil
	case 'y':
		e.yankSelectedRule()
		return nil
	case 'a':
		if e.currentChain != nil {
			e.openEditorAdd(e.currentChain)
		} else {
			e.setStatus("[warn]select a chain or set to add to, or press n to create one[-]")
		}
		return nil
	case 'e':
		e.editSelected()
		return nil
	case 'd':
		e.stageDeleteSelected()
		return nil
	case 'o':
		if r := e.selectedRule(); r != nil {
			e.openEditorInsert(r, true)
		} else {
			e.setStatus("[warn]no rule selected — `o` inserts after the highlighted rule[-]")
		}
		return nil
	case 'O':
		if r := e.selectedRule(); r != nil {
			e.openEditorInsert(r, false)
		} else {
			e.setStatus("[warn]no rule selected — `O` inserts before the highlighted rule[-]")
		}
		return nil
	case 'J':
		e.moveRule(1)
		return nil
	case 'K':
		e.moveRule(-1)
		return nil
	case 'p':
		e.putRule()
		return nil
	case 't':
		e.toggleRule()
		return nil
	case 'C':
		e.toggleCounter()
		return nil
	case 'n':
		e.openNewObject()
		return nil
	case 'X':
		e.deleteObject()
		return nil
	case 'F':
		e.flushObject()
		return nil
	case 'P':
		e.togglePolicy()
		return nil
	case 'Z':
		e.undoLast()
		return nil
	case 'H':
		if e.loadHistory() {
			e.openHistory(0)
		}
		return nil
	case 'W':
		e.openSaved()
		return nil
	case 'L':
		e.openChecks()
		return nil
	case 'T':
		e.openTrace()
		return nil
	case 'D':
		e.openDiff()
		return nil
	case 'm':
		e.openMonitor()
		return nil
	case 'c':
		e.cycleColumns()
		return nil
	case 's':
		e.cycleRuleSort()
		return nil
	case 'S':
		e.toggleRuleSortReverse()
		return nil
	case '?':
		if name, _ := e.pages.GetFrontPage(); name == "help" {
			e.pages.HidePage("help")
			e.app.SetFocus(e.tree)
		} else {
			e.pages.ShowPage("help")
		}
		return nil
	}
	return ev
}

// handleSetKey handles the keys that act on rules in a chain and on
// elements in a set.
func (e *Explorer) handleSetKey(r rune) bool {
	switch r {
	case 'a':
		e.openElementPage(false)
	case 'e':
		e.openElementPage(true)
	case 'd':
		e.stageDeleteElement()
	case 'y':
		e.yankElement()
	default:
		return false
	}
	return true
}

// yankSelectedRule writes the canonical nft syntax of the currently-
// selected rule to the system clipboard via OSC 52.
func (e *Explorer) yankSelectedRule() {
	r := e.selectedRule()
	if r == nil {
		e.setStatus("[warn]no rule selected to yank[-]")
		return
	}
	e.copyRule(r)
	if err := yankToTerminal(r.NFT); err != nil {
		e.setStatus("[bad]yank failed: " + esc(err.Error()) + "[-]")
		return
	}
	e.setStatus(fmt.Sprintf(
		"yanked rule #%d (%d bytes) — p puts a copy after another rule; or paste it elsewhere",
		r.Handle, len(r.NFT)))
}

// activeColumnSet returns the current column layout. Clamps the
// stored index so a stale --columns choice still renders cleanly.
func (e *Explorer) activeColumnSet() *columnSet {
	presets := columnPresets()
	if e.columnsIdx < 0 || e.columnsIdx >= len(presets) {
		e.columnsIdx = 0
	}
	return presets[e.columnsIdx]
}

// cycleColumns advances to the next preset and re-renders the currently
// shown chain (if any) so the change is immediate.
func (e *Explorer) cycleColumns() {
	e.columnsIdx = (e.columnsIdx + 1) % len(columnPresets())
	e.rules.Clear()
	if e.currentChain != nil {
		e.showChain(e.currentChain)
	}
	e.setStatus(fmt.Sprintf("columns: %s", e.activeColumnSet().name))
}

// selectedRule returns the rule corresponding to the rules table's
// current selection, taking the active filter into account. Returns nil
// if there's no current chain or no selectable rule.
func (e *Explorer) selectedRule() *model.Rule {
	if e.currentChain == nil {
		return nil // the table still holds another chain's rules
	}
	row, _ := e.rules.GetSelection()
	idx := row - 1 // skip header row
	if idx < 0 || idx >= len(e.displayedRules) {
		return nil
	}
	return e.displayedRules[idx]
}

// stageDeleteSelected appends a DeleteRule for the currently-selected
// rule and updates the status bar.
func (e *Explorer) stageDeleteSelected() {
	if !e.writeMode {
		e.setStatus("[warn]read-only mode — start with --write to delete[-]")
		return
	}
	r := e.selectedRule()
	if r == nil {
		e.setStatus("[warn]no rule selected to delete[-]")
		return
	}
	if fate := e.fate(r); fate != "" {
		e.notify(fmt.Sprintf("[warn]rule #%d is %s already[-]", r.Handle, fate))
		return
	}
	e.forgetChanges(r)
	e.stage(&staged.DeleteRule{
		Family: r.Chain.Table.Family,
		Table:  r.Chain.Table.Name,
		Chain:  r.Chain.Name,
		Handle: r.Handle,
		RuleID: r.ID,
	})
	e.refreshDetail()
	e.refreshStatusBar(e.rs.FetchedAt)
	e.setStatus(fmt.Sprintf(
		"staged delete of rule #%d in %s %s %s — D to review, F3 dry-run, F2 commit",
		r.Handle, r.Chain.Table.Family, esc(r.Chain.Table.Name), esc(r.Chain.Name)))
}

// stage adds op to the change list. Any earlier dry-run result is void:
// it was for a different script.
func (e *Explorer) stage(op staged.Op) {
	e.staged.Append(op)
	e.dryRun = dryRunNotRun
}

// editSelected opens the editor in modeEdit for the currently-selected
// rule.
func (e *Explorer) editSelected() {
	r := e.selectedRule()
	if r == nil {
		e.setStatus("[warn]no rule selected to edit[-]")
		return
	}
	e.openEditorReplace(r)
}

func (e *Explorer) onTreeChange(node *tview.TreeNode) {
	if node == nil {
		return
	}
	e.currentChain, e.currentSet, e.currentTable = nil, nil, nil
	switch ref := node.GetReference().(type) {
	case *model.Chain:
		e.currentChain = ref
		e.showChain(ref)
	case *model.Table:
		e.currentTable = ref
		e.showTable(ref)
	case *model.Set:
		e.showSet(ref)
	default:
		e.detail.SwitchToPage("info")
		e.info.SetText("[muted]Select a chain, table, or set on the left.[-]")
	}
}

func (e *Explorer) showChain(c *model.Chain) {
	e.detail.SwitchToPage("rules")
	// The cursor stays on the rule it is on, wherever that goes.
	selected := (*model.Rule)(nil)
	if r := e.selectedRule(); r != nil && chainRef(r.Chain) == chainRef(c) {
		selected = r
	}
	e.rules.Clear()

	title := fmt.Sprintf(" %s %s › %s ", c.Table.Family, c.Table.Name, c.Name)
	if c.IsBase {
		title = fmt.Sprintf(" %s %s › %s  [%s, %s, prio %d, policy %s] ",
			c.Table.Family, c.Table.Name, c.Name,
			c.Type, c.Hook, c.Priority, c.Policy)
	}
	if e.filter != "" {
		title += fmt.Sprintf(" — filter: %q", e.filter)
	}
	if e.ruleSort != ruleSortNatural {
		title += fmt.Sprintf(" — sorted: %s", e.sortDescription())
	}
	e.rules.SetTitle(esc(title))

	cols := e.activeColumnSet()
	for col, spec := range cols.columns {
		e.rules.SetCell(0, col, headerCell(spec.header))
	}

	// Filter first, sort second, render third. Keeping the three
	// phases separate means the sort never reaches into c.Rules
	// (which IS the kernel-evaluation order; mutating it would lie
	// about what the firewall does) and the filter doesn't have to
	// understand sort state.
	e.displayedRules = e.displayedRules[:0]
	order, moved, _ := e.stagedOrder(c)
	for _, r := range order {
		if !ruleMatches(r, e.filter) {
			continue
		}
		e.displayedRules = append(e.displayedRules, r)
	}
	e.sortDisplayedRules()
	for i, r := range e.displayedRules {
		mark, color, marked := e.rowMark(r, moved)
		for col, spec := range cols.columns {
			cell := dataCell(esc(mark + spec.value(r)))
			if marked {
				cell.SetTextColor(color)
			}
			e.rules.SetCell(i+1, col, cell)
			mark = ""
		}
		if selected != nil && picked(r) == picked(selected) {
			e.rules.Select(i+1, 0)
		}
	}

	switch {
	case len(c.Rules) == 0:
		e.rules.SetCell(1, 0, dataCell("[muted]<empty>[-]"))
	case len(e.displayedRules) == 0:
		e.rules.SetCell(1, 0, dataCell("[muted]<no matches for filter>[-]"))
	}
}

func (e *Explorer) showTable(t *model.Table) {
	e.detail.SwitchToPage("info")
	var b strings.Builder
	fmt.Fprintf(&b, "[::b]table %s %s[::-]\n\n", t.Family, esc(t.Name))
	fmt.Fprintf(&b, "chains:     %d\n", len(t.Chains))
	fmt.Fprintf(&b, "sets:       %d\n", len(t.Sets))
	fmt.Fprintf(&b, "flowtables: %d\n", len(t.FlowTables))
	for _, f := range t.FlowTables {
		fmt.Fprintf(&b, "  • %-20s hook=%s prio=%d devices=%s\n",
			esc(f.Name), f.Hook, f.Priority, esc(strings.Join(f.Devices, ",")))
	}
	b.WriteByte('\n')
	for _, c := range t.Chains {
		if c.IsBase {
			fmt.Fprintf(&b, "  • %-20s base   %s/%s prio=%d policy=%s\n",
				esc(c.Name), c.Type, c.Hook, c.Priority, c.Policy)
		} else {
			fmt.Fprintf(&b, "  • %-20s regular\n", esc(c.Name))
		}
	}
	e.info.SetText(b.String())
}

func (e *Explorer) setStatus(s string) {
	e.status.SetText(s)
}

// notify shows s until the next key press, where setStatus shows it only
// until the next refresh.
func (e *Explorer) notify(s string) {
	e.notice = s
	e.setStatus(s)
}

// --- small helpers ----------------------------------------------------------

func headerCell(s string) *tview.TableCell {
	return tview.NewTableCell(s).
		SetTextColor(theme.Accent).
		SetAttributes(tcell.AttrBold).
		SetSelectable(false).
		SetExpansion(1)
}

func dataCell(s string) *tview.TableCell {
	return tview.NewTableCell(s).SetExpansion(1)
}

func blankDash(s string) string {
	if s == "" {
		return "—"
	}
	return s
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n-1] + "…"
}

func humanCount(n uint64) string {
	switch {
	case n >= 1_000_000_000:
		return fmt.Sprintf("%.1fG", float64(n)/1e9)
	case n >= 1_000_000:
		return fmt.Sprintf("%.1fM", float64(n)/1e6)
	case n >= 1_000:
		return fmt.Sprintf("%.1fK", float64(n)/1e3)
	}
	return fmt.Sprintf("%d", n)
}

func humanBytes(n uint64) string {
	switch {
	case n >= 1<<30:
		return fmt.Sprintf("%.1fG", float64(n)/(1<<30))
	case n >= 1<<20:
		return fmt.Sprintf("%.1fM", float64(n)/(1<<20))
	case n >= 1<<10:
		return fmt.Sprintf("%.1fK", float64(n)/(1<<10))
	}
	return fmt.Sprintf("%dB", n)
}

func hostname() string {
	h, err := os.Hostname()
	if err != nil {
		return "?"
	}
	return h
}

// Refresh swaps in a freshly-fetched ruleset and rebuilds the tree.
// Phase 2 doesn't wire this yet, but having it here means the polling
// loop in Phase 2.1 will just call it.
func (e *Explorer) Refresh(rs *model.Ruleset) {
	e.rs = rs
	e.build()
}
