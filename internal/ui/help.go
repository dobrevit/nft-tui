package ui

import (
	"github.com/gdamore/tcell/v2"
	"github.com/rivo/tview"
)

// helpText is the content of the `?` overlay. Kept in sync with
// docs/04-keybindings.md by hand for Phase 2; Phase 3 may auto-generate.
const helpText = `[::b]nft-tui — keybindings[::-]

  [accent]Navigation[-]
    j / ↓     down                Tab       cycle pane focus
    k / ↑     up                  g / G     top / bottom
    h / ←     collapse / left     Enter     open node / toggle
    l / →     expand  / right

  [accent]Filter, search & commands[-]
    /                filter the current rule list
    :                global search OR command line:
       :w <path>        snapshot the live ruleset to <path>
       :r <path>        restore from a snapshot (with dead-man's switch)
       Up / Down        recall previous / next entry from : history
       Tab              complete path for :w / :r
    Esc              cancel filter / close search

  [accent]Yank & reload[-]
    y         yank the selected rule's nft syntax (OSC 52)
    R         full reload (after kernel drift)
    m         live monitor (top-N by pps/bps/Δpkts)
    c         cycle rule-list columns (default/minimal/debug/wide)
    s / S     cycle / reverse rule-list sort (natural → pps → bps)

  [accent]Edit (requires --write)[-]
    a         add a rule to the current chain (append)
    o / O     insert after / before the selected rule
    e         edit (replace) the selected rule
    d         stage a delete of the selected rule
    J / K     move the selected rule down / up
    t         disable the selected rule / enable it again
    C         add / remove the selected rule's counter
    y, p      copy a rule, put the copy after the selected rule
              with a set or map selected, a / e / d / y act on its
              elements; a takes a pasted list
    n         create a table, chain, set or map
    X / F     delete / flush the selected table, chain, set or map
    P         switch a base chain's policy (accept / drop)
    D         open the staged-changes / diff page

    Z         undo the last commit (stages the opposite changes)
    H         history of commits; Enter there undoes one
    W         compare with the saved ruleset (/etc/nftables.conf), save

  [accent]Ruleset checks[-]
    L         rules that never run, redundant and repeated ones, unused
              chains and sets, and rules without hits; Enter goes there

  [accent]Packet tracing[-]
    T         pick packets with a filter such as "tcp dport 22", and see
              which rules they meet and what becomes of them; Enter
              there goes to the rule

  [accent]Diff page[-]
    F3        dry-run via nft -c -f
    F2        commit via nft -f (after F3 passes); then Y within
              60 seconds to keep it, or it is rolled back
    u / U     unstage last / unstage all

  [accent]Modes[-]
    q         quit
    ?         this help overlay (toggle)

  [accent]Mouse[-]
    click           select tree node, rule row, list item, modal button
    wheel           scroll tree / rule list / sparkline pane
    drag (table)    select range (Δ-pkts column on monitor)

                    Press ? or Esc to close
`

// buildHelpPage wraps a TextView in a centred Flex for the `?` overlay.
func (e *Explorer) buildHelpPage() tview.Primitive {
	view := tview.NewTextView().
		SetDynamicColors(true).
		SetText(helpText)
	view.SetBorder(true).
		SetTitle(" Help ").
		SetTitleAlign(tview.AlignLeft)
	view.SetInputCapture(func(ev *tcell.EventKey) *tcell.EventKey {
		if ev.Rune() == '?' || ev.Key() == tcell.KeyEscape {
			e.pages.HidePage("help")
			e.app.SetFocus(e.tree)
			return nil
		}
		return ev
	})
	// Scroll arrows on the border so the operator sees the help is
	// taller than the visible window — on small terminals the bottom
	// rows are clipped without any indication.
	attachTextViewScrollHints(view)
	return tview.NewFlex().SetDirection(tview.FlexColumn).
		AddItem(nil, 0, 1, false).
		AddItem(
			tview.NewFlex().SetDirection(tview.FlexRow).
				AddItem(nil, 0, 1, false).
				AddItem(view, 24, 0, true).
				AddItem(nil, 0, 1, false),
			0, 2, true,
		).
		AddItem(nil, 0, 1, false)
}
