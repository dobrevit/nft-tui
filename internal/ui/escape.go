package ui

import (
	"strings"

	"github.com/rivo/tview"

	"github.com/dobrevit/nft-tui/internal/model"
)

// esc prepares text we didn't write — rule comments, object names, nft
// errors, file paths — for a widget that interprets `[color]` tags.
// Unescaped, a rule commented `[black:black]` could hide itself or its
// neighbours from the person reviewing the firewall.
func esc(s string) string { return tview.Escape(model.Printable(s)) }

// escLines is esc for multi-line text; line breaks survive.
func escLines(s string) string {
	lines := strings.Split(s, "\n")
	for i := range lines {
		lines[i] = model.Printable(strings.ReplaceAll(lines[i], "\t", "    "))
	}
	return tview.Escape(strings.Join(lines, "\n"))
}
