package ui

import (
	"fmt"
	"maps"
	"strings"

	"github.com/gdamore/tcell/v2"
	"github.com/rivo/tview"
)

// Theme is a named set of colours. All text on the screen uses them, by what
// it means: in Go code as theme.Bad, and in text for tview as [bad]. See
// tags for the names.
type Theme struct {
	Name string

	Background tcell.Color
	Foreground tcell.Color
	Border     tcell.Color
	Title      tcell.Color
	Panel      tcell.Color // background of dialogs, buttons and input fields
	Menu       tcell.Color // background of drop-down lists, with text in Background

	Accent  tcell.Color // keys to press, headings
	Good    tcell.Color // success, what is added or accepted
	Bad     tcell.Color // errors, danger, what is deleted or dropped
	Warning tcell.Color // what needs attention, or is changed
	Muted   tcell.Color // placeholders, secondary information
	Header  tcell.Color // tables in the tree
}

// theme is the one in use. Read it only when building or filling a widget.
var theme *Theme

func init() { themeDefault().Apply() }

// tags returns the names of colours to use in text, such as [bad]…[-].
func (t *Theme) tags() map[string]tcell.Color {
	return map[string]tcell.Color{
		"accent": t.Accent, "good": t.Good, "bad": t.Bad, "warn": t.Warning, "muted": t.Muted,
	}
}

// AvailableThemes returns every theme by name. The first entry is the
// default. Used by --theme flag validation and by the help overlay.
func AvailableThemes() []*Theme {
	return []*Theme{themeDefault(), themeHighContrast(), themeMono()}
}

// LookupTheme returns the theme with the given name, or the default
// theme if name is empty / not recognised. The bool reports whether a
// match was found, so the caller can warn on an unknown name.
func LookupTheme(name string) (*Theme, bool) {
	for _, t := range AvailableThemes() {
		if strings.EqualFold(t.Name, name) {
			return t, true
		}
	}
	return AvailableThemes()[0], name == ""
}

// Apply makes t the theme in use. Call it before building any widget, as they
// copy the colours, and before drawing starts.
func (t *Theme) Apply() {
	theme = t
	// tview looks up the names in tags here. The names are ours only, so
	// this changes no colour that anything else uses.
	maps.Copy(tcell.ColorNames, t.tags())
	tview.Styles = tview.Theme{
		PrimitiveBackgroundColor:    t.Background,
		ContrastBackgroundColor:     t.Panel,
		MoreContrastBackgroundColor: t.Menu,
		BorderColor:                 t.Border,
		TitleColor:                  t.Title,
		GraphicsColor:               t.Border,
		PrimaryTextColor:            t.Foreground,
		SecondaryTextColor:          t.Muted,
		TertiaryTextColor:           t.Muted,
		InverseTextColor:            t.Background,
		ContrastSecondaryTextColor:  t.Accent,
	}
}

func themeDefault() *Theme {
	return &Theme{
		Name:       "default",
		Background: tcell.ColorBlack,
		Foreground: tcell.ColorWhite,
		Border:     tcell.ColorDarkGray,
		Panel:      tcell.ColorNavy,
		Menu:       tcell.ColorDarkGray,
		Title:      tcell.ColorYellow,
		Accent:     tcell.ColorYellow,
		Good:       tcell.ColorGreen,
		Bad:        tcell.ColorRed,
		Warning:    tcell.ColorYellow,
		Muted:      tcell.ColorGray,
		Header:     tcell.ColorAqua,
	}
}

func themeHighContrast() *Theme {
	return &Theme{
		Name:       "high-contrast",
		Background: tcell.ColorBlack,
		Foreground: tcell.ColorWhite,
		Border:     tcell.ColorWhite,
		Panel:      tcell.ColorNavy,
		Menu:       tcell.NewRGBColor(0x00, 0xff, 0xff),
		Title:      tcell.NewRGBColor(0xff, 0xff, 0x00), // pure yellow
		Accent:     tcell.NewRGBColor(0xff, 0xff, 0x00),
		Good:       tcell.NewRGBColor(0x00, 0xff, 0x00),
		Bad:        tcell.NewRGBColor(0xff, 0x60, 0x60),
		Warning:    tcell.NewRGBColor(0xff, 0xa5, 0x00), // orange
		Muted:      tcell.ColorSilver,
		Header:     tcell.NewRGBColor(0x00, 0xff, 0xff),
	}
}

func themeMono() *Theme {
	return &Theme{
		Name:       "mono",
		Background: tcell.ColorBlack,
		Foreground: tcell.ColorWhite,
		Border:     tcell.ColorDarkGray,
		Panel:      tcell.NewRGBColor(0x44, 0x44, 0x44),
		Menu:       tcell.ColorDarkGray,
		Title:      tcell.ColorWhite,
		Accent:     tcell.ColorWhite,
		Good:       tcell.ColorWhite,
		Bad:        tcell.ColorWhite,
		Warning:    tcell.ColorWhite,
		Muted:      tcell.ColorDarkGray,
		Header:     tcell.ColorWhite,
	}
}

// ThemeNames returns the comma-separated list of theme names. Used by
// the --theme flag help text.
func ThemeNames() string {
	names := make([]string, 0, len(AvailableThemes()))
	for _, t := range AvailableThemes() {
		names = append(names, t.Name)
	}
	return strings.Join(names, ", ")
}

// ThemeError formats a useful error when an unknown theme name is
// supplied on the command line.
func ThemeError(name string) error {
	return fmt.Errorf("unknown theme %q — choose one of: %s",
		name, ThemeNames())
}
