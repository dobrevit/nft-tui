package ui

import (
	"errors"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"maps"
	"math"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/gdamore/tcell/v2"
	"github.com/rivo/tview"

	"github.com/dobrevit/nft-tui/internal/model"
	"github.com/dobrevit/nft-tui/internal/nft"
)

func TestLookupTheme(t *testing.T) {
	cases := []struct {
		in       string
		wantName string
		wantOk   bool
	}{
		{"default", "default", true},
		{"DEFAULT", "default", true}, // case-insensitive
		{"high-contrast", "high-contrast", true},
		{"mono", "mono", true},
		{"", "default", true}, // empty: silent default
		{"chartreuse", "default", false},
	}
	for _, c := range cases {
		got, ok := LookupTheme(c.in)
		if got.Name != c.wantName || ok != c.wantOk {
			t.Errorf("LookupTheme(%q) = (%q, %v), want (%q, %v)",
				c.in, got.Name, ok, c.wantName, c.wantOk)
		}
	}
}

func TestAvailableThemesAllNamed(t *testing.T) {
	for _, th := range AvailableThemes() {
		if th.Name == "" {
			t.Errorf("theme has empty Name: %+v", th)
		}
	}
}

func TestThemeNamesContainsAll(t *testing.T) {
	got := ThemeNames()
	for _, th := range AvailableThemes() {
		if !contains(got, th.Name) {
			t.Errorf("ThemeNames() = %q missing %q", got, th.Name)
		}
	}
}

func contains(s, substr string) bool {
	for i := 0; i+len(substr) <= len(s); i++ {
		if s[i:i+len(substr)] == substr {
			return true
		}
	}
	return false
}

// scenes put something of every colour on every page.
var scenes = map[string]func(t *testing.T) *Explorer{
	"start": func(*testing.T) *Explorer {
		e, _ := testExplorer(false)
		return e
	},
	"rules": func(t *testing.T) *Explorer {
		e := stagedExplorer(t)
		e.unsaved, e.kernelDrift = true, true
		e.refreshHeader()
		e.refreshStatusBar(time.Now())
		return e
	},
	"rules in focus": func(t *testing.T) *Explorer {
		e := stagedExplorer(t)
		e.rules.Select(4, 0)
		e.app.SetFocus(e.rules)
		return e
	},
	"no rules": func(t *testing.T) *Explorer {
		e := rulesExplorer(t)
		e.notify("[bad]failed[-] [good]done[-]")
		e.showFilter()
		return e
	},
	"table": func(t *testing.T) *Explorer {
		e := rulesExplorer(t, "accept")
		e.showTable(e.rs.Tables[0])
		return e
	},
	"set": func(*testing.T) *Explorer {
		e := setExplorer(0)
		press(e, "d")
		return e
	},
	"elements": func(*testing.T) *Explorer {
		e := setExplorer(0)
		press(e, "a")
		return e
	},
	"search": func(t *testing.T) *Explorer {
		e := rulesExplorer(t, "accept")
		press(e, ":")
		e.searchInput.SetText("c")
		return e
	},
	"command": func(t *testing.T) *Explorer {
		e := rulesExplorer(t, "accept")
		press(e, ":")
		e.searchInput.SetText("w x")
		return e
	},
	"help": func(*testing.T) *Explorer {
		e, _ := testExplorer(true)
		press(e, "?")
		return e
	},
	"editor form": func(t *testing.T) *Explorer {
		e := rulesExplorer(t, "accept")
		press(e, "a")
		return e
	},
	"editor menu": func(t *testing.T) *Explorer {
		e := rulesExplorer(t, "accept")
		press(e, "a")
		draw(e)
		drop := e.editorForm.GetFormItem(4)
		e.app.SetFocus(drop)
		drop.InputHandler()(tcell.NewEventKey(tcell.KeyEnter, 0, tcell.ModNone), func(p tview.Primitive) { e.app.SetFocus(p) })
		return e
	},
	"editor text": func(t *testing.T) *Explorer {
		e := rulesExplorer(t, "tcp dport 22 accept")
		press(e, "e")
		return e
	},
	"new, kind": func(*testing.T) *Explorer {
		e, _ := testExplorer(true)
		show(e, e.nodeByTable[e.rs.Tables[0]])
		press(e, "n")
		return e
	},
	"new chain": func(*testing.T) *Explorer {
		e, _ := testExplorer(true)
		e.openObjectForm("Chain", e.rs.Tables[0])
		return e
	},
	"history": func(t *testing.T) *Explorer {
		e := historyExplorer(t)
		press(e, "H")
		return e
	},
	"no history": func(t *testing.T) *Explorer {
		e, _ := testExplorer(true)
		e.committer = &nft.Committer{AuditDir: t.TempDir()}
		press(e, "H")
		return e
	},
	"saved": savedExplorer,
	"save?": func(t *testing.T) *Explorer {
		e := savedExplorer(t)
		pageKey(e, tcell.KeyF2, 0)
		return e
	},
	"checks": func(t *testing.T) *Explorer {
		e := checksExplorer(t)
		press(e, "L")
		return e
	},
	"trace": func(t *testing.T) *Explorer {
		e := traceExplorer(t)
		e.showTrace(nil, errors.New("wrong"))
		return e
	},
	"diff": func(t *testing.T) *Explorer {
		e := stagedExplorer(t)
		press(e, "D")
		return e
	},
	"commit?": func(t *testing.T) *Explorer {
		e := stagedExplorer(t)
		press(e, "D")
		e.dryRun = dryRunPass
		e.commitStaged()
		return e
	},
	"monitor": func(t *testing.T) *Explorer {
		e := checksExplorer(t)
		press(e, "m")
		return e
	},
	"packets": func(t *testing.T) *Explorer {
		e := traceExplorer(t)
		e.addTraceEvents(traced(1, 0, "ours pre 4 continue a b", "t c 1 jump_d a b", "t d 0 end", "t c 0 accept"))
		e.addTraceEvents(traced(2, 0, "ours pre 4 continue c d", "t c 2 drop c d"))
		return e
	},
	"rollback failed": func(*testing.T) *Explorer {
		e, _ := testExplorer(true)
		e.deadman = &deadmanState{phase: dmError}
		e.showDeadman()
		return e
	},
	"restore?": func(*testing.T) *Explorer {
		e, _ := testExplorer(true)
		e.requestRestore("/tmp/x.nft")
		return e
	},
}

// stagedExplorer has a staged change of every kind.
func stagedExplorer(t *testing.T) *Explorer {
	t.Helper()
	e := rulesExplorer(t, "tcp dport 1 accept", "drop", "return", model.OffMark+" accept", "tcp dport 5 accept")
	e.rules.Select(1, 0)
	press(e, "d")
	e.rules.Select(2, 0)
	press(e, "C")
	e.rules.Select(3, 0)
	press(e, "J")
	return e
}

// contrast is that of WCAG 2, from 1 to 21.
func contrast(a, b tcell.Color) float64 {
	luminance := func(c tcell.Color) float64 {
		sum := 0.0
		r, g, b := c.RGB()
		for _, part := range []struct {
			value  int32
			weight float64
		}{{r, 0.2126}, {g, 0.7152}, {b, 0.0722}} {
			v := float64(part.value) / 255
			if v <= 0.04045 {
				v /= 12.92
			} else {
				v = math.Pow((v+0.055)/1.055, 2.4)
			}
			sum += v * part.weight
		}
		return sum
	}
	la, lb := luminance(a), luminance(b)
	return (max(la, lb) + 0.05) / (min(la, lb) + 0.05)
}

// Every page uses the colours of the theme only, and all of it is readable.
func TestThemesOnEveryPage(t *testing.T) {
	t.Cleanup(themeDefault().Apply)
	seen := map[string]bool{}
	for _, th := range AvailableThemes() {
		th.Apply()
		least := map[string]float64{"high-contrast": 7}[th.Name]
		if least == 0 {
			least = 4 // most terminals show the 16 basic colours lighter than that
		}
		if th.Menu == th.Foreground || th.Panel == th.Background {
			t.Errorf("%s: can't tell the selected option, or where an input field is", th.Name)
		}
		known := map[tcell.Color]string{
			th.Background: "background", th.Foreground: "foreground", th.Border: "border", th.Title: "title",
			th.Panel: "panel", th.Menu: "menu", th.Header: "header",
		}
		for name, c := range th.tags() {
			known[c] = name
		}
		for c, name := range known {
			if r, g, b := c.RGB(); th.Name == "mono" && (r != g || g != b) {
				t.Errorf("mono: %s isn't a shade of gray", name)
			}
		}
		for _, name := range slices.Sorted(maps.Keys(scenes)) {
			e := scenes[name](t)
			if page, _ := e.pages.GetFrontPage(); page != "main" {
				seen[page] = true
			}
			screen := tcell.NewSimulationScreen("")
			if err := screen.Init(); err != nil {
				t.Fatal(err)
			}
			const width, height = 100, 40
			screen.SetSize(width, height)
			e.root.SetRect(0, 0, width, height)
			e.root.Draw(screen)
			screen.Show()
			problems := map[string]string{}
			contents, _, _ := screen.GetContents()
			for _, cell := range contents {
				fg, bg, attrs := cell.Style.Decompose()
				if attrs&tcell.AttrReverse != 0 {
					fg, bg = bg, fg
				}
				if known[bg] == "" {
					problems[fmt.Sprintf("background %v isn't in the theme", bg)] += string(cell.Runes)
				}
				if r := cell.Runes[0]; r == ' ' {
					continue
				} else if known[fg] == "" {
					problems[fmt.Sprintf("colour %v isn't in the theme", fg)] += string(r)
				} else if c := contrast(fg, bg); c < least {
					problems[fmt.Sprintf("%s on %s has a contrast of only %.1f", known[fg], known[bg], c)] += string(r)
				}
			}
			screen.Fini()
			for problem, text := range problems {
				t.Errorf("%s, %s: %s: %.60q", th.Name, name, problem, text)
			}
		}
	}
	e, _ := testExplorer(true)
	for _, page := range e.pages.GetPageNames(false) {
		if page != "main" && !seen[page] {
			t.Errorf("no scene shows page %s", page)
		}
	}
}

// tview shows a tag with an unknown name in the terminal's own colour, and
// one with a fixed colour ignores the theme.
func TestOnlyThemeColours(t *testing.T) {
	files, err := filepath.Glob("*.go")
	if err != nil || len(files) == 0 {
		t.Fatal(files, err)
	}
	tag := regexp.MustCompile(`\[([a-z]{2,}|#[0-9a-f]+)(:[^\]]*)?\]`)
	tags, found := theme.tags(), 0
	for _, file := range files {
		if strings.HasSuffix(file, "_test.go") || file == "theme.go" {
			continue
		}
		fset := token.NewFileSet()
		f, err := parser.ParseFile(fset, file, nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		ast.Inspect(f, func(n ast.Node) bool {
			switch n := n.(type) {
			case *ast.BasicLit:
				if n.Kind != token.STRING {
					break
				}
				text, _ := strconv.Unquote(n.Value)
				for _, m := range tag.FindAllStringSubmatch(text, -1) {
					found++
					if _, ok := tags[m[1]]; !ok {
						t.Errorf("%s: %s isn't a colour of the theme", fset.Position(n.Pos()), m[0])
					}
				}
			case *ast.SelectorExpr:
				if x, ok := n.X.(*ast.Ident); ok && x.Name == "tcell" &&
					n.Sel.Name != "Color" && strings.Contains(n.Sel.Name, "Color") {
					t.Errorf("%s: tcell.%s: use a colour of the theme", fset.Position(n.Pos()), n.Sel.Name)
				}
			}
			return true
		})
	}
	if found < 100 {
		t.Errorf("found only %d tags", found)
	}
}
