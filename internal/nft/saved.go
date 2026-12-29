package nft

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"syscall"
	"time"

	"github.com/dobrevit/nft-tui/internal/model"
)

// The saved ruleset is the file that is loaded at boot. To compare it with
// the live ruleset, whatever is in it, nft loads it in a namespace of its
// own and lists it. Both listings are then stripped of what isn't
// configuration: counts, and elements that expire.

// TableText is a table as nft lists it, without state.
type TableText struct {
	Family model.Family
	Name   string
	// Text is `table inet t { … }`, with one element per line.
	Text string
	// Temporary is how many elements are left out because they expire.
	Temporary int
	// ManagedBy is another program that looks after the table, as far as
	// we can tell.
	ManagedBy string
	// Problem is why the table can't be saved, if so.
	Problem string
}

// Ref is the table's family and name.
func (t *TableText) Ref() string { return string(t.Family) + " " + t.Name }

// Saved is the content of the file.
type Saved struct {
	Path   string // with symlinks resolved
	Exists bool
	Tables []TableText
	// Broken is why nft can't load the file, if so. There are no Tables then.
	Broken string
	// Flushes tells if loading it removes tables it doesn't mention.
	Flushes bool
	// Loses is what is in the file that nft doesn't list, and that is gone
	// when the file is written again: comments, variables, …
	Loses []string
	// LeftOut are the tables that the operator chose not to save.
	LeftOut []string

	raw  []byte
	info fs.FileInfo
}

// ErrSavedChanged means that someone else changed the file.
var ErrSavedChanged = errors.New("the file was changed in the meantime")

// savePaths are where distributions load the ruleset from at boot.
var savePaths = []string{"/etc/nftables.conf", "/etc/sysconfig/nftables.conf", "/etc/nftables.nft"}

// DefaultSavePath returns the file that is loaded at boot here.
func DefaultSavePath() string {
	for _, path := range savePaths {
		if _, err := os.Stat(path); err == nil {
			return path
		}
	}
	return savePaths[0]
}

const (
	savedMark   = "# Saved by nft-tui"
	leftOutMark = "# nft-tui leaves out: "
)

var (
	tableStart  = regexp.MustCompile(`^table (\w+) (\S+) \{(?: # progname (.*))?$`)
	managedMark = regexp.MustCompile(`(?m)^# Warning: table (\w+ \S+) is managed by (\S+), do not touch!$`)
	// Tables that other programs create when they start.
	managedNames = map[string]string{
		"firewalld": "firewalld", "libvirt_network": "libvirt", "docker-bridges": "Docker", "f2b-table": "fail2ban",
	}

	countState = regexp.MustCompile(`\bcounter packets \d+ bytes \d+`)
	quotaState = regexp.MustCompile(`(\b(?:over|until) \d+ \w+) used \d+ \w+`)
	lastState  = regexp.MustCompile(`\blast used \w+`)
	countLine  = regexp.MustCompile(`^\t*packets \d+ bytes \d+$`)
	expiring   = regexp.MustCompile(` expires \d`)
)

// TableOwner names the program that usually creates a table with this name,
// or returns "".
func TableOwner(name string) string { return managedNames[name] }

// outsideQuotes applies f to the parts of line that aren't quoted.
func outsideQuotes(line string, f func(string) string) string {
	parts := strings.Split(line, `"`)
	for i := 0; i < len(parts); i += 2 {
		parts[i] = f(parts[i])
	}
	return strings.Join(parts, `"`)
}

// DropState removes what traffic changes from a line of nft syntax, such as
// the numbers of counters.
func DropState(line string) string {
	return outsideQuotes(line, func(s string) string {
		s = countState.ReplaceAllString(s, "counter")
		s = quotaState.ReplaceAllString(s, "$1")
		return lastState.ReplaceAllString(s, "last")
	})
}

// splitTables splits a listing of the ruleset and removes the state.
// warnings is what nft prints on stderr with it.
func splitTables(listing, warnings string) ([]TableText, error) {
	var (
		out     []TableText
		current []string
		managed = map[string]string{}
	)
	for _, m := range managedMark.FindAllStringSubmatch(warnings, -1) {
		managed[m[1]] = m[2]
	}
	for _, line := range strings.Split(strings.TrimRight(listing, "\n"), "\n") {
		if current == nil {
			m := tableStart.FindStringSubmatch(line)
			if m == nil {
				if line == "" {
					continue
				}
				return nil, fmt.Errorf("unexpected line in nft's listing: %s", model.Printable(line))
			}
			t := TableText{Family: model.Family(m[1]), Name: m[2], ManagedBy: m[3]} // the owner, if there is one
			if t.ManagedBy == "" {
				t.ManagedBy = managed[t.Ref()]
			}
			if t.ManagedBy == "" {
				t.ManagedBy = managedNames[t.Name]
			}
			out = append(out, t)
			line, _, _ = strings.Cut(line, " # progname ")
			current = []string{line}
			continue
		}
		current = append(current, line)
		if line == "}" {
			out[len(out)-1].setText(current)
			current = nil
		}
	}
	if current != nil {
		return nil, errors.New("nft's listing ends within a table")
	}
	return out, nil
}

func (t *TableText) setText(lines []string) {
	var out []string
	for i := 0; i < len(lines); i++ {
		line := lines[i]
		if strings.TrimSpace(line) == "flags owner" || strings.HasPrefix(line, "\tflags owner,") {
			t.Problem = "it only exists while the program that owns it runs"
		}
		if before, first, ok := strings.Cut(line, "elements = { "); ok && strings.TrimSpace(before) == "" {
			block := first
			for !strings.HasSuffix(quoted.ReplaceAllString(block, ""), " }") && i+1 < len(lines) {
				i++
				block += " " + strings.TrimSpace(lines[i])
			}
			var elements []string
			for _, el := range splitElements(strings.TrimSuffix(block, " }")) {
				if expiring.MatchString(quoted.ReplaceAllString(el, "")) {
					t.Temporary++
				} else {
					elements = append(elements, DropState(el))
				}
			}
			if len(elements) > 0 {
				out = append(out, before+"elements = { "+strings.Join(elements, ",\n\t\t\t     ")+" }")
			}
			continue
		}
		if !countLine.MatchString(line) {
			out = append(out, DropState(line))
		}
	}
	text, err := declaration(strings.Join(out, "\n"), "table")
	if err != nil && t.Problem == "" {
		t.Problem = strings.TrimPrefix(err.Error(), ErrNoUndo.Error()+": ")
	}
	if err != nil {
		text = strings.Join(out, "\n")
	}
	t.Text = text
}

// splitElements splits at the commas that aren't in quotes.
func splitElements(s string) []string {
	var out []string
	start, inQuotes := 0, false
	for i := 0; i < len(s); i++ {
		switch {
		case s[i] == '"':
			inQuotes = !inQuotes
		case s[i] == ',' && !inQuotes:
			out = append(out, strings.TrimSpace(s[start:i]))
			start = i + 1
		}
	}
	if rest := strings.TrimSpace(s[start:]); rest != "" {
		out = append(out, rest)
	}
	return out
}

// listTexts returns the tables in the current namespace.
func (c *Committer) listTexts(ctx context.Context) ([]TableText, error) {
	var out, warnings bytes.Buffer
	cmd := exec.CommandContext(ctx, c.bin(), "list", "ruleset")
	cmd.Stdout, cmd.Stderr = &out, &warnings
	if err := cmd.Run(); err != nil {
		return nil, fmt.Errorf("%s list ruleset: %w\n%s", c.bin(), err, strings.TrimSpace(warnings.String()))
	}
	return splitTables(out.String(), warnings.String())
}

// LiveTables returns the live ruleset, in a form to compare with a Saved.
func (c *Committer) LiveTables(ctx context.Context) ([]TableText, error) {
	return c.listTexts(ctx)
}

// CompareLive compares s with the live ruleset. Tables that would change the
// file but can't be saved have their Problem set.
func (c *Committer) CompareLive(ctx context.Context, s *Saved) ([]SaveRow, error) {
	live, err := c.LiveTables(ctx)
	if err != nil {
		return nil, err
	}
	var check []TableText
	for _, r := range s.Compare(live) {
		if r.Live != nil && !r.Same() {
			check = append(check, *r.Live)
		}
	}
	if len(check) == 0 {
		return s.Compare(live), nil
	}
	if err := c.CheckTables(ctx, check); err != nil {
		return nil, err
	}
	for i := range live {
		for j := range check {
			if live[i].Ref() == check[j].Ref() {
				live[i].Problem = check[j].Problem
			}
		}
	}
	return s.Compare(live), nil
}

// CheckTables sets the Problem of every table that nft doesn't read back as
// what it is, which happens with rules made by iptables-nft.
func (c *Committer) CheckTables(ctx context.Context, tables []TableText) error {
	live, err := readRuleset()
	if err != nil {
		return err
	}
	for i := range tables {
		t := &tables[i]
		if t.Problem != "" {
			continue
		}
		err := c.tryLoad(ctx, nil, []byte(t.Text+"\n"), "", func() error {
			back, err := c.listTexts(ctx)
			if err != nil {
				return err
			}
			if len(back) != 1 || !back[0].Same(t) {
				return errors.New("nft reads its own listing of it differently")
			}
			// Names and comments can make a listing look like something
			// else. The kernel knows better.
			rs, err := readRuleset()
			if err != nil {
				return err
			}
			if ref := (tableRef{t.Family, t.Name}); shape(findTable(rs, ref)) != shape(findTable(live, ref)) {
				return errors.New("nft doesn't list all of it, or it is changing")
			}
			return nil
		})
		if errors.Is(err, ErrNoSandbox) || ctx.Err() != nil {
			return err
		}
		if err != nil {
			t.Problem = nftSays(err)
		}
	}
	return nil
}

// nftSays returns nft's first message in err, or all of it if there is none.
func nftSays(err error) string {
	_, said, ok := strings.Cut(err.Error(), "Error: ")
	if !ok {
		return err.Error()
	}
	said, _, _ = strings.Cut(said, "\n")
	return said
}

// shape says what there is in a table: how many rules in which chain, and
// the names of sets.
func shape(t *model.Table) string {
	if t == nil {
		return ""
	}
	var out []string
	for _, c := range t.Chains {
		if !strings.HasPrefix(c.Name, "__") { // part of a rule
			out = append(out, fmt.Sprintf("chain %q %d", c.Name, len(c.Rules)))
		}
	}
	for _, s := range t.Sets {
		if !s.Anonymous {
			out = append(out, fmt.Sprintf("set %q %v", s.Name, s.IsMap))
		}
	}
	slices.Sort(out)
	return strings.Join(out, "\n")
}

// ReadSaved reads the file at path and finds out what loading it gives. That
// there is no such file is not an error.
func (c *Committer) ReadSaved(ctx context.Context, path string) (*Saved, error) {
	if target, err := filepath.EvalSymlinks(path); err == nil {
		path = target
	}
	s := &Saved{Path: path}
	raw, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return s, nil
	}
	if err != nil {
		return nil, err
	}
	if s.info, err = os.Stat(path); err != nil {
		return nil, err
	}
	s.Exists, s.raw = true, raw
	s.readComments()

	const probe = "nft_tui_probe"
	err = c.tryLoad(ctx, []byte("table inet "+probe+"\n"), nil, path, func() error {
		tables, err := c.listTexts(ctx)
		if err != nil {
			return err
		}
		s.Flushes = true
		for i := range tables {
			if tables[i].Name == probe {
				s.Flushes = false
				continue
			}
			s.Tables = append(s.Tables, tables[i])
		}
		return nil
	})
	if errors.Is(err, ErrNoSandbox) || ctx.Err() != nil {
		return nil, err
	}
	if err != nil {
		s.Broken = nftSays(err)
	}
	temporary := 0
	for i := range s.Tables {
		temporary += s.Tables[i].Temporary
	}
	s.loses(temporary, "element that expires", "elements that expire")
	return s, nil
}

func (s *Saved) loses(n int, one, many string) {
	switch {
	case n == 1:
		s.Loses = append(s.Loses, "1 "+one)
	case n > 1:
		s.Loses = append(s.Loses, fmt.Sprintf("%d %s", n, many))
	}
}

// readComments finds what is in the file besides the ruleset.
func (s *Saved) readComments() {
	var comments, defines, includes int
	ours := false
	for i, line := range strings.Split(string(s.raw), "\n") {
		line = strings.TrimSpace(line)
		if ref, ok := strings.CutPrefix(line, leftOutMark); ok {
			s.LeftOut = append(s.LeftOut, ref)
			continue
		}
		if strings.HasPrefix(line, savedMark) {
			ours = true // up to the first line that isn't a comment
		}
		code, _, comment := strings.Cut(quoted.ReplaceAllString(line, `""`), "#")
		if code != "" {
			ours = false
		}
		if comment && !ours && (i > 0 || !strings.HasPrefix(line, "#!")) && strings.Trim(line, "# ") != "" {
			comments++
		}
		switch word, _, _ := strings.Cut(code, " "); word {
		case "define", "redefine":
			defines++
		case "include":
			includes++
		}
	}
	s.loses(comments, "comment", "comments")
	s.loses(defines, "variable", "variables")
	s.loses(includes, "include, replaced by its content", "includes, replaced by their content")
}

// --- comparing ---------------------------------------------------------------

// SaveChoice is what to put in the file for a table.
type SaveChoice int

const (
	// SaveLive puts the table there as it is now.
	SaveLive SaveChoice = iota
	// SaveKeep leaves it as it is in the file.
	SaveKeep
	// SaveNot has it not in the file.
	SaveNot
)

// SaveRow is a table that is live, in the file, or both.
type SaveRow struct {
	Live, File *TableText // nil if it isn't there
	Choice     SaveChoice
}

// Table returns the live table, or the one in the file if there is none.
func (r *SaveRow) Table() *TableText {
	if r.Live != nil {
		return r.Live
	}
	return r.File
}

// Same reports whether the table is in the file just as it is now.
func (r *SaveRow) Same() bool { return r.Live != nil && r.File != nil && r.Live.Same(r.File) }

// Choices returns what is possible for the table.
func (r *SaveRow) Choices() []SaveChoice {
	var out []SaveChoice
	if r.Live != nil && r.Live.Problem == "" {
		out = append(out, SaveLive)
	}
	if r.File != nil && r.File.Problem == "" && !r.Same() {
		out = append(out, SaveKeep)
	}
	return append(out, SaveNot)
}

// Result returns the table to write, or nil.
func (r *SaveRow) Result() *TableText {
	switch r.Choice {
	case SaveLive:
		return r.Live
	case SaveKeep:
		return r.File
	}
	return nil
}

// Changes reports whether Choice makes a difference to the file.
func (r *SaveRow) Changes() bool {
	to := r.Result()
	if to == nil || r.File == nil {
		return to != r.File
	}
	return !to.Same(r.File)
}

// Compare pairs the tables in the file with the live ones, and chooses what
// brings the file up to date: everything live, except for tables of
// other programs and those left out before.
func (s *Saved) Compare(live []TableText) []SaveRow {
	out := make([]SaveRow, 0, len(live))
	find := func(tables []TableText, ref string) *TableText {
		for i := range tables {
			if tables[i].Ref() == ref {
				return &tables[i]
			}
		}
		return nil
	}
	for i := range live {
		r := SaveRow{Live: &live[i], File: find(s.Tables, live[i].Ref())}
		switch {
		case r.File == nil && (r.Live.ManagedBy != "" || slices.Contains(s.LeftOut, r.Live.Ref())):
			r.Choice = SaveNot
		default:
			r.Choice = r.Choices()[0]
		}
		out = append(out, r)
	}
	for i := range s.Tables {
		if find(live, s.Tables[i].Ref()) == nil {
			out = append(out, SaveRow{File: &s.Tables[i], Choice: SaveNot})
		}
	}
	return out
}

// Differs reports whether something in rows is not saved as it is now.
func Differs(rows []SaveRow) bool {
	return slices.ContainsFunc(rows, func(r SaveRow) bool { return r.Changes() })
}

// blocks splits a table into what is directly in it, in the first block, and
// its chains, sets and so on. Their order means nothing: it is the one
// they were created in.
func (t *TableText) blocks() (names []string, text map[string][]string) {
	text = map[string][]string{}
	name := ""
	names = []string{name}
	lines := strings.Split(t.Text, "\n")
	for _, line := range lines[min(1, len(lines)):] {
		if line == "" || line == "}" {
			continue
		}
		if head, ok := strings.CutSuffix(line, " {"); ok && strings.HasPrefix(line, "\t") && !strings.HasPrefix(line, "\t\t") {
			name = strings.TrimSpace(head)
			names = append(names, name)
		}
		text[name] = append(text[name], line)
		if line == "\t}" {
			name = ""
		}
	}
	return names, text
}

// Same reports whether both say the same.
func (t *TableText) Same(o *TableText) bool {
	if t.Text == o.Text {
		return true
	}
	_, a := t.blocks()
	_, b := o.blocks()
	if len(a) != len(b) {
		return false
	}
	for name := range a {
		if !slices.Equal(a[name], b[name]) {
			return false
		}
	}
	return true
}

// DiffLine is a line of a diff. Op is ' ', '-', '+', or '@' between parts
// that aren't next to each other.
type DiffLine struct {
	Op   byte
	Text string
}

// DiffTables returns what changes from one text of a table to another,
// either of which may be nil.
func DiffTables(from, to *TableText) []DiffLine {
	var a, b map[string][]string
	var names, more []string
	if from != nil {
		names, a = from.blocks()
	}
	if to != nil {
		more, b = to.blocks()
	}
	var out []DiffLine
	switch {
	case from == nil && to != nil:
		out = append(out, DiffLine{'+', "table " + to.Ref()})
	case from != nil && to == nil:
		out = append(out, DiffLine{'-', "table " + from.Ref()})
	}
	for _, name := range slices.Concat(names, slices.DeleteFunc(more, func(n string) bool { return slices.Contains(names, n) })) {
		if slices.Equal(a[name], b[name]) {
			continue
		}
		if len(out) > 0 {
			out = append(out, DiffLine{Op: '@'})
		}
		out = append(out, withContext(diffLines(a[name], b[name]))...)
	}
	return out
}

// diffLines is a plain longest-common-subsequence diff, unless that takes
// too long: then everything between the first and last change is replaced.
func diffLines(a, b []string) []DiffLine {
	var out, tail []DiffLine
	for len(a) > 0 && len(b) > 0 && a[0] == b[0] {
		out = append(out, DiffLine{' ', a[0]})
		a, b = a[1:], b[1:]
	}
	for len(a) > 0 && len(b) > 0 && a[len(a)-1] == b[len(b)-1] {
		tail = append(tail, DiffLine{' ', a[len(a)-1]})
		a, b = a[:len(a)-1], b[:len(b)-1]
	}
	slices.Reverse(tail)

	const limit = 4 << 20
	if len(a)*len(b) <= limit {
		// common[i][j] is the length for a[i:] and b[j:].
		common := make([][]int32, len(a)+1)
		for i := range common {
			common[i] = make([]int32, len(b)+1)
		}
		for i := len(a) - 1; i >= 0; i-- {
			for j := len(b) - 1; j >= 0; j-- {
				if a[i] == b[j] {
					common[i][j] = common[i+1][j+1] + 1
				} else {
					common[i][j] = max(common[i+1][j], common[i][j+1])
				}
			}
		}
		i, j := 0, 0
		for i < len(a) && j < len(b) {
			switch {
			case a[i] == b[j]:
				out = append(out, DiffLine{' ', a[i]})
				i++
				j++
			case common[i+1][j] >= common[i][j+1]:
				out = append(out, DiffLine{'-', a[i]})
				i++
			default:
				out = append(out, DiffLine{'+', b[j]})
				j++
			}
		}
		a, b = a[i:], b[j:]
	}
	for _, line := range a {
		out = append(out, DiffLine{'-', line})
	}
	for _, line := range b {
		out = append(out, DiffLine{'+', line})
	}
	return append(out, tail...)
}

// withContext drops unchanged lines, except for the first, which says what
// this is about, and some around each change.
func withContext(lines []DiffLine) []DiffLine {
	const around = 2
	keep := make([]bool, len(lines))
	for i := range lines {
		if lines[i].Op != ' ' {
			for j := max(0, i-around); j <= min(len(lines)-1, i+around); j++ {
				keep[j] = true
			}
		}
	}
	if len(keep) > 0 {
		keep[0] = true
	}
	var out []DiffLine
	for i := range lines {
		switch {
		case keep[i]:
			out = append(out, lines[i])
		case i > 0 && keep[i-1] && slices.Contains(keep[i:], true):
			out = append(out, DiffLine{Op: '@'})
		}
	}
	return out
}

// --- writing -----------------------------------------------------------------

// script returns the new content of the file.
func (s *Saved) script(rows []SaveRow, at time.Time) string {
	var b strings.Builder
	first, _, _ := strings.Cut(string(s.raw), "\n")
	if !strings.HasPrefix(first, "#!") {
		first = "#!/usr/sbin/nft -f"
	}
	fmt.Fprintf(&b, "%s\n%s on %s.\n", first, savedMark, at.Format(time.RFC3339))
	b.WriteString("# You can edit this file. nft-tui shows the difference to the live ruleset, and\n" +
		"# replaces it when you save again; comments and variables are lost then.\n")
	for i := range rows {
		// Not the tables of other programs: those come and go.
		if t := rows[i].Live; t != nil && t.ManagedBy == "" && rows[i].Result() == nil && model.ValidIdent(t.Name) {
			b.WriteString(leftOutMark + t.Ref() + "\n")
		}
	}
	if s.Flushes {
		b.WriteString("\nflush ruleset\n")
	}
	for i := range rows {
		t := rows[i].Result()
		if t == nil {
			continue
		}
		b.WriteByte('\n')
		if !s.Flushes {
			// Replace just this table. The first line is for when there is none.
			fmt.Fprintf(&b, "table %[1]s\ndelete table %[1]s\n", t.Ref())
		}
		b.WriteString(t.Text + "\n")
	}
	return b.String()
}

// Save writes what rows say to the file, once nft has shown to load that as
// intended. It returns where the old content is kept, if there was any.
func (c *Committer) Save(ctx context.Context, s *Saved, rows []SaveRow) (backup string, err error) {
	var want []*TableText
	for i := range rows {
		t := rows[i].Result()
		if t == nil {
			continue
		}
		if t.Problem != "" {
			return "", fmt.Errorf("can't save table %s: %s", t.Ref(), t.Problem)
		}
		if !model.ValidIdent(t.Name) {
			return "", fmt.Errorf("can't save table %q: not a valid nft identifier", t.Name)
		}
		want = append(want, t)
	}
	script := []byte(s.script(rows, time.Now()))
	err = c.tryLoad(ctx, nil, script, "", func() error {
		// Twice, as `systemctl reload` does.
		if err := c.load(ctx, script, ""); err != nil {
			return err
		}
		got, err := c.listTexts(ctx)
		if err != nil {
			return err
		}
		ok := len(got) == len(want)
		for _, w := range want {
			ok = ok && slices.ContainsFunc(got, func(g TableText) bool { return g.Ref() == w.Ref() && g.Same(w) })
		}
		if !ok {
			return errors.New("nft reads it differently")
		}
		return nil
	})
	if err != nil {
		return "", fmt.Errorf("not saved, the new file wouldn't load as intended: %w", err)
	}

	now, err := os.ReadFile(s.Path)
	if errors.Is(err, os.ErrNotExist) && !s.Exists {
		err = nil
	}
	if err != nil {
		return "", err
	}
	if !bytes.Equal(now, s.raw) {
		return "", ErrSavedChanged
	}
	if s.Exists {
		if backup, err = c.keepOld(s); err != nil {
			return "", fmt.Errorf("not saved, can't keep a copy of the old file: %w", err)
		}
	}
	if err := replaceFile(s.Path, script, s.info); err != nil {
		return "", err
	}
	entry := AuditEntry{Action: "save", File: s.Path, Saved: filepath.Base(backup)}
	if backup == "" {
		entry.Saved = ""
	}
	if err := c.Audit(entry); err != nil {
		return backup, &AuditError{err}
	}
	return backup, nil
}

func (c *Committer) keepOld(s *Saved) (string, error) {
	path := s.Path + ".bak"
	if c.AuditDir != "" {
		if err := os.MkdirAll(c.AuditDir, 0o700); err != nil {
			return "", err
		}
		path = filepath.Join(c.AuditDir, fmt.Sprintf("replaced-%s.nft", time.Now().Format("20060102-150405.000")))
	}
	return path, writeFileAtomic(path, s.raw)
}

// replaceFile is writeFileAtomic for a file that keeps the mode and owner
// of old, which is nil if there is none.
func replaceFile(path string, data []byte, old fs.FileInfo) error {
	f, err := os.CreateTemp(filepath.Dir(path), ".nft-tui-*") // mode 0600
	if err != nil {
		return err
	}
	_, err = f.Write(data)
	if old != nil && err == nil {
		if st, ok := old.Sys().(*syscall.Stat_t); ok {
			err = f.Chown(int(st.Uid), int(st.Gid))
		}
		if err == nil {
			err = f.Chmod(old.Mode().Perm())
		}
	}
	if err == nil {
		err = f.Sync()
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err == nil {
		err = os.Rename(f.Name(), path)
	}
	if err != nil {
		_ = os.Remove(f.Name())
		return err
	}
	// So that the new name survives a power cut, too.
	if dir, derr := os.Open(filepath.Dir(path)); derr == nil {
		_ = dir.Sync()
		_ = dir.Close()
	}
	return nil
}

var interfaceRef = regexp.MustCompile(`\b(?:iif|oif|device) "([^"]+)"`)

// Interfaces returns the interfaces that have to exist when t is loaded.
// Other than with iifname and oifname, loading fails if they don't.
func (t *TableText) Interfaces() []string {
	var out []string
	for _, line := range strings.Split(t.Text, "\n") {
		for _, m := range interfaceRef.FindAllStringSubmatch(line, -1) {
			out = append(out, m[1])
		}
		if list, ok := strings.CutPrefix(strings.TrimSpace(line), "devices = { "); ok {
			for _, name := range strings.Split(strings.TrimSuffix(list, " }"), ",") {
				out = append(out, strings.Trim(name, ` "`))
			}
		}
	}
	slices.Sort(out)
	return slices.DeleteFunc(slices.Compact(out), func(name string) bool { return name == "lo" })
}

// NotLoadedAtBoot returns why the file at path isn't loaded at boot, or "" if
// it is, or if there is no telling.
func NotLoadedAtBoot(ctx context.Context, path string) string {
	if !slices.Contains(savePaths, path) {
		return ""
	}
	out, _ := exec.CommandContext(ctx, "systemctl", "is-enabled", "nftables.service").Output()
	switch state := strings.TrimSpace(string(out)); state {
	case "disabled", "masked", "not-found":
		return "nftables.service is " + state
	}
	return ""
}
