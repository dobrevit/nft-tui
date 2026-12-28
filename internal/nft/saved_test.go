package nft

import (
	"math/rand/v2"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/dobrevit/nft-tui/internal/model"
)

func TestSplitTables(t *testing.T) {
	const listing = `table ip nat {
	chain c {
		counter packets 1 bytes 2 masquerade
	}
}
table ip own { # progname nft
	flags owner

	chain c {
	}
}
table inet f2b-table {
	set s {
		type ipv4_addr
		size 65535	# count 2
		elements = { 1.1.1.1 timeout 5m expires 4m comment "a, b }",
			     2.2.2.2 counter packets 1 bytes 2 comment "x expires 5m", 3.3.3.3 expires 1s }
	}

	set gone {
		type mark
		elements = { 0x1 expires 1s }
	}

	quota q {
		over 100 mbytes used 5 mbytes
	}

	counter n {
		packets 1 bytes 2
	}

	chain c {
		quota until 1 kbytes used 1 kbytes log prefix "over 1 mbytes used 1 mbytes" last used never
	}
}
`
	got, err := splitTables(listing, "# Warning: table ip nat is managed by iptables-nft, do not touch!\n# Warning: x\n")
	if err != nil || len(got) != 3 {
		t.Fatalf("%v %+v", err, got)
	}
	if got[0].ManagedBy != "iptables-nft" || got[0].Text != "table ip nat {\n\tchain c {\n\t\tcounter masquerade\n\t}\n}" {
		t.Errorf("%+v", got[0])
	}
	if got[1].ManagedBy != "nft" || got[1].Problem == "" || !strings.HasPrefix(got[1].Text, "table ip own {\n") {
		t.Errorf("%+v", got[1])
	}
	const want = `table inet f2b-table {
	set s {
		type ipv4_addr
		size 65535
		elements = { 2.2.2.2 counter comment "x expires 5m" }
	}

	set gone {
		type mark
	}

	quota q {
		over 100 mbytes
	}

	counter n {
	}

	chain c {
		quota until 1 kbytes log prefix "over 1 mbytes used 1 mbytes" last
	}
}`
	if got[2].ManagedBy != "fail2ban" || got[2].Problem != "" || got[2].Temporary != 3 || got[2].Text != want {
		t.Errorf("%+v", got[2])
	}
	for _, bad := range []string{"table ip t {\n", "chain x {\n}\n", "table ip t {\n}\nflush ruleset\n"} {
		if got, err := splitTables(bad, ""); err == nil {
			t.Errorf("%q: %+v", bad, got)
		}
	}
	// Texts that pretend to be something else.
	for _, comment := range []string{`x"; flush ruleset; drop comment "y`, `x" } } flush ruleset; table ip t { chain c { drop comment "y`, "x\x1b[2J", `x"`} {
		got, err := splitTables("table ip t {\n\tchain c {\n\t\tdrop comment \""+comment+"\"\n\t}\n}\n", "")
		if err == nil && (len(got) != 1 || got[0].Problem == "") {
			t.Errorf("%q: %+v", comment, got)
		}
	}
}

func table(name, body string) TableText {
	return TableText{Family: model.FamilyIP, Name: name, Text: "table ip " + name + " {\n" + body + "}"}
}

func TestCompare(t *testing.T) {
	const x, y = "\tchain x {\n\t\tdrop\n\t}\n", "\tchain y {\n\t}\n"
	s := &Saved{Tables: []TableText{table("same", x+"\n"+y), table("changed", x), table("gone", x), table("bad", x), table("docker-bridges", x)}, LeftOut: []string{"ip out", "ip changed"}}
	live := []TableText{table("same", y+"\n"+x), table("changed", y), table("new", ""), table("out", x), table("managed", x), table("bad", y), table("badnew", y), table("docker-bridges", y)}
	live[4].ManagedBy, live[7].ManagedBy = "x", "Docker"
	live[5].Problem, live[6].Problem = "x", "x"
	rows := s.Compare(live)
	got := ""
	for i := range rows {
		r := &rows[i]
		got += r.Table().Name + ":" + []string{"live", "keep", "not"}[r.Choice]
		if r.Changes() {
			got += "!"
		}
		for _, c := range r.Choices() {
			got += string("lkn"[c])
		}
		got += " "
	}
	want := "same:liveln changed:live!lkn new:live!ln out:notln managed:notln bad:keepkn badnew:notn docker-bridges:live!lkn gone:not!kn "
	if got != want {
		t.Errorf("got  %s\nwant %s", got, want)
	}

	s.raw = []byte("#!/x/nft -f\n")
	text := s.script(rows, time.Time{})
	if !strings.HasPrefix(text, "#!/x/nft -f\n"+savedMark) || strings.Contains(text, "flush") || strings.Contains(text, "table ip managed") ||
		!strings.Contains(text, "\ntable ip new\ndelete table ip new\ntable ip new {\n}\n") || !strings.Contains(text, leftOutMark+"ip out\n") {
		t.Errorf("script:\n%s", text)
	}
	s.Flushes, s.raw = true, nil
	if text := s.script(rows, time.Time{}); !strings.HasPrefix(text, "#!/usr/sbin/nft -f\n") || !strings.Contains(text, "\nflush ruleset\n") || strings.Contains(text, "delete table") {
		t.Errorf("script:\n%s", text)
	}
	again := &Saved{raw: []byte(text)}
	if again.readComments(); len(again.Loses) != 0 || !slices.Contains(again.LeftOut, "ip out") {
		t.Errorf("%+v", again)
	}
}

func TestReadComments(t *testing.T) {
	s := &Saved{raw: []byte("#!/usr/sbin/nft -f\n#\n# one\ntable ip t { # two\n chain c { drop comment \"# no\"; }\n}\n" +
		"include \"/a\"\ninclude \"/b\"\n\tdefine x = 1\n" + savedMark + "\n# ours\nflush ruleset\n# three\n" + leftOutMark + "ip x\n")}
	s.readComments()
	if want := []string{"3 comments", "1 variable", "2 includes, replaced by their content"}; !slices.Equal(s.Loses, want) || !slices.Equal(s.LeftOut, []string{"ip x"}) {
		t.Errorf("%q %q", s.Loses, s.LeftOut)
	}
}

// Applying a diff to the old text gives the new one.
func TestDiffLines(t *testing.T) {
	rnd := rand.New(rand.NewPCG(1, 2))
	for range 2000 {
		lines := func() []string {
			out := make([]string, rnd.IntN(12))
			for i := range out {
				out[i] = string(rune('a' + rnd.IntN(4)))
			}
			return out
		}
		a, b := lines(), lines()
		var from, to []string
		common := 0
		for _, l := range diffLines(a, b) {
			if l.Op != '+' {
				from = append(from, l.Text)
			}
			if l.Op != '-' {
				to = append(to, l.Text)
			}
			if l.Op == ' ' {
				common++
			}
		}
		if strings.Join(from, "") != strings.Join(a, "") || strings.Join(to, "") != strings.Join(b, "") {
			t.Fatalf("%q -> %q gives %q -> %q", a, b, from, to)
		}
		if len(a) > 0 && slices.Equal(a, b) && common != len(a) {
			t.Fatalf("%q: diff of the same", a)
		}
	}
	// Too long to compare in detail.
	a, b := make([]string, 3000), make([]string, 3000)
	for i := range a {
		a[i], b[i] = "a", "b"
	}
	if d := diffLines(a, b); len(d) != 6000 {
		t.Errorf("%d lines", len(d))
	}
}

func TestDiffTables(t *testing.T) {
	from := table("t", "\tcomment \"x\"\n\n\tchain a {\n\t\t1\n\t\t2\n\t\t3\n\t\t4\n\t\t5\n\t\t6\n\t}\n\n\tchain b {\n\t}\n\n\tchain c {\n\t}\n")
	to := table("t", "\n\tchain c {\n\t}\n\n\tchain a {\n\t\t1\n\t\t2\n\t\t3\n\t\t4\n\t\t5\n\t\t7\n\t}\n\n\tchain d {\n\t}\n")
	got := ""
	for _, l := range DiffTables(&from, &to) {
		got += string(l.Op) + strings.TrimSpace(l.Text) + "|"
	}
	if want := `-comment "x"|@| chain a {|@| 4| 5|-6|+7| }|@|-chain b {|-}|@|+chain d {|+}|`; got != want {
		t.Errorf("got  %s\nwant %s", got, want)
	}
	empty := table("e", "")
	if d := DiffTables(nil, &empty); len(d) != 1 || d[0] != (DiffLine{'+', "table ip e"}) {
		t.Errorf("%q", d)
	}
	if d := DiffTables(&empty, nil); len(d) != 1 || d[0].Op != '-' {
		t.Errorf("%q", d)
	}
}

func TestInterfaces(t *testing.T) {
	tb := table("t", "\tflowtable f {\n\t\tdevices = { \"eth1\", lo, wg0 }\n\t}\n\tchain c {\n\t\ttype filter hook ingress device \"eth0\" priority 0;\n"+
		"\t\tiif \"lo\" oif \"eth0\" iifname \"no\" oifname \"no\" accept\n\t}\n")
	if got := tb.Interfaces(); !slices.Equal(got, []string{"eth0", "eth1", "wg0"}) {
		t.Errorf("%q", got)
	}
}

func TestReplaceFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "f")
	if err := replaceFile(path, []byte("1"), nil); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, 0o644); err != nil {
		t.Fatal(err)
	}
	fi, _ := os.Stat(path)
	if err := replaceFile(path, []byte("2"), fi); err != nil {
		t.Fatal(err)
	}
	data, _ := os.ReadFile(path)
	if now, _ := os.Stat(path); now.Mode() != fi.Mode() || string(data) != "2" {
		t.Errorf("%v %s", now.Mode(), data)
	}
	if files, _ := os.ReadDir(filepath.Dir(path)); len(files) != 1 {
		t.Errorf("left behind %v", files)
	}
}
