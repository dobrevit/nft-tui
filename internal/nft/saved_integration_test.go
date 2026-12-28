//go:build integration

package nft

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/dobrevit/nft-tui/internal/model"
)

// savedRules has some of everything that can be in a table.
const savedRules = `table inet t {
	comment "hi; } there"
	counter cn { packets 5 bytes 6; comment "c"; }
	quota q { over 100 mbytes used 5 mbytes; }
	limit l { rate 5/second; }
	ct helper h { type "ftp" protocol tcp; }
	set dyn { type ipv4_addr; flags dynamic,timeout; timeout 1h; elements = { 1.1.1.1, 2.2.2.2 timeout 5m comment "a, b }" }; }
	set some { type ipv4_addr; flags timeout; elements = { 1.1.1.1 timeout 1h, 2.2.2.2 comment "stays, expires 5m" }; }
	set st { type ipv4_addr; flags interval; elements = { 10.0.0.0/8 comment "x, y", 1.2.3.4, 5.6.7.8, 11.0.0.1-11.0.0.9 }; }
	set cnt { type ipv4_addr; counter; elements = { 7.7.7.7 counter packets 3 bytes 4 }; }
	map m { type inet_service : verdict; elements = { 22 : accept, 23 : jump c }; }
	map s { type mark : ipv4_addr . inet_service; elements = { 1 : 1.2.3.4 . 80 }; }
	flowtable f { hook ingress priority 0; devices = { lo, "test 0" }; }
	chain c {
		tcp dport 22 counter packets 5 bytes 6 quota over 10 mbytes used 4 mbytes last used 5s limit rate 5/second accept
		log prefix "counter packets 1 bytes 2 expires 3s " counter name cn drop comment "last used never"
		tcp dport vmap { 1-1023 : jump d, 1024-65535 : drop }
	}
	chain d { }
	chain b { type filter hook input priority 0; policy drop; iif "lo" accept; iif "nt7" accept; add @dyn { ip saddr }; }
}
table ip t { chain c { tcp dport 1 counter accept; }; }
table netdev n { chain i { type filter hook ingress device "nt7" priority 0; }; }
`

func link(t *testing.T, args ...string) {
	t.Helper()
	if out, err := exec.Command("ip", append([]string{"link"}, args...)...).CombinedOutput(); err != nil {
		t.Skipf("ip link: %v %s", err, out)
	}
}

func savedTest(t *testing.T) (c *Committer, path string, ctx context.Context) {
	t.Helper()
	link(t, "add", "name", "nt7", "index", "77", "type", "dummy")
	t.Cleanup(func() { _ = exec.Command("ip", "link", "del", "nt7").Run() })
	loadRuleset(t, strings.ReplaceAll(savedRules, `"test 0"`, "nt7"))
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	t.Cleanup(cancel)
	return &Committer{AuditDir: t.TempDir()}, filepath.Join(t.TempDir(), "nftables.conf"), ctx
}

func compare(t *testing.T, c *Committer, path string) (*Saved, []SaveRow) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	live, err := c.LiveTables(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if err := c.CheckTables(ctx, live); err != nil {
		t.Fatal(err)
	}
	for i := range live {
		if live[i].Problem != "" {
			t.Errorf("%s: %s", live[i].Ref(), live[i].Problem)
		}
	}
	s, err := c.ReadSaved(ctx, path)
	if err != nil {
		t.Fatal(err)
	}
	return s, s.Compare(live)
}

// What is saved gives the same ruleset after a reboot, less what is state.
func TestIntegration_Save(t *testing.T) {
	c, path, ctx := savedTest(t)
	before := nftList(t, "ruleset")
	s, rows := compare(t, c, path)
	if s.Exists || len(rows) != 3 || !Differs(rows) {
		t.Fatalf("%+v", rows)
	}
	if rows[0].Live.Temporary+rows[1].Live.Temporary+rows[2].Live.Temporary != 3 {
		t.Errorf("%+v", rows)
	}
	if backup, err := c.Save(ctx, s, rows); err != nil || backup != "" {
		t.Fatalf("%v %q", err, backup)
	}
	if got := nftList(t, "ruleset"); stripExpiry(got) != stripExpiry(before) {
		t.Errorf("saving changed the live ruleset:\n%s", got)
	}
	if fi, err := os.Stat(path); err != nil || fi.Mode().Perm() != 0o600 {
		t.Errorf("%v %v", err, fi)
	}
	text, _ := os.ReadFile(path)
	for _, no := range []string{"packets 5", "bytes 4", "used 4", "1.1.1.1", "2.2.2.2 timeout", "expires 5", "flush ruleset", "# count"} {
		if strings.Contains(strings.ReplaceAll(string(text), "stays, expires 5m", ""), no) {
			t.Errorf("%q in\n%s", no, text)
		}
	}
	for _, yes := range []string{`"counter packets 1 bytes 2 expires 3s "`, `2.2.2.2 comment "stays, expires 5m"`, `"last used never"`} {
		if !strings.Contains(string(text), yes) {
			t.Errorf("no %s in\n%s", yes, text)
		}
	}

	// Boot, and reload.
	mustNFT(t, "flush ruleset")
	for range 2 {
		if err := c.run(ctx, "-f", path); err != nil {
			t.Fatal(err)
		}
		if s, rows := compare(t, c, path); Differs(rows) || s.Broken != "" || len(s.Loses) > 0 || len(rows) != 3 {
			t.Errorf("%+v %+v", s, rows)
		}
	}
	// Reloading leaves others alone.
	mustNFT(t, "add table ip other")
	if err := c.run(ctx, "-f", path); err != nil || !strings.Contains(nftList(t, "ruleset"), "table ip other") {
		t.Errorf("other table gone: %v", err)
	}
	h, err := c.History()
	if err != nil || len(h) != 1 || h[0].Action != "save" || h[0].File != path {
		t.Errorf("%v %+v", err, h)
	}
}

var expiresIn = regexp.MustCompile(` (expires|used) \w+`)

func stripExpiry(s string) string { return expiresIn.ReplaceAllString(s, "") }

// Whatever changes in the ruleset shows up, and nothing else does.
func TestIntegration_SavedDiffers(t *testing.T) {
	c, path, ctx := savedTest(t)
	s, rows := compare(t, c, path)
	if _, err := c.Save(ctx, s, rows); err != nil {
		t.Fatal(err)
	}
	s, err := c.ReadSaved(ctx, path)
	if err != nil {
		t.Fatal(err)
	}
	for cmd, want := range map[string]bool{
		"add element inet t dyn { 9.9.9.9 }":             false,
		"delete element inet t dyn { 1.1.1.1 }":          false,
		"add element inet t some { 9.9.9.9 timeout 5m }": false,
		"reset counters":                                       false,
		"add element inet t some { 9.9.9.9 }":                  true,
		"delete element inet t st { 1.2.3.4 }":                 true,
		"add rule ip t c drop":                                 true,
		"insert rule ip t c counter packets 1 bytes 1":         true,
		"chain inet t b { policy accept; }":                    true,
		"flush chain inet t c":                                 true,
		"delete table ip t":                                    true,
		"add table ip new":                                     true,
		"add chain ip t x":                                     true,
		"add set ip t x { type mark; }":                        true,
		"add counter ip t x":                                   true,
		"delete flowtable inet t f":                            true,
		"delete table netdev n; add table ip new":              true,
		"add chain ip t x; delete chain ip t x":                false,
		"add table ip filter; delete table ip filter":          false,
		"reset quotas":                                         false,
		"add chain ip t x { type nat hook input priority 0; }": true,
	} {
		loadRuleset(t, strings.ReplaceAll(savedRules, `"test 0"`, "nt7"))
		mustNFT(t, strings.ReplaceAll(cmd, "; ", "\n"))
		live, err := c.LiveTables(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if got := Differs(s.Compare(live)); got != want {
			t.Errorf("%s: differs %v", cmd, got)
		}
	}
}

// A file someone wrote is understood, and what is lost is named.
func TestIntegration_HandWrittenFile(t *testing.T) {
	c, path, ctx := savedTest(t)
	loadRuleset(t, "table inet a {\n set s { type ipv4_addr; elements = { 1.1.1.1, 2.2.2.2 }; }\n chain c { tcp dport { 22, 80 } accept; }\n}\ntable ip gone { }\ntable ip docker-bridges { chain x { }; }\n")
	dir := filepath.Dir(path)
	if err := os.WriteFile(filepath.Join(dir, "web.nft"), []byte("add rule inet a c tcp dport $PORTS accept\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	const file = "#!/sbin/nft -f\n# my rules\nflush ruleset\ndefine PORTS = { 22, 80 }\ntable inet a { # the table\n" +
		" set s { type ipv4_addr; comment \"no # comment\"; elements = { 2.2.2.2, 1.1.1.1 }; }\n chain c { }\n}\ninclude \"DIR/web.nft\"\ntable ip kept { chain x { drop; }; }\n"
	if err := os.WriteFile(path, []byte(strings.Replace(file, "DIR", "."+dir, 1)), 0o640); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, 0o755); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, "link.conf")
	if err := os.Symlink(path, link); err != nil {
		t.Fatal(err)
	}
	s, rows := compare(t, c, link)
	if s.Broken != "" || !s.Flushes || !slices.Equal(s.Loses, []string{"2 comments", "1 variable", "1 include, replaced by its content"}) {
		t.Errorf("%+v", s)
	}
	got := ""
	for i := range rows {
		r := &rows[i]
		got += r.Table().Ref() + "=" + map[SaveChoice]string{SaveLive: "live", SaveKeep: "keep", SaveNot: "not"}[r.Choice] + " "
	}
	if got != "inet a=live ip gone=live ip docker-bridges=not ip kept=not " {
		t.Errorf("choices %s", got)
	}
	// Only the comment differs.
	if d := DiffTables(rows[0].File, rows[0].Live); len(d) != 5 || d[2].Op != '-' || d[2].Text != "\t\tcomment \"no # comment\"" {
		t.Errorf("diff %q", d)
	}
	rows[1].Choice, rows[3].Choice = SaveNot, SaveKeep
	backup, err := c.Save(ctx, s, rows)
	if err != nil {
		t.Fatal(err)
	}
	if old, err := os.ReadFile(backup); err != nil || !strings.Contains(string(old), "# my rules") {
		t.Errorf("backup %v %s", err, old)
	}
	if fi, err := os.Lstat(link); err != nil || fi.Mode()&os.ModeSymlink == 0 {
		t.Error("replaced the symlink")
	}
	if fi, err := os.Stat(path); err != nil || fi.Mode().Perm() != 0o755 {
		t.Errorf("mode %v %v", fi.Mode(), err)
	}
	text, _ := os.ReadFile(path)
	if !strings.HasPrefix(string(text), "#!/sbin/nft -f\n") || !strings.Contains(string(text), "\nflush ruleset\n") ||
		strings.Contains(string(text), "docker") || !strings.Contains(string(text), leftOutMark+"ip gone\n") {
		t.Errorf("file:\n%s", text)
	}
	// Left out is left out next time, too.
	s, rows = compare(t, c, link)
	if len(rows) != 4 || rows[1].Changes() || rows[0].Changes() || rows[2].Changes() || !rows[3].Changes() {
		t.Errorf("%+v %+v", s, rows)
	}
}

func TestIntegration_SaveRefused(t *testing.T) {
	c, path, ctx := savedTest(t)
	s, rows := compare(t, c, path)

	write := func(text string) {
		t.Helper()
		if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write("table ip x\n")
	if _, err := c.Save(ctx, s, rows); !errors.Is(err, ErrSavedChanged) {
		t.Errorf("overwrote a new file: %v", err)
	}
	s, rows = compare(t, c, path)
	if s.Flushes || len(s.Tables) != 1 {
		t.Errorf("%+v", s)
	}
	rows[0].Live.Text = strings.Replace(rows[0].Live.Text, "accept", "acept", 1)
	if _, err := c.Save(ctx, s, rows); err == nil || !strings.Contains(err.Error(), "wouldn't load") {
		t.Errorf("saved nonsense: %v", err)
	}
	s, rows = compare(t, c, path)
	rows[1].Live.Text += "\ntable ip more { }"
	if _, err := c.Save(ctx, s, rows); err == nil || !strings.Contains(err.Error(), "differently") {
		t.Errorf("saved more than it said: %v", err)
	}
	if text, _ := os.ReadFile(path); string(text) != "table ip x\n" {
		t.Errorf("file:\n%s", text)
	}

	write("table ip x { chain c { nonsense; }; }\n")
	if s, _ := compare(t, c, path); s.Broken == "" || !strings.Contains(s.Broken, "syntax") {
		t.Errorf("broken: %q", s.Broken)
	}
	write("table ip x { chain c { iif \"nowhere\" drop; }; }\n")
	if s, _ := compare(t, c, path); !strings.Contains(s.Broken, "Interface does not exist") {
		t.Errorf("broken: %q", s.Broken)
	}
}

// A table that is not what nft's listing of it says can't be saved.
func TestIntegration_SaveProblems(t *testing.T) {
	c, _, ctx := savedTest(t)
	if _, err := exec.LookPath("iptables-nft"); err == nil {
		mustNFT(t, "flush ruleset")
		if out, err := exec.Command("iptables-nft", "-A", "INPUT", "-p", "tcp", "-m", "tcp", "--dport", "9", "-m", "comment", "--comment", "x", "-j", "ACCEPT").CombinedOutput(); err != nil {
			t.Logf("iptables-nft: %v %s", err, out)
		} else {
			live, err := c.LiveTables(ctx)
			if err == nil {
				err = c.CheckTables(ctx, live)
			}
			if err != nil || len(live) != 1 || live[0].Problem == "" || live[0].ManagedBy != "iptables-nft" {
				t.Errorf("%v %+v", err, live)
			}
		}
	}
	loadRuleset(t, "table ip t {\n chain c { drop comment \"x\"; }\n}\n")
	live, err := c.LiveTables(ctx)
	if err != nil {
		t.Fatal(err)
	}
	live[0].Text = "table ip t {\n\tchain c {\n\t\tdrop comment \"x\"\n\t}\n\n\tchain evil {\n\t}\n}"
	live = append(live, TableText{Family: model.FamilyIP, Name: "t", Text: "table ip t {\n\tchain c {\n\t\tdrop\n\t\taccept\n\t}\n}"})
	if err := c.CheckTables(ctx, live); err != nil {
		t.Fatal(err)
	}
	for i := range live {
		if !strings.Contains(live[i].Problem, "doesn't list all") {
			t.Errorf("%d: %q", i, live[i].Problem)
		}
	}
}
