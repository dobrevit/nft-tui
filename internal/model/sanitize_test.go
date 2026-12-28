package model

import "testing"

func TestPrintable(t *testing.T) {
	cases := map[string]string{
		"ssh from офис":            "ssh from офис",
		"a\x1b]52;c;ZXZpbA==\x07b": "a]52;c;ZXZpbA==b",
		"line\nrm -rf\r\x00":       "linerm -rf",
		"bidi\u202eevil\u200b":     "bidievil",
		"c1\u009b31m bad\xff":      "c131m bad",
	}
	for in, want := range cases {
		if got := Printable(in); got != want {
			t.Errorf("Printable(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestValidIdent(t *testing.T) {
	for _, s := range []string{"filter", "DOCKER-USER", "_x", "a.b/c-1", "f2b-sshd"} {
		if !ValidIdent(s) {
			t.Errorf("ValidIdent(%q) = false, want true", s)
		}
	}
	for _, s := range []string{"", "1abc", "-a", "x; flush ruleset", "x\ny", `a"b`, "a b", "имя"} {
		if ValidIdent(s) {
			t.Errorf("ValidIdent(%q) = true, want false", s)
		}
	}
}
