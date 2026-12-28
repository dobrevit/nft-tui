package ui

import (
	"errors"
	"fmt"
	"net/netip"
	"strings"

	"github.com/dobrevit/nft-tui/internal/model"
)

var (
	errNoElements = errors.New("nothing to add")
	errUnchanged  = errors.New("nothing changed")
)

// element is one element as typed by the operator.
type element struct {
	text string // as nft will get it
	key  string // spelled as in model.SetElement, where we know how
}

// parseElements splits what was typed or pasted into elements: separated
// by commas or line breaks, with lines starting with # ignored. nft checks
// them in the dry-run. This only catches what it would explain badly, or
// not object to at all: it looks up `localhost` and `10.0.0.l` in the DNS.
func parseElements(text string, s *model.Set) ([]element, error) {
	var out []element
	seen := map[string]bool{}
	for _, line := range strings.Split(text, "\n") {
		if line = strings.TrimSpace(line); strings.HasPrefix(line, "#") {
			continue
		}
		words, err := splitTop(line, ',')
		if err != nil {
			return nil, err
		}
		for _, w := range words {
			if w = strings.Join(strings.Fields(w), " "); w == "" || seen[w] {
				continue
			}
			seen[w] = true
			key, err := checkElement(w, s)
			if err != nil {
				return nil, err
			}
			out = append(out, element{w, key})
		}
	}
	return out, nil
}

// splitTop splits s at sep, except in quotes.
func splitTop(s string, sep rune) ([]string, error) {
	var (
		out    []string
		start  int
		quoted bool
	)
	for i, r := range s {
		switch {
		case r == '"':
			quoted = !quoted
		case quoted:
		case r == sep:
			out = append(out, s[start:i])
			start = i + 1
		case strings.ContainsRune("{};#$\\", r):
			return nil, fmt.Errorf("unexpected %q", r)
		}
	}
	if quoted {
		return nil, errors.New("a quote is missing")
	}
	return append(out, s[start:]), nil
}

// checkElement checks one element, returning its key.
func checkElement(text string, s *model.Set) (key string, err error) {
	// The value follows " : ", which can't be told from the inside of a
	// quoted comment without looking at the quotes.
	key, options, value, hasValue := cutElement(text)
	switch {
	case s.IsMap && (!hasValue || value == "" || key == ""):
		return "", fmt.Errorf("%s: this is a map, write `key : value`", text)
	case !s.IsMap && hasValue:
		return "", fmt.Errorf("%s: this is a set, it has no values", text)
	case strings.HasPrefix(options, "timeout ") && !s.Flags.Timeout:
		return "", fmt.Errorf("%s: this set was created without `flags timeout`", text)
	}
	if _, options, _, _ := cutElement(value); hasValue && options != "" {
		return "", fmt.Errorf("%s: write the options before the value: %s %s : …", text, key, options)
	}
	types, parts := strings.Split(s.KeyType, " . "), strings.Split(key, " . ")
	if len(types) != len(parts) {
		return "", fmt.Errorf("%s: write all %d parts: %s", text, len(types), s.KeyType)
	}
	for i, t := range types {
		bits := map[string]int{"ipv4_addr": 32, "ipv6_addr": 128}[t]
		if bits == 0 {
			continue
		}
		if parts[i], err = checkAddress(parts[i], bits, s.Flags.Interval); err != nil {
			return "", err
		}
	}
	return strings.Join(parts, " . "), nil
}

// cutElement splits `key [timeout …] [comment …] [: value]`.
func cutElement(text string) (key, options, value string, hasValue bool) {
	quoted := false
	optionsAt := len(text)
	end := len(text)
	for i, r := range text {
		if r == '"' {
			quoted = !quoted
		}
		if quoted || r != ' ' {
			continue
		}
		rest := text[i+1:]
		if rest == ":" || strings.HasPrefix(rest, ": ") {
			value, hasValue = strings.TrimSpace(rest[1:]), true
			end = i
			break
		}
		for _, o := range []string{"timeout ", "expires ", "comment ", "counter"} {
			if optionsAt == len(text) && strings.HasPrefix(rest, o) {
				optionsAt = i
			}
		}
	}
	optionsAt = min(optionsAt, end)
	return text[:optionsAt], strings.TrimSpace(text[optionsAt:end]), value, hasValue
}

// checkAddress checks an address, network or range, and returns it in the
// form in which it will be shown.
func checkAddress(s string, bits int, interval bool) (string, error) {
	family := map[int]string{32: "IPv4", 128: "IPv6"}[bits]
	bad := fmt.Errorf("%q is not an %s address", s, family)
	parse := func(s string) (netip.Addr, bool) {
		a, err := netip.ParseAddr(s)
		return a, err == nil && a.BitLen() == bits && a.Zone() == ""
	}
	if a, ok := parse(s); ok {
		return a.String(), nil
	}
	shown := ""
	if strings.Contains(s, "/") {
		p, err := netip.ParsePrefix(s)
		if err != nil || p.Addr().BitLen() != bits {
			return "", bad
		}
		if p.IsSingleIP() {
			return p.Addr().String(), nil
		}
		shown = p.Masked().String()
	} else {
		from, to, ok := strings.Cut(s, "-")
		a, aok := parse(from)
		b, bok := parse(to)
		if !ok || !aok || !bok {
			return "", bad
		}
		if b.Less(a) {
			return "", fmt.Errorf("%s: the range ends before it starts", s)
		}
		shown = a.String() + "-" + b.String()
	}
	if !interval {
		return "", fmt.Errorf("%s: this set was created without `flags interval`, so it only takes single addresses", s)
	}
	return shown, nil
}

// elementSyntax describes what to type for s.
func elementSyntax(s *model.Set) string {
	text := s.KeyType
	if s.Flags.Interval {
		text += " (or a range)"
	}
	if s.Flags.Timeout {
		text += " [timeout 1h]"
	}
	text += ` [comment "…"]`
	if s.IsMap {
		text += " : " + s.DataType
	}
	return text
}

// elementExample is the placeholder of an empty dialog.
func elementExample(s *model.Set) string {
	examples := map[string]string{
		"ipv4_addr": "192.0.2.1", "ipv6_addr": "2001:db8::1", "inet_service": "443", "inet_proto": "tcp",
		"ether_addr": "00:11:22:33:44:55", "mark": "0x10", "ifname": `"eth0"`, "verdict": "accept",
	}
	if s.Flags.Interval {
		examples["ipv4_addr"], examples["ipv6_addr"], examples["inet_service"] = "192.0.2.0/24", "2001:db8::/32", "8000-8080"
	}
	spell := func(typ string) string {
		var parts []string
		for _, t := range strings.Split(typ, " . ") {
			ex, ok := examples[t]
			if !ok {
				return ""
			}
			parts = append(parts, ex)
		}
		return strings.Join(parts, " . ")
	}
	text := spell(s.KeyType)
	if value := spell(s.DataType); s.IsMap && value != "" {
		text += " : " + value
	} else if s.IsMap {
		return ""
	}
	if text == "" {
		return ""
	}
	return "e.g. " + text
}
