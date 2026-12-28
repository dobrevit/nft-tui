package nft

import (
	"errors"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
)

// HistoryEntry is a commit, a restore, or a save from the audit log.
type HistoryEntry struct {
	AuditEntry
	// RolledBack means that it wasn't confirmed, so it had no lasting
	// effect.
	RolledBack bool
	// Undone means that a later commit took it back.
	Undone bool
}

// maxHistory limits how much of the end of the audit log is read.
const maxHistory = 4 << 20

// History returns the commits, restores and saves in the audit log, latest first.
func (c *Committer) History() ([]HistoryEntry, error) {
	if c.AuditDir == "" {
		return nil, nil
	}
	f, err := os.Open(filepath.Join(c.AuditDir, auditFilename))
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	if fi, err := f.Stat(); err == nil && fi.Size() > maxHistory {
		if _, err := f.Seek(-maxHistory, io.SeekEnd); err != nil {
			return nil, err
		}
	}
	data, err := io.ReadAll(io.LimitReader(f, 2*maxHistory))
	if err != nil {
		return nil, err
	}
	return parseHistory(string(data)), nil
}

func parseHistory(log string) []HistoryEntry {
	var out []HistoryEntry
	var current *AuditEntry
	finish := func() {
		if current == nil {
			return
		}
		e := *current
		e.Body = strings.TrimRight(e.Body, "\n")
		if e.Action != "rollback" {
			out = append(out, HistoryEntry{AuditEntry: e})
			return
		}
		// Of the change that saved the ruleset to this file. Versions
		// that didn't log its name are only ever rolled back at once.
		for i := range slices.Backward(out) {
			if out[i].Action == "save" {
				continue
			}
			if out[i].Saved == filepath.Base(e.File) || out[i].Saved == "" && i == len(out)-1 {
				out[i].RolledBack = true
				break
			}
		}
	}
	for _, line := range strings.Split(log, "\n") {
		if e, ok := parseHeader(line); ok {
			finish()
			current = &e
		} else if current != nil {
			current.Body += line + "\n"
		}
	}
	finish()

	slices.Reverse(out)
	// Latest first, so an undo that was itself undone doesn't count.
	for i := range out {
		if u := out[i].Undoes; u != "" && !out[i].RolledBack && !out[i].Undone {
			for j := range out[i+1:] {
				if e := &out[i+1+j]; e.File == u {
					e.Undone = true
				}
			}
		}
	}
	return out
}

var headerStart = regexp.MustCompile(`^# (\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ)  uid=(\d+)(?: \((.*?)\))?  `)

// parseHeader reads what AuditEntry.format writes.
func parseHeader(line string) (e AuditEntry, ok bool) {
	m := headerStart.FindStringSubmatch(line)
	if m == nil {
		return e, false
	}
	at, err := time.Parse(time.RFC3339, m[1])
	if err != nil {
		return e, false
	}
	e.At, e.User = at, m[3]
	e.UID, _ = strconv.Atoi(m[2])
	for _, field := range strings.Split(line[len(m[0]):], "  ") {
		key, value, _ := strings.Cut(field, "=")
		switch key {
		case "sudo_user":
			e.SudoUser = value
		case "action":
			e.Action = value
		case "ops":
			e.Ops, _ = strconv.Atoi(value)
		case "file":
			e.File = value
		case "saved":
			e.Saved = value
		case "undoes":
			e.Undoes = value
		}
	}
	return e, e.Action != ""
}
