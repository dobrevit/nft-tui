package nft

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"github.com/dobrevit/nft-tui/internal/model"
	"github.com/dobrevit/nft-tui/internal/staged"
)

// Committer is the shell-out path for applying staged changes to the
// kernel ruleset. It is stateless; methods are safe to call from any
// goroutine.
//
// We deliberately do NOT use the netlink connection (nft.Conn) for
// writes:
//   - DryRun via `nft -c -f` gives us nft's full validator for free.
//   - The serialised file IS the audit log; admins can paste it into
//     Ansible / a git repo.
//   - Raw-mode editing (F8 — type nft directly) needs the validator;
//     re-implementing nft's parser in Go is months of effort.
type Committer struct {
	// Path to the nft binary. Empty means look in $PATH.
	NFTPath string
	// AuditDir is where successful commits are archived as
	// audit-YYYYMMDD-HHMMSS.nft. Empty disables archiving (the temp
	// file is removed after commit).
	AuditDir string
}

// DryRun validates ops by running `nft -c -f <tempfile>`. It returns a
// nil error iff the staged changes would apply cleanly against the
// current kernel state. The error wraps nft's stderr so the UI can show
// the parser's line/column information verbatim.
//
// An empty ChangeList is a no-op success.
func (c *Committer) DryRun(ctx context.Context, ops []staged.Op) error {
	if len(ops) == 0 {
		return nil
	}
	if err := checkTargets(ops); err != nil {
		return err
	}
	if err := checkRules(ops); err != nil {
		return err
	}
	path, cleanup, err := writeStagedFile(ops)
	if err != nil {
		return err
	}
	defer cleanup()
	return c.run(ctx, "-c", "-f", path)
}

// Commit applies the staged changes atomically. On success it returns
// the path of the archived audit file (or "" if AuditDir is empty); on
// failure it returns an error wrapping nft's output. A successful
// commit is a single nftables transaction — partial application is
// impossible by virtue of nft -f's semantics.
//
// Commit refuses to apply an empty ChangeList (returns ErrNoChanges) so
// the caller doesn't accidentally archive an empty audit entry.
func (c *Committer) Commit(ctx context.Context, ops []staged.Op) (auditPath string, err error) {
	return c.commit(ctx, ops, AuditEntry{})
}

// commit is Commit with entry as the start of the audit log entry.
func (c *Committer) commit(ctx context.Context, ops []staged.Op, entry AuditEntry) (auditPath string, err error) {
	if len(ops) == 0 {
		return "", ErrNoChanges
	}
	if err := checkTargets(ops); err != nil {
		return "", err
	}
	path, cleanup, err := writeStagedFile(ops)
	if err != nil {
		return "", err
	}
	defer cleanup()

	// Validate first. If it fails we don't apply and don't archive.
	if err := c.run(ctx, "-c", "-f", path); err != nil {
		return "", fmt.Errorf("dry-run failed before commit: %w", err)
	}
	// Last thing before applying, to leave as little time as possible for
	// the ruleset to change in between.
	if err := checkRules(ops); err != nil {
		return "", err
	}
	if err := c.run(ctx, "-f", path); err != nil {
		if ctx.Err() != nil {
			// We killed nft; the kernel may have the transaction already.
			return "", fmt.Errorf("commit timed out, outcome unknown: %w", err)
		}
		return "", fmt.Errorf("commit failed: %w", err)
	}
	if c.AuditDir == "" {
		return "", nil
	}
	archived, err := archive(path, c.AuditDir)
	if err != nil {
		return "", &AuditError{err}
	}
	// Also append a structured entry to the rolling audit.log. Best
	// effort: a failure here doesn't undo the (successful) commit;
	// surface the error so the UI can warn but don't roll back.
	entry.Action, entry.Ops, entry.Body = "commit", len(ops), scriptFromOps(ops)
	entry.File = filepath.Base(archived)
	entry.UID, entry.User = currentOperator()
	if auditErr := c.Audit(entry); auditErr != nil {
		return archived, &AuditError{auditErr}
	}
	return archived, nil
}

// AuditError reports that a commit WAS applied but could not be fully
// recorded. Callers must not treat it as a failed commit: retrying would
// apply the same changes twice.
type AuditError struct{ Err error }

func (e *AuditError) Error() string {
	return "commit applied, but the audit record is incomplete: " + e.Err.Error()
}

func (e *AuditError) Unwrap() error { return e.Err }

// checkTargets refuses ops whose table, chain or set name can't be written as
// a plain nft identifier. The names come from the kernel, where any
// process with CAP_NET_ADMIN in the namespace can create a chain called
// `x; flush ruleset`; interpolating that would run the attacker's
// statement along with the operator's.
func checkTargets(ops []staged.Op) error {
	for _, op := range ops {
		_, table, chain := op.Target()
		names := []string{table, chain}
		if s, ok := op.(staged.SetOp); ok {
			names = append(names, s.SetName())
		}
		if r, ok := op.(*staged.Recreate); ok {
			names = append(names, r.Name)
		}
		for _, name := range names {
			if name != "" && !model.ValidIdent(name) {
				return fmt.Errorf("refusing to build an nft script with the name %q: not a valid nft identifier", name)
			}
		}
	}
	return nil
}

// scriptFromOps renders the staged Op list as the canonical nft
// script. Mirrors what writeStagedFile produces. Used for the audit
// log body so the audit file contains the exact text applied (the
// archived file already has it, but inlining keeps `grep` workflows
// snappy: one file, every change, no joining).
func scriptFromOps(ops []staged.Op) string {
	var b strings.Builder
	for _, op := range ops {
		b.WriteString(op.NFT())
		b.WriteByte('\n')
	}
	return b.String()
}

// ErrNoChanges signals that Commit was called with no staged ops.
var ErrNoChanges = errors.New("no staged changes to commit")

// Snapshot writes the current kernel ruleset to path as a self-contained
// nft script. The output is exactly what `nft list ruleset` produces,
// preceded by a header comment block (timestamp, host, operator UID)
// so the file is self-documenting when grepped or git-committed.
//
// `nft list ruleset` is canonical and round-trips through `nft -f`, so
// a Snapshot followed by a Restore is identity on the structural
// content. (Counters are lost on restore — they're not part of the
// ruleset declaration.)
func (c *Committer) Snapshot(ctx context.Context, path string) error {
	_, err := c.snapshotFile(ctx, path)
	return err
}

// snapshotTo is Snapshot for rollback files: it creates the directory
// and returns the script so the caller needn't trust the file later.
func (c *Committer) snapshotTo(ctx context.Context, path string) ([]byte, error) {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, fmt.Errorf("create rollback dir: %w", err)
	}
	return c.snapshotFile(ctx, path)
}

func (c *Committer) snapshotFile(ctx context.Context, path string) ([]byte, error) {
	out, err := c.list(ctx, "ruleset")
	if err != nil {
		return nil, err
	}

	host, _ := os.Hostname()
	header := fmt.Sprintf(
		"# nft-tui snapshot\n# created: %s\n# host:    %s\n# uid:     %d\n\n",
		time.Now().Format(time.RFC3339), host, os.Getuid(),
	)
	body := append([]byte(header), out...)
	if err := writeFileAtomic(path, body); err != nil {
		return nil, fmt.Errorf("write snapshot %s: %w", path, err)
	}
	return body, nil
}

// list returns the output of `nft list <what>`.
func (c *Committer) list(ctx context.Context, what ...string) ([]byte, error) {
	return c.output(ctx, append([]string{"list"}, what...)...)
}

// output runs nft and returns what it prints.
func (c *Committer) output(ctx context.Context, args ...string) ([]byte, error) {
	out, err := exec.CommandContext(ctx, c.bin(), args...).Output()
	if err != nil {
		return nil, fmt.Errorf("%s %s: %w", c.bin(), strings.Join(args, " "), exitDetail(err))
	}
	return out, nil
}

// writeFileAtomic writes data to path with mode 0600 via a temp file and
// rename. We typically run as root and path may be somewhere shared like
// /tmp, so an existing file or symlink there is replaced, never written
// through; and a crash can't leave a truncated snapshot behind.
func writeFileAtomic(path string, data []byte) error {
	if fi, err := os.Lstat(path); err == nil && !fi.Mode().IsRegular() && fi.Mode()&os.ModeSymlink == 0 {
		return errors.New("exists and is not a regular file")
	}
	f, err := os.CreateTemp(filepath.Dir(path), ".nft-tui-*") // mode 0600
	if err != nil {
		return err
	}
	_, err = f.Write(data)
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
	}
	return err
}

// Restore replaces the live ruleset with the contents of path,
// atomically. The kernel-side sequence is:
//
//	flush ruleset
//	<contents of path>
//
// applied as a single `nft -f` transaction so there is never a window
// with no rules. The snapshot is dry-run first via `nft -c`; the
// kernel is not touched if validation fails.
//
// CAUTION: this is the most destructive operation in the tool. The UI
// goes through GuardedRestore, which adds a dead-man's switch.
// Direct callers must understand they're committing to "wipe and
// replace" semantics.
func (c *Committer) Restore(ctx context.Context, path string) error {
	body, err := os.ReadFile(path)
	if err != nil {
		return fmt.Errorf("read snapshot %s: %w", path, err)
	}
	return c.restoreScript(ctx, body)
}

// restoreScript is Restore for a script already in memory.
func (c *Committer) restoreScript(ctx context.Context, body []byte) error {
	if err := c.applyScript(ctx, withFlush(body)); err != nil {
		return fmt.Errorf("restore: %w", err)
	}
	return nil
}

// checkScript dry-runs script.
func (c *Committer) checkScript(ctx context.Context, script []byte) error {
	return c.runStdin(ctx, script, "-c", "-f", "-")
}

// applyScript dry-runs script, then applies it as one transaction.
func (c *Committer) applyScript(ctx context.Context, script []byte) error {
	if err := c.checkScript(ctx, script); err != nil {
		return fmt.Errorf("dry-run failed: %w", err)
	}
	return c.runStdin(ctx, script, "-f", "-")
}

// bin returns the resolved nft binary path. Empty NFTPath means
// "look in $PATH".
func (c *Committer) bin() string {
	if c.NFTPath != "" {
		return c.NFTPath
	}
	return "nft"
}

// runStdin invokes nft with args and feeds `script` on stdin, capturing
// combined output and surfacing it on non-zero exit.
func (c *Committer) runStdin(ctx context.Context, script []byte, args ...string) error {
	cmd := exec.CommandContext(ctx, c.bin(), args...)
	cmd.Stdin = bytes.NewReader(script)
	out, err := cmd.CombinedOutput()
	if err == nil {
		return nil
	}
	return fmt.Errorf("%s %s: %w\n%s",
		c.bin(), strings.Join(args, " "), err,
		strings.TrimSpace(string(out)))
}

// exitDetail enriches an *exec.ExitError with its captured stderr
// (if any), so callers see what nft actually said.
func exitDetail(err error) error {
	var ee *exec.ExitError
	if errors.As(err, &ee) && len(ee.Stderr) > 0 {
		return fmt.Errorf("%w\n%s", err, strings.TrimSpace(string(ee.Stderr)))
	}
	return err
}

// run invokes nft with the supplied args, capturing combined output and
// returning it wrapped in an error on non-zero exit. Context cancellation
// kills the child.
func (c *Committer) run(ctx context.Context, args ...string) error {
	bin := c.bin()
	cmd := exec.CommandContext(ctx, bin, args...)
	out, err := cmd.CombinedOutput()
	if err == nil {
		return nil
	}
	// nft's error messages are already operator-friendly; surface them
	// verbatim alongside the exit error for the UI to display.
	return fmt.Errorf("%s %s: %w\n%s", bin, strings.Join(args, " "), err, strings.TrimSpace(string(out)))
}

// writeStagedFile serialises ops to a temp file and returns its path
// plus a cleanup function that removes the file. The caller MUST call
// cleanup; archive() copies the file into the audit dir before that.
func writeStagedFile(ops []staged.Op) (path string, cleanup func(), err error) {
	f, err := os.CreateTemp("", "nft-tui-staged-*.nft")
	if err != nil {
		return "", nil, fmt.Errorf("create staged file: %w", err)
	}
	// On any write failure: close + remove the temp file. Failures from
	// those cleanup calls are not useful to surface — the operator
	// can't act on them and the original write error is the real news.
	bail := func(werr error) (string, func(), error) {
		_ = f.Close()
		_ = os.Remove(f.Name())
		return "", nil, werr
	}
	for i, op := range ops {
		if i > 0 {
			if _, werr := f.WriteString("\n"); werr != nil {
				return bail(werr)
			}
		}
		if _, werr := f.WriteString(op.NFT()); werr != nil {
			return bail(werr)
		}
	}
	if _, werr := f.WriteString("\n"); werr != nil {
		return bail(werr)
	}
	if cerr := f.Close(); cerr != nil {
		_ = os.Remove(f.Name())
		return "", nil, cerr
	}
	path = f.Name()
	cleanup = func() { _ = os.Remove(path) }
	return path, cleanup, nil
}

// archive copies src into auditDir as audit-YYYYMMDD-HHMMSS.nft.
// The destination directory is created if missing.
func archive(src, auditDir string) (string, error) {
	if err := os.MkdirAll(auditDir, 0o700); err != nil {
		return "", fmt.Errorf("create audit dir: %w", err)
	}
	// Millisecond resolution: two commits inside the same second can't
	// collide on the audit filename. (O_EXCL would otherwise fail the
	// later commit.)
	dst := filepath.Join(auditDir,
		fmt.Sprintf("audit-%s.nft", time.Now().Format("20060102-150405.000")))
	if err := copyFile(src, dst); err != nil {
		return "", fmt.Errorf("archive audit file: %w", err)
	}
	return dst, nil
}

// copyFile is the no-frills file-copy helper used by archive.
func copyFile(src, dst string) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer func() { _ = in.Close() }()
	out, err := os.OpenFile(dst, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	if _, err := io.Copy(out, in); err != nil {
		_ = out.Close()
		_ = os.Remove(dst)
		return err
	}
	return out.Close()
}

// DefaultAuditDir returns the recommended audit directory:
// $XDG_STATE_HOME/nft-tui or $HOME/.local/state/nft-tui, or
// /var/lib/nft-tui when there is no home. Never a predictable name under
// /tmp: whoever creates that first owns our audit log.
func DefaultAuditDir() string {
	if d := os.Getenv("XDG_STATE_HOME"); d != "" {
		return filepath.Join(d, "nft-tui")
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return "/var/lib/nft-tui"
	}
	return filepath.Join(home, ".local", "state", "nft-tui")
}
