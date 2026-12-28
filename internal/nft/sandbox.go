package nft

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"os/exec"
	"runtime"
	"strings"

	"github.com/mdlayher/netlink"
	"golang.org/x/sys/unix"
)

// ErrNoSandbox means that no network namespace could be created to try a
// ruleset in.
var ErrNoSandbox = errors.New("can't create a network namespace to load the file in")

// inSandbox runs f in a new network namespace, where nft can load a ruleset
// without any effect on this machine. The namespace has interfaces like
// the ones here if withInterfaces is set; they lead nowhere, but rules
// can refer to them. It is gone when f returns.
//
// f must do its work on the goroutine it is called on: only that thread,
// and the processes it starts, are in the namespace.
func inSandbox(withInterfaces bool, f func() error) error {
	var interfaces []net.Interface
	if withInterfaces {
		var err error
		if interfaces, err = net.Interfaces(); err != nil {
			return err
		}
	}
	done := make(chan error, 1)
	go func() {
		// Never unlocked, so the thread ends with the goroutine instead of
		// running others in the wrong namespace.
		runtime.LockOSThread()
		if err := unix.Unshare(unix.CLONE_NEWNET); err != nil {
			done <- fmt.Errorf("%w: %w", ErrNoSandbox, err)
			return
		}
		// Without them, nft says which one it misses.
		_ = addInterfaces(interfaces)
		done <- f()
	}()
	return <-done
}

// addInterfaces creates dummies with the names and indexes of interfaces.
func addInterfaces(interfaces []net.Interface) error {
	if len(interfaces) == 0 {
		return nil
	}
	c, err := netlink.Dial(unix.NETLINK_ROUTE, nil)
	if err != nil {
		return err
	}
	defer func() { _ = c.Close() }()
	var errs []error
	for i := range interfaces {
		if interfaces[i].Name == "lo" {
			continue
		}
		ae := netlink.NewAttributeEncoder()
		ae.String(unix.IFLA_IFNAME, interfaces[i].Name)
		ae.Nested(unix.IFLA_LINKINFO, func(nae *netlink.AttributeEncoder) error {
			nae.String(unix.IFLA_INFO_KIND, "dummy")
			return nil
		})
		attrs, err := ae.Encode()
		if err != nil {
			return err
		}
		header := make([]byte, unix.SizeofIfInfomsg)
		binary.NativeEndian.PutUint32(header[4:], uint32(interfaces[i].Index)) //nolint:gosec // the kernel's own
		_, err = c.Execute(netlink.Message{
			Header: netlink.Header{
				Type:  unix.RTM_NEWLINK,
				Flags: netlink.Request | netlink.Acknowledge | netlink.Create | netlink.Excl,
			},
			Data: append(header, attrs...),
		})
		errs = append(errs, err)
	}
	return errors.Join(errs...)
}

// load runs script, or the file at path if that is nil, through nft.
func (c *Committer) load(ctx context.Context, script []byte, path string) error {
	if script != nil {
		return c.runStdin(ctx, script, "-f", "-")
	}
	cmd := exec.CommandContext(ctx, c.bin(), "-f", path)
	cmd.Dir = "/" // like systemd: includes may be relative
	if out, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("%w\n%s", err, strings.TrimSpace(string(out)))
	}
	return nil
}

// tryLoad loads a ruleset in a sandbox and calls f there. If there is no
// loading it because of its interfaces, it tries again with some.
func (c *Committer) tryLoad(ctx context.Context, before, script []byte, path string, f func() error) error {
	loaded := false
	try := func(withInterfaces bool) error {
		return inSandbox(withInterfaces, func() error {
			if err := c.runStdin(ctx, before, "-f", "-"); err != nil {
				return err
			}
			if err := c.load(ctx, script, path); err != nil {
				return err
			}
			loaded = true
			return f()
		})
	}
	err := try(false)
	if err != nil && !loaded && !errors.Is(err, ErrNoSandbox) {
		err = try(true)
	}
	return err
}
