//go:build pprof

package main

import (
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	_ "net/http/pprof" //nolint:gosec // G108: only in -tags pprof builds, loopback only
	"time"
)

// startPprof serves net/http/pprof on addr, which must be a loopback IP:
// heap dumps of this process contain the whole ruleset, and there is no
// authentication. Any local user can still connect.
func startPprof(addr string) error {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return err
	}
	if ip := net.ParseIP(host); ip == nil || !ip.IsLoopback() {
		return fmt.Errorf("%q is not a loopback IP address", host)
	}
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return err
	}
	slog.Warn("pprof endpoint enabled", "addr", addr)
	srv := &http.Server{ReadHeaderTimeout: 5 * time.Second}
	go func() {
		if err := srv.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
			slog.Error("pprof listener failed", "addr", addr, "err", err.Error())
		}
	}()
	return nil
}
