//go:build !pprof

package main

import "errors"

// startPprof is a stub: release binaries leave the profiler out, and
// with it net/http and crypto/tls. This program usually runs as root and
// has no other use for an HTTP server.
func startPprof(string) error {
	return errors.New("not compiled in; rebuild with `go build -tags pprof ./cmd/nft-tui`")
}
