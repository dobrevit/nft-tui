//go:build !pprof

package main

import "errors"

// startPprof is a stub: only the nft-tui-pprof packages have the profiler,
// and with it net/http and crypto/tls. This program usually runs as root and
// has no other use for an HTTP server.
func startPprof(string) error {
	return errors.New("not compiled in; install the nft-tui-pprof package or rebuild with `go build -tags pprof ./cmd/nft-tui`")
}
