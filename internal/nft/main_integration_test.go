//go:build integration

package nft

import (
	"fmt"
	"os"
	"testing"
)

// These tests replace the whole ruleset and drop traffic, so they don't run
// in the network namespace of the machine. Without privileges they can't,
// and then can't read that link either.
func TestMain(m *testing.M) {
	host, err := os.Readlink("/proc/1/ns/net")
	if own, _ := os.Readlink("/proc/self/ns/net"); err == nil && own == host {
		fmt.Fprintln(os.Stderr, "refusing to replace this machine's ruleset; use scripts/integration.sh")
		os.Exit(1)
	}
	os.Exit(m.Run())
}
