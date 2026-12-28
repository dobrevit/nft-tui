module github.com/dobrevit/nft-tui

// `go` is the supported floor — bumped by `go mod tidy` to match what
// our dependencies actually need. `toolchain` pins the version CI
// builds with; Go ≥ 1.21 auto-downloads it on first invocation so
// contributor laptops and the release VM stay byte-for-byte aligned.
go 1.26.0

toolchain go1.26.12

require (
	github.com/BurntSushi/toml v1.6.0
	github.com/gdamore/tcell/v2 v2.13.10
	github.com/google/nftables v0.3.1-0.20261118114458-97a5c85e1ae2
	github.com/mdlayher/netlink v1.11.2
	github.com/rivo/tview v0.42.0
	golang.org/x/sys v0.51.0
)

require (
	github.com/gdamore/encoding v1.0.1 // indirect
	github.com/google/go-cmp v0.7.0 // indirect
	github.com/lucasb-eyer/go-colorful v1.5.0 // indirect
	github.com/mdlayher/socket v0.8.0 // indirect
	github.com/rivo/uniseg v0.4.7 // indirect
	golang.org/x/net v0.65.0 // indirect
	golang.org/x/sync v0.25.0 // indirect
	golang.org/x/term v0.49.0 // indirect
	golang.org/x/text v0.45.0 // indirect
)
