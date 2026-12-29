# nft-tui

[![ci](https://github.com/dobrevit/nft-tui/actions/workflows/ci.yml/badge.svg)](https://github.com/dobrevit/nft-tui/actions/workflows/ci.yml)
[![codecov](https://codecov.io/gh/dobrevit/nft-tui/branch/main/graph/badge.svg)](https://codecov.io/gh/dobrevit/nft-tui)
[![Go Reference](https://pkg.go.dev/badge/github.com/dobrevit/nft-tui.svg)](https://pkg.go.dev/github.com/dobrevit/nft-tui)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)

A terminal UI for **inspecting and managing nftables** on Linux, written in Go.

Inspired by `k9s`, `htop`, and Midnight Commander: a multi-pane, keyboard-driven
view of the live ruleset that lets a firewall administrator navigate from
*ruleset → table → chain → rule* without leaving the terminal, then stage and
commit changes safely.

## Status

**v1.1 is released.** The full read → edit → dry-run → commit →
snapshot → restore loop works end-to-end against the real kernel; see
[docs/06-roadmap.md](docs/06-roadmap.md#v11--released) for what v1.1
added and [docs/07-deferred.md](docs/07-deferred.md) for known
follow-ups.

## Highlights

- **Netlink read path** via [`google/nftables`](https://github.com/google/nftables): works
  without the `nft` program and is cheap enough to refresh every 2 s
- **Rules in nft's own words**: if `nft` is installed, NAT targets, sets, marks,
  `fib`, named counters and so on look exactly as in `nft list ruleset`. It is
  only run when rules change; without it a built-in renderer covers the common
  clauses
- **Live counters** refreshed every 2 s (tunable), plus an opt-in `NFT_MSG_NEW*`
  subscription that refreshes within 250 ms of any external change
- **Tree explorer + rule table** with configurable column presets, `/` filter,
  `:` global search, `y` yank to clipboard via OSC 52
- **Live monitor** (`m`) — top-N rules by pps / bps / Δpkts, per-rule
  Unicode-block sparkline over the last ~2 min
- **Staged edits** (`--write`): `a` add, `o`/`O` insert, `e` edit, `d` delete;
  `D` opens the diff page; F3 dry-runs via `nft -c`, F2 commits via `nft -f`.
  If another program changed a rule after you picked it, the commit is refused
- **Edit sets and maps**: with a set selected, `a` adds elements (type or paste
  a list), `e` changes one, `d` deletes. Mistyped addresses are caught before
  nft would look them up in the DNS
- **Move, copy and disable rules**: `J`/`K` move a rule down or up, with the list
  showing the new order before you commit; `y` and `p` copy one, `t` disables it
  in place, `C` adds or removes its counter
- **Manage tables, chains, sets and maps**: `n` creates one, `X` deletes and
  `F` flushes what is selected in the tree, `P` switches a base chain between
  accept and drop. Nothing that is still in use is deleted, and nor are rules
  that were added after you looked.
- **Form + raw editor**, F8 toggles. The form covers the common-case fields;
  raw mode handles 100% of nftables. Clauses that can't be shown (iptables-nft extensions, or
  uncommon ones if `nft` isn't installed) appear as `<…>` placeholders, which
  nft refuses, so an edit can't silently drop them
- **Automatic rollback**: every commit and restore starts a 60-second
  dead-man's switch. If you don't confirm, or nft-tui exits or loses its
  terminal first, the previous rules come back — so a bad rule can't lock you
  out over SSH
- **Snapshot / restore** via `:w <path>` / `:r <path>`; restoring requires
  `--write`
- **Undo**: `Z` takes back the last commit, `H` shows the history and can undo
  any commit in it, also after a restart. What other programs changed in the
  meantime stays
- **Save**: `W` compares the live rules with `/etc/nftables.conf`, shows the
  diff, and writes the file. The header says when they differ. Temporary bans
  and tables of other programs, such as Docker's, are left out
- **Ruleset checks**: `L` finds rules that never run because an earlier one
  takes all their packets, repeated rules, unused chains and sets, and rules
  without hits
- **Packet tracing**: `T` picks packets with a filter such as `tcp dport 22`
  and shows which rules each of them met, and which one dropped it. It uses a
  temporary table that the kernel removes when nft-tui ends
- **Audit log** in `$XDG_STATE_HOME/nft-tui/` — per-commit nft files plus a
  rolling `audit.log` with timestamp / UID / username / action / payload
- **Themes** via `--theme`: `default`, `high-contrast`, and `mono`, which uses
  no colours, only shades of gray
- **Single static binary** (`CGO_ENABLED=0`); `.deb` / `.rpm` / `tar.gz` builds
  via goreleaser; groff man page

## Quick start

Read-only inspection:

```sh
$ sudo nft-tui
```

With editing enabled:

```sh
$ sudo nft-tui -write
```

Dump the parsed ruleset (no TUI, pipe-friendly):

```sh
$ sudo nft-tui -dump | grep "dport 22"
```

As JSON, for scripts (the man page describes the format). For example, what is
in the set `blocked`:

```sh
$ sudo nft-tui -dump -json | jq -r '.tables[].sets[] | select(.name == "blocked") | .elements[].key'
```

Development without privileges, inside an unshared user/net namespace:

```sh
$ unshare -rn ./nft-tui
```

Via the prebuilt container image (multi-arch, Alpine base with
`nft` installed):

```sh
$ docker run --rm -it --net=host --cap-add=NET_ADMIN \
    ghcr.io/dobrevit/nft-tui:latest
```

`--net=host` puts nft-tui in the host's network namespace so the
netlink socket sees the real ruleset; `--cap-add=NET_ADMIN` is what
lets it issue the nf_tables syscalls.

## Install

| Source | Command |
|---|---|
| `.deb` (Debian / Ubuntu) | `sudo dpkg -i nft-tui_<ver>_linux_amd64.deb` |
| `.rpm` (Fedora / RHEL) | `sudo rpm -i nft-tui_<ver>_linux_amd64.rpm` |
| `.snap` (amd64 / arm64) | `sudo snap install --dangerous --classic nft-tui_<ver>_linux_amd64.snap` |
| Container | `docker pull ghcr.io/dobrevit/nft-tui:latest` |
| Static binary | grab the `.tar.gz` from the [release page](https://github.com/dobrevit/nft-tui/releases) and `tar xf`; copy `nft-tui` to `/usr/local/bin` |

The static binary is the lowest-friction option — `CGO_ENABLED=0`,
runs against any glibc or musl. The `.deb` and `.rpm` add the man page,
shell completions, and example config. The snap has only the binary.

To profile nft-tui, install the `nft-tui-pprof` `.deb` or `.rpm` in place
of `nft-tui`. It is the same program with the `-pprof` flag compiled in;
nothing listens unless you pass that flag.

See `nft-tui -help` and `man nft-tui` for the full reference.

## Configuration

`nft-tui` reads defaults from `$XDG_CONFIG_HOME/nft-tui/config.toml`
(or `~/.config/nft-tui/config.toml` when XDG_CONFIG_HOME is unset).
CLI flags always override; a missing default file is silent. To
point at a specific file:

```sh
nft-tui --config /etc/nft-tui/config.toml
```

A documented sample lives at [examples/config.toml](examples/config.toml)
in the source tree (and is installed at
`/usr/share/doc/nft-tui/config.toml.example` by the .deb / .rpm).

## Verifying a release

Every release artifact's SHA-256 is in `checksums.txt`, and that file
is signed with [cosign](https://docs.sigstore.dev/cosign/overview/)
via GitHub Actions OIDC (keyless — no public keys to chase). To
verify before installing:

```sh
# 1. Download the release artifacts:
#    nft-tui_<version>_linux_amd64.tar.gz
#    checksums.txt
#    checksums.txt.sigstore.json

# 2. Verify the signature against the GitHub workflow identity.
cosign verify-blob \
  --certificate-identity-regexp 'https://github.com/dobrevit/nft-tui' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  --bundle checksums.txt.sigstore.json \
  checksums.txt

# 3. Verify the artifact against the (now-trusted) checksum.
sha256sum --check --ignore-missing checksums.txt
```

Releases up to v1.0.6 ship `checksums.txt.sig` and `checksums.txt.pem`
instead of the bundle; for those, replace `--bundle …` with
`--cert checksums.txt.pem --signature checksums.txt.sig`.

Each archive and binary also ships an SPDX-JSON SBOM
(`<artifact>.sbom.json`) for downstream scanners.

## Build

```sh
make build         # → ./nft-tui (static, CGO disabled)
make test          # unit tests
make integration   # integration tests inside unshare -rn (needs nft binary)
make install       # → $PREFIX/bin/nft-tui + $PREFIX/share/man/man1/nft-tui.1
```

For release tagging, push a `vX.Y.Z` tag and run `goreleaser release --clean`
(see `.goreleaser.yaml`).

## Quick links

- [Product brief](docs/01-product-brief.md) — who, what, why
- [Architecture](docs/02-architecture.md) — netlink reads, `nft -f` writes
- [Screen designs](docs/03-screens.md) — ASCII mockups of every view
- [Keybindings](docs/04-keybindings.md) — the keymap, in one page
- [Data model](docs/05-data-model.md) — how nftables maps to UI state
- [Roadmap](docs/06-roadmap.md) — phased delivery (all phases shipped)
- [Deferred work](docs/07-deferred.md) — what was punted and why

## Contributing

Bug reports, patches, and ideas are welcome — see
[CONTRIBUTING.md](CONTRIBUTING.md) for the local dev loop, code
conventions, commit-message style, and how to report security issues
privately (`devops@dobrev.it`).

## License

[MIT](LICENSE) — see the `LICENSE` file for the full text.

## Non-goals

- A configuration generator for people who don't already know nftables. The
  audience is admins who *can* write `nft` by hand but want a faster way to
  inspect, diff, and edit a running ruleset.
- A `firewalld` / `ufw` replacement. We target raw nftables; higher-level
  abstractions are out of scope.
- A daemon. `nft-tui` is a short-lived interactive process. Persistent rule
  storage is whatever the OS already does (`/etc/nftables.conf`, systemd): `W`
  writes that file, and the OS loads it at boot.
- Multi-host fanout. If you want to manage 50 routers at once, use Ansible to
  push `nft` files; this tool is one host at a time.
