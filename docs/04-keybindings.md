# Keybindings

vim-style by default, with function-key shortcuts for actions that take a
hand off the home row. Discoverable via `?` from any screen, and documented
in `man nft-tui`.

## Global

| Key       | Action                                       |
|-----------|----------------------------------------------|
| `?`       | Help overlay (toggle)                        |
| `q`       | Quit                                         |
| `Ctrl-C`  | Hard quit                                    |
| `Tab`     | Cycle pane focus (tree ↔ rules)              |
| `Esc`     | Back / close modal                           |
| `:`       | Global search OR `:w <path>` / `:r <path>`   |
| `/`       | Filter current rule list                     |
| `y`       | Yank selected rule's nft syntax (OSC 52)     |
| `R`       | Full reload                                  |
| `m`       | Live monitor                                 |
| `D`       | Diff / commit page                           |
| `Z`       | Undo the last commit                         |
| `H`       | History of commits                           |
| `W`       | Compare with the saved ruleset, and save     |
| `L`       | Check the ruleset for rules and sets that do nothing |
| `T`       | Trace packets through the rules              |
| `c`       | Cycle rule-list column preset                |

## Tree (left pane)

| Key             | Action                              |
|-----------------|-------------------------------------|
| `j` / `↓`       | Move down                           |
| `k` / `↑`       | Move up                             |
| `h` / `←`       | Collapse node / move to parent      |
| `l` / `→`       | Expand node                         |
| `Enter`         | Open node in right pane             |
| `g` / `G`       | Top / bottom                        |

## Tables, chains, sets and maps (requires `--write`)

These act on what is selected in the tree, whichever pane has the focus.

| Key | Action                                                                   |
|-----|--------------------------------------------------------------------------|
| `n` | Create a chain, base chain, set or map in the selected table, or a table |
| `X` | Stage a delete of the selected table, chain, set or map with all it holds |
| `F` | Stage a flush: delete all rules in the table or chain, or all elements of the set or map |
| `P` | Switch the policy of the selected base chain between accept and drop     |

A chain or set that rules or map entries still use can't be deleted; the
status line names them. If rules in a table or chain are added, changed or
removed after you staged its delete or flush, the commit is refused. Rules can
be added to a new chain once it is committed.

## Rule list (right pane, requires `--write` for edits)

| Key       | Action                                              |
|-----------|-----------------------------------------------------|
| `j` / `k` | Move row                                            |
| `a`       | Add (append) rule to the current chain              |
| `o` / `O` | Insert AFTER / BEFORE the selected rule             |
| `e`       | Edit (replace) the selected rule                    |
| `d`       | Stage a delete of the selected rule                 |
| `J` / `K` | Move the selected rule down / up in its chain       |
| `t`       | Disable the selected rule, or enable it again       |
| `C`       | Give the selected rule a counter, or remove it      |
| `y`       | Copy the rule, also to the clipboard via OSC 52     |
| `p`       | Put the copied rule after the selected one, in any chain, by way of the editor |

The list shows rules in the order they will have. Marks tell what is staged:
`↕` moved, `~` changed, `-` deleted; `off` is a disabled rule.

nft has no way to disable a rule, so `t` puts `iifname "nft-tui:off"` in front
of it. No interface can have that name, so the rule matches nothing, but keeps
its place and its counter, also in a saved ruleset.

Moving a rule deletes it and adds it elsewhere in one transaction. Its counter
is written back as it was when you staged the move; quotas and rate limits
start over.

## Set or map (right pane, requires `--write` for edits)

| Key       | Action                                                    |
|-----------|-----------------------------------------------------------|
| `j` / `k` | Move row                                                  |
| `a`       | Add elements: one per line or comma-separated; lines starting with `#` are ignored |
| `e`       | Change the selected element (deletes it and adds the new one in one transaction; its counter and timeout restart) |
| `d`       | Stage a delete of the selected element and move to the next |
| `y`       | Yank the element via OSC 52                               |
| `/`       | Filter by element, value or comment                       |

In the dialog, `F5` stages, `F6` stages and opens the diff page, `Esc` cancels.
Sets that are part of a rule (`tcp dport { 22, 80 }`) are changed by editing
the rule.

## Editor page

| Key         | Action                                            |
|-------------|---------------------------------------------------|
| `Tab`       | Next field (between body, comment, form fields)   |
| `F5`        | Stage and close                                   |
| `F6`        | Stage and open the diff page                      |
| `F8`        | Toggle between form view and raw-nft TextArea     |
| `Esc`       | Cancel                                            |

## Diff / commit page

| Key       | Action                                              |
|-----------|-----------------------------------------------------|
| `j` / `k` | Move within the summary                             |
| `u`       | Unstage last change                                 |
| `U`       | Unstage all                                         |
| `F3`      | Dry-run via `nft -c -f`                             |
| `F2`      | Commit via `nft -f` (opens Apply/Cancel modal,      |
|           | enabled only after a passing F3), then confirm      |
|           | within 60 seconds — see dead-man's switch below     |
| `Esc`     | Back to the explorer                                |

## Undo and history

`Z` stages the opposite of what the last commit did and opens the diff page:
review, `F3`, `F2` and confirm as for any commit. Press `Z` again afterwards to
undo the commit before that. `H` lists all commits; `Enter` undoes the selected
one. To redo a commit, undo its undo there.

Only what the commit did is taken back. Changes that other programs made since,
such as bans added to a set, stay; but if they changed the very rules, elements
or chains in question, the undo is refused and says why.

- Rules take their current counter values with them. Quotas, rate limits and
  the timeouts of elements start over.
- Undoing the creation of a set deletes it with all elements it has by then.
- A base chain that is recreated runs after others with the same priority.
- Undoing a restore (`:r`) puts back the whole ruleset from before it, and asks
  first. The same file is there for commits that can't be undone.
- Commits made before v1.1 can't be undone.

## Saving

Changes to the live ruleset are gone after a reboot unless they are saved to
the file that is loaded at boot: `/etc/nftables.conf`, or the one given with
`-save-file`. The header says `differs from saved` while the two differ.

`W` (or `:w` without a path) shows which tables differ and how.

| Key       | Action                                                      |
|-----------|-------------------------------------------------------------|
| `Space`   | Choose what goes in the file for the selected table: the live version, the old one, or nothing |
| `F2`      | Save, after a confirmation; needs `--write`                 |
| `R`       | Compare again                                               |
| `Tab`     | Switch between the list and the diff                        |
| `Esc`     | Back                                                        |

- Counter values and elements that expire, such as bans by fail2ban, are
  neither compared nor saved.
- Tables of iptables-nft, Docker, libvirt, firewalld and fail2ban are left out
  unless you choose otherwise: these programs create them themselves. Tables
  that you leave out are remembered in the file.
- The file is written as nft lists the ruleset. Comments, variables and
  includes in it are lost; the page says how many. A copy of the old file is
  kept in the audit directory.
- If the file had `flush ruleset`, it still does. If not, loading it replaces
  only the tables in it.
- Before it is written, nft loads the new file in a network namespace of its
  own, to see that the result is the same. That needs `CAP_SYS_ADMIN`.
- The page warns if `nftables.service` isn't enabled, and if the rules name
  interfaces that have to exist when the file is loaded.

## Ruleset checks

`L` lists what in the live ruleset does nothing, and why:

| Found          | Meaning                                                        |
|----------------|----------------------------------------------------------------|
| `never runs`   | An earlier rule takes every packet that this one matches, and does something else with it. Often a mistake in the order |
| `redundant`    | The same, but the earlier rule has the same verdict            |
| `repeated`     | The same rule is in the chain twice                            |
| `unused chain` | No base chain leads there                                      |
| `unused set`   | No rule uses this set or map                                   |
| `no hits`      | The rule has a counter, which is still zero                    |

| Key       | Action                                                      |
|-----------|-------------------------------------------------------------|
| `Enter`   | Go to the rule, chain or set                                |
| `b`       | Go to the earlier rule that is the reason                   |
| `Space`   | Hide or show the rules without hits                         |
| `Tab`     | Switch between the list and the explanation                 |
| `Esc`     | Back                                                        |

- The checks know addresses, networks, ports, ranges, lists, interfaces with
  wildcards, connection states and more: `ip saddr 10.0.0.0/8 drop` makes
  `ip saddr 10.1.2.3 tcp dport 22 accept` a rule that never runs. They also
  follow jumps, and notice when a rule in between changes a mark or a set.
- They would rather miss something than report a rule that has an effect.
  Rules with rate limits, `ct count`, iptables extensions and other things
  they don't analyse aren't blamed for anything. They don't notice if several
  earlier rules together take all packets, or one in another chain.
- `no hits` may just mean that it hasn't happened yet. Counters start at zero
  when the ruleset is loaded. Rules without a counter can't be judged; `C`
  adds one.
- Nothing is changed. To remove a rule, go there and press `d`.

## Packet tracing

`T` shows what happens to packets, and why. Type a filter as in a rule, such as
`tcp dport 22`, `ip saddr 10.0.0.0/8 udp dport 53` or `iifname "eth0"`, or
nothing for any packets, and press `Enter`. For each packet you get the rules
that matched it, chain by chain, with their verdicts, and the policies it met.
If NAT changed its addresses on the way, that is shown too.

| Key       | Action                                                      |
|-----------|-------------------------------------------------------------|
| `Enter`   | In the filter: start; on a packet: go to its steps; on a step: go to that rule in the explorer |
| `Space`   | Pause / resume                                              |
| `Tab`     | Switch between the filter, the packets and the steps        |
| `Esc`     | Stop and go back; `T` shows the last packets again          |

- While it runs, there is a table `inet nft_tui_trace_<pid>` with rules that
  mark the packets (`meta nftrace set 1`). It changes nothing about what is
  accepted or dropped, and a filter that would do more than match is refused.
  The kernel removes the table when nft-tui ends, even if it is killed. It is
  never saved, and nft-tui leaves it out of the tree.
- That needs `--write` and Linux 5.12. In read-only mode, `T` shows only the
  packets that your own rules mark.
- At most 10 packets per second coming in and 10 sent by this host are picked,
  so on a busy machine use a filter that is as narrow as you can make it. The
  last 200 are kept.
- `accept` means that no rule or policy dropped the packet. It may still be lost
  elsewhere: no route, or nobody listening.
- A packet over `lo` is seen twice, once as sent and once as received.
- Packets are picked before all other rules, and before connection tracking
  unless the filter uses `ct`. So the filter sees addresses as they are before
  NAT, and can't use `oifname` for forwarded packets.
- IPv4 and IPv6 only: bridge, ARP and netdev chains aren't covered.

## Live monitor

| Key       | Action                                |
|-----------|---------------------------------------|
| `s`       | Cycle sort metric (pps / bps / Δpkts) |
| `p`       | Pause / resume                        |
| `j` / `k` | Move row (updates the sparkline)      |
| `Esc`     | Back to the explorer                  |

## Dead-man's switch (after a commit or restore)

| Key   | Action                                         |
|-------|------------------------------------------------|
| `Y`   | Keep the new ruleset (for a restore: also applies it) |
| `Esc` | Cancel / roll back to the previous state       |
| —     | 60-second timeout, or nft-tui exiting, auto-rolls-back |

## Command line (`:` prefix)

| Command             | Action                                              |
|---------------------|-----------------------------------------------------|
| `:w`                | Compare with the saved ruleset, like `W`            |
| `:w <path>`         | Snapshot the live ruleset to `<path>`               |
| `:write <path>`     | (long form)                                         |
| `:r <path>`         | Restore from snapshot (60-second dead-man's switch); needs `--write` |
| `:read <path>`      | (long form)                                         |
| `:restore <path>`   | (long form)                                         |
| Anything else       | Treated as a global-search query                    |

Paths starting with `~/` are expanded against `$HOME`.

## Commands not yet implemented

These were listed in the original Phase 1 keymap but didn't ship in v1.0
(left out because the existing affordances cover the use case):

- `Ctrl-G` regex search — `/` already does case-insensitive substring,
  which has been enough for our test rulesets
- `F1` help — `?` does the job
- `F12` theme cycle — themes are picked at startup via `--theme`
- `:e <path>` external-editor pivot
- `:commit`, `:reload`, `:set monitor on`
- Live-monitor: `+`/`-` interval, `f` chain filter

If you need any of these, open an issue.
