// Package dump writes the ruleset for other programs and for pipes, as text
// or JSON.
package dump

import (
	"bufio"
	"fmt"
	"io"
	"strings"

	"github.com/dobrevit/nft-tui/internal/model"
)

// Text writes a flat summary, meant for people and grep.
func Text(w io.Writer, rs *model.Ruleset) error {
	b := bufio.NewWriter(w) // keeps the first error for Flush
	fmt.Fprintf(b, "# ruleset fetched at %s — %d tables\n", rs.FetchedAt.Format("15:04:05"), len(rs.Tables))
	for _, t := range rs.Tables {
		fmt.Fprintf(b, "table %s %s\n", t.Family, model.Printable(t.Name))
		for _, c := range t.Chains {
			textChain(b, c)
		}
		for _, f := range t.FlowTables {
			fmt.Fprintf(b, "  flowtable %s { hook %s priority %d; devices = { %s }; }\n",
				model.Printable(f.Name), f.Hook, f.Priority, model.Printable(strings.Join(f.Devices, ", ")))
		}
		for _, s := range t.Sets {
			if s.IsMap {
				fmt.Fprintf(b, "  map %s { type %s : %s; %d elements }\n",
					model.Printable(s.Name), s.KeyType, s.DataType, len(s.Elements))
			} else {
				fmt.Fprintf(b, "  set %s { type %s; %d elements }\n",
					model.Printable(s.Name), s.KeyType, len(s.Elements))
			}
		}
	}
	return b.Flush()
}

func textChain(w io.Writer, c *model.Chain) {
	if c.IsBase {
		devices := ""
		if len(c.Devices) > 0 {
			devices = " devices = { " + model.Printable(strings.Join(c.Devices, ", ")) + " }"
		}
		fmt.Fprintf(w, "  chain %s { type %s hook %s%s priority %d; policy %s; }\n",
			model.Printable(c.Name), c.Type, c.Hook, devices, c.Priority, c.Policy)
	} else {
		fmt.Fprintf(w, "  chain %s {}\n", model.Printable(c.Name))
	}
	for _, r := range c.Rules {
		if r.Counter.Present {
			fmt.Fprintf(w, "    [%d] %s   # pkts=%d bytes=%d\n",
				r.Handle, r.NFT, r.Counter.Packets, r.Counter.Bytes)
		} else {
			fmt.Fprintf(w, "    [%d] %s\n", r.Handle, r.NFT)
		}
	}
}
