package nft

import (
	"fmt"
	"slices"

	"github.com/google/nftables/userdata"
	"github.com/mdlayher/netlink"
	"golang.org/x/sys/unix"

	"github.com/dobrevit/nft-tui/internal/model"
)

// Attributes x/sys/unix lacks.
const (
	nftaTableUserdata = 6  // NFTA_TABLE_USERDATA
	nftaChainUserdata = 12 // NFTA_CHAIN_USERDATA
	nftaHookDevs      = 4  // NFTA_HOOK_DEVS
	nftaDeviceName    = 1  // NFTA_DEVICE_NAME
	nftaDevicePrefix  = 2  // NFTA_DEVICE_PREFIX
)

// details is what google/nftables doesn't tell of a table or chain.
type details struct {
	comment string
	devices []string // that a base chain is attached to
}

// dumpDetails reads the details of all tables and chains.
func dumpDetails() (map[objectKey]details, error) {
	c, err := netlink.Dial(unix.NETLINK_NETFILTER, nil)
	if err != nil {
		return nil, fmt.Errorf("open netlink: %w", err)
	}
	defer func() { _ = c.Close() }()

	out := map[objectKey]details{}
	tables, err := dump(c, unix.NFT_MSG_GETTABLE)
	if err != nil {
		return nil, fmt.Errorf("dump tables: %w", err)
	}
	for _, m := range tables {
		var (
			key objectKey
			d   details
		)
		key.family, err = decode(m.Data, func(ad *netlink.AttributeDecoder) {
			switch ad.Type() {
			case unix.NFTA_TABLE_NAME:
				key.name = ad.String()
			case nftaTableUserdata:
				d.comment = commentIn(ad.Bytes())
			}
		})
		if err != nil {
			return nil, fmt.Errorf("decode table: %w", err)
		}
		out[key] = d
	}
	chains, err := dump(c, unix.NFT_MSG_GETCHAIN)
	if err != nil {
		return nil, fmt.Errorf("dump chains: %w", err)
	}
	for _, m := range chains {
		key, d, err := parseChain(m.Data)
		if err != nil {
			return nil, fmt.Errorf("decode chain: %w", err)
		}
		out[key] = d
	}
	return out, nil
}

func parseChain(data []byte) (key objectKey, d details, err error) {
	key.family, err = decode(data, func(ad *netlink.AttributeDecoder) {
		switch ad.Type() {
		case unix.NFTA_CHAIN_TABLE:
			key.table = ad.String()
		case unix.NFTA_CHAIN_NAME:
			key.name = ad.String()
		case nftaChainUserdata:
			d.comment = commentIn(ad.Bytes())
		case unix.NFTA_CHAIN_HOOK:
			ad.Nested(func(hook *netlink.AttributeDecoder) error {
				var err error
				d.devices, err = hookDevices(hook)
				return err
			})
		}
	})
	return key, d, err
}

// hookDevices reads the devices of a hook. The kernel names a single one
// twice: alone, for old programs, and in the list.
func hookDevices(hook *netlink.AttributeDecoder) ([]string, error) {
	var (
		single string
		list   []string
	)
	for hook.Next() {
		switch hook.Type() {
		case unix.NFTA_HOOK_DEV:
			single = hook.String()
		case nftaHookDevs:
			hook.Nested(func(devs *netlink.AttributeDecoder) error {
				for devs.Next() {
					switch devs.Type() {
					case nftaDeviceName:
						list = append(list, devs.String())
					case nftaDevicePrefix:
						list = append(list, devs.String()+"*")
					}
				}
				return nil
			})
		}
	}
	if list == nil && single != "" {
		list = []string{single}
	}
	slices.Sort(list) // the kernel has them in no particular order
	return list, hook.Err()
}

// commentIn returns the comment in the user data of a table or chain. Any
// program can put anything there, see model.Printable.
func commentIn(data []byte) string {
	s, _ := userdata.GetString(data, userdata.TypeComment)
	return model.Printable(s)
}

// hookName returns nft's name of a hook. What the numbers mean depends on
// the family.
func hookName(f model.Family, hook uint32) string {
	names := []string{"prerouting", "input", "forward", "output", "postrouting", "ingress"}
	switch f {
	case model.FamilyNetdev:
		names = []string{"ingress", "egress"}
	case model.FamilyARP:
		names = []string{"input", "output", "forward"}
	}
	if int64(hook) < int64(len(names)) {
		return names[hook]
	}
	return fmt.Sprintf("hook<%d>", hook)
}
