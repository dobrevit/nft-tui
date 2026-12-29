package nft

import (
	"slices"
	"testing"

	"github.com/google/nftables"
	"github.com/mdlayher/netlink"
	"golang.org/x/sys/unix"

	"github.com/dobrevit/nft-tui/internal/model"
)

func TestHookName(t *testing.T) {
	for _, tc := range []struct {
		family model.Family
		hook   uint32
		want   string
	}{
		{model.FamilyIP, unix.NF_INET_PRE_ROUTING, "prerouting"},
		{model.FamilyIP6, unix.NF_INET_LOCAL_IN, "input"},
		{model.FamilyBridge, unix.NF_INET_FORWARD, "forward"},
		{model.FamilyINet, unix.NF_INET_LOCAL_OUT, "output"},
		{model.FamilyINet, unix.NF_INET_POST_ROUTING, "postrouting"},
		{model.FamilyINet, 5, "ingress"},
		{model.FamilyNetdev, unix.NF_NETDEV_INGRESS, "ingress"},
		{model.FamilyNetdev, unix.NF_NETDEV_EGRESS, "egress"},
		{model.FamilyARP, 0, "input"},
		{model.FamilyARP, 1, "output"},
		{model.FamilyNetdev, 2, "hook<2>"},
		{model.FamilyIP, 1<<32 - 1, "hook<4294967295>"},
	} {
		if got := hookName(tc.family, tc.hook); got != tc.want {
			t.Errorf("%s %d: got %q, want %q", tc.family, tc.hook, got, tc.want)
		}
	}
}

func TestParseChain(t *testing.T) {
	name := func(kind uint16, s string) netlink.Attribute {
		return netlink.Attribute{Type: kind, Data: append([]byte(s), 0)}
	}
	nested := func(kind uint16, in ...netlink.Attribute) netlink.Attribute {
		b, err := netlink.MarshalAttributes(in)
		if err != nil {
			t.Fatal(err)
		}
		return netlink.Attribute{Type: kind | unix.NLA_F_NESTED, Data: b}
	}
	for what, tc := range map[string]struct {
		hook []netlink.Attribute
		want []string
	}{
		"no device": {nil, nil},
		"one": {[]netlink.Attribute{
			name(unix.NFTA_HOOK_DEV, "eth0"), nested(nftaHookDevs, name(nftaDeviceName, "eth0")),
		}, []string{"eth0"}},
		"one, before Linux 5.5": {[]netlink.Attribute{name(unix.NFTA_HOOK_DEV, "eth0")}, []string{"eth0"}},
		"some and a wildcard": {[]netlink.Attribute{
			nested(nftaHookDevs, name(nftaDeviceName, "eth0"), name(nftaDevicePrefix, "wlan"), name(nftaDeviceName, "eth1")),
		}, []string{"eth0", "eth1", "wlan*"}},
	} {
		attrs, err := netlink.MarshalAttributes([]netlink.Attribute{
			name(unix.NFTA_CHAIN_TABLE, "t"), name(unix.NFTA_CHAIN_NAME, "c"), nested(unix.NFTA_CHAIN_HOOK, tc.hook...),
			{Type: nftaChainUserdata, Data: []byte("\x00\x04a\x1bb\x00")},
		})
		if err != nil {
			t.Fatal(err)
		}
		key, d, err := parseChain(append([]byte{byte(nftables.TableFamilyNetdev), 0, 0, 0}, attrs...))
		if err != nil {
			t.Fatalf("%s: %v", what, err)
		}
		if key != (objectKey{model.FamilyNetdev, "t", "c"}) || d.comment != "ab" || !slices.Equal(d.devices, tc.want) {
			t.Errorf("%s: got %v %+v, want devices %q", what, key, d, tc.want)
		}
	}
}
