package main

import (
	"net"
	"net/netip"
	"strings"
	"testing"
)

const (
	upMcast = net.FlagUp | net.FlagMulticast | net.FlagBroadcast
	tunnel  = net.FlagUp | net.FlagMulticast | net.FlagPointToPoint
)

func addrs(ss ...string) []netip.Addr {
	out := make([]netip.Addr, len(ss))
	for i, s := range ss {
		out[i] = netip.MustParseAddr(s)
	}
	return out
}

// laptopIfaces is the order macOS lists them on a laptop with Tailscale and a VPN: the
// tunnels come before the wired interface that carries the default route, and en0 (Wi-Fi,
// not joined) has no IPv6 at all.
var laptopIfaces = []mcast6Iface{
	{Name: "lo0", Flags: net.FlagUp | net.FlagLoopback | net.FlagMulticast, Addrs: addrs("127.0.0.1", "::1", "fe80::1")},
	{Name: "utun0", Flags: tunnel, Addrs: addrs("fe80::a:1")},
	{Name: "en0", Flags: upMcast},
	{Name: "awdl0", Flags: net.FlagMulticast | net.FlagBroadcast, Addrs: addrs("fe80::b:2")},
	{Name: "llw0", Flags: upMcast, Addrs: addrs("fe80::b:2")},
	{Name: "utun1", Flags: tunnel, Addrs: addrs("100.101.102.103", "fe80::c:3", "fd7a:115c:a1e0::1")},
	{Name: "en6", Flags: upMcast, Addrs: addrs("192.0.2.20", "fe80::d:4")},
}

func TestMulticast6JoinsOnTheDefaultRouteInterfaceNeverOnATunnel(t *testing.T) {
	cases := []struct {
		name   string
		ifaces []mcast6Iface
		route  []netip.Addr
		want   string
		why    string
	}{
		{"the IPv4 default route wins over the tunnels listed before it",
			laptopIfaces, addrs("192.0.2.20"), "en6", "default route"},
		{"an IPv6 default route through a tunnel is passed over for the next default route",
			laptopIfaces, addrs("fd7a:115c:a1e0::1", "192.0.2.20"), "en6", "default route"},
		{"a default route through a tunnel only falls back to a non-tunnel interface",
			laptopIfaces, addrs("100.101.102.103"), "llw0", "first non-tunnel interface with an IPv6 link-local address"},
		{"a default-route interface without IPv6 falls back",
			[]mcast6Iface{
				{Name: "utun0", Flags: tunnel, Addrs: addrs("fe80::1:2")},
				{Name: "en0", Flags: upMcast, Addrs: addrs("10.0.0.5")},
				{Name: "en1", Flags: upMcast, Addrs: addrs("fe80::aa:bb")},
			}, addrs("10.0.0.5"), "en1", "first non-tunnel interface with an IPv6 link-local address"},
		{"no default route: the first non-tunnel interface with a link-local address",
			laptopIfaces, nil, "llw0", "first non-tunnel interface with an IPv6 link-local address"},
		{"mac mini order: en0 first and on the default route",
			[]mcast6Iface{
				{Name: "lo0", Flags: net.FlagUp | net.FlagLoopback | net.FlagMulticast, Addrs: addrs("::1", "fe80::1")},
				{Name: "en0", Flags: upMcast, Addrs: addrs("192.168.1.30", "fe80::c:d", "2001:db8::30")},
				{Name: "utun0", Flags: tunnel, Addrs: addrs("fe80::e:f")},
			}, addrs("2001:db8::30", "192.168.1.30"), "en0", "default route"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			i, why := chooseMcast6Iface(tc.ifaces, tc.route)
			if i < 0 {
				t.Fatalf("no interface chosen (%s), want %s", why, tc.want)
			}
			if got := tc.ifaces[i].Name; got != tc.want || why != tc.why {
				t.Fatalf("chose %s (%s), want %s (%s)", got, why, tc.want, tc.why)
			}
		})
	}
}

func TestMulticast6ChoosesNothingWhenOnlyTunnelsHaveIPv6(t *testing.T) {
	ifaces := []mcast6Iface{
		{Name: "lo0", Flags: net.FlagUp | net.FlagLoopback | net.FlagMulticast, Addrs: addrs("::1", "fe80::1")},
		{Name: "utun0", Flags: tunnel, Addrs: addrs("fe80::1:2")},
		{Name: "en0", Flags: upMcast, Addrs: addrs("192.0.2.20")},
		{Name: "en1", Flags: net.FlagUp | net.FlagBroadcast, Addrs: addrs("fe80::aa:bb")},
		{Name: "en2", Flags: net.FlagMulticast | net.FlagBroadcast, Addrs: addrs("fe80::cc:dd")},
	}
	if i, why := chooseMcast6Iface(ifaces, addrs("192.0.2.20")); i >= 0 {
		t.Fatalf("chose %s (%s), want none", ifaces[i].Name, why)
	}
}

func TestMulticast6JoinsOnTheInterfaceTheAddressNames(t *testing.T) {
	n, err := NewNode("127.0.0.1:0", nil)
	if err != nil {
		t.Fatal(err)
	}
	defer n.Conn.Close()
	err = n.EnableMulticast6("[ff02::7357%nosuchif0]:17399")
	if err == nil {
		n.Mcast6Conn.Close()
		t.Fatalf("joined on %s, want an error naming nosuchif0", n.Mcast6Addr)
	}
	if !strings.Contains(err.Error(), "nosuchif0") {
		t.Fatalf("error %q does not name nosuchif0", err)
	}
}
