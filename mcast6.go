package main

import (
	"net"
	"net/netip"
)

// mcast6Iface is what the choice of the IPv6 multicast interface needs to know of one
// interface: its name, its flags and its addresses.
type mcast6Iface struct {
	Name  string
	Flags net.Flags
	Addrs []netip.Addr
}

// mcast6Usable reports whether IPv6 link-local multicast can work on the interface: it is
// up, multicast-capable, not loopback, not point-to-point (a VPN or tunnel such as utun
// on macOS) and has an IPv6 link-local address to send from.
func mcast6Usable(c mcast6Iface) bool {
	if c.Flags&net.FlagUp == 0 || c.Flags&net.FlagMulticast == 0 ||
		c.Flags&net.FlagLoopback != 0 || c.Flags&net.FlagPointToPoint != 0 {
		return false
	}
	for _, a := range c.Addrs {
		if a.Is6() && a.IsLinkLocalUnicast() {
			return true
		}
	}
	return false
}

// chooseMcast6Iface returns the index in ifaces of the interface IPv6 multicast should
// join on, and why, or -1 when none is usable. routeAddrs are the source addresses the
// system picks toward an off-link destination, IPv6 first: the interface that holds one
// of them carries the default route and wins when it is usable. Failing that, the first
// usable interface in system order wins.
func chooseMcast6Iface(ifaces []mcast6Iface, routeAddrs []netip.Addr) (int, string) {
	for _, ra := range routeAddrs {
		for i, c := range ifaces {
			if !mcast6Usable(c) {
				continue
			}
			for _, a := range c.Addrs {
				if a == ra {
					return i, "default route"
				}
			}
		}
	}
	for i, c := range ifaces {
		if mcast6Usable(c) {
			return i, "first non-tunnel interface with an IPv6 link-local address"
		}
	}
	return -1, "no usable interface"
}

// routeSourceAddrs returns, IPv6 first, the source address of each default route.
// Connecting a UDP socket sends no packet. Unlike primaryAddrs it keeps link-local
// addresses, so that it can only be used to find the interface, never to publish.
func routeSourceAddrs() []netip.Addr {
	var out []netip.Addr
	for _, probe := range []string{"[2001:db8::1]:9", "192.0.2.1:9"} {
		c, err := net.Dial("udp", probe)
		if err != nil {
			continue
		}
		if ua, ok := c.LocalAddr().(*net.UDPAddr); ok {
			if a, ok := netip.AddrFromSlice(ua.IP); ok && !a.Unmap().IsUnspecified() {
				out = append(out, a.Unmap())
			}
		}
		_ = c.Close()
	}
	return out
}

// systemMcast6Ifaces lists the host interfaces with their addresses, in system order.
func systemMcast6Ifaces() ([]net.Interface, []mcast6Iface) {
	ifaces, err := net.Interfaces()
	if err != nil {
		return nil, nil
	}
	out := make([]mcast6Iface, len(ifaces))
	for i, ifc := range ifaces {
		out[i] = mcast6Iface{Name: ifc.Name, Flags: ifc.Flags}
		addrs, err := ifc.Addrs()
		if err != nil {
			continue
		}
		for _, a := range addrs {
			ipnet, ok := a.(*net.IPNet)
			if !ok {
				continue
			}
			if ip, ok := netip.AddrFromSlice(ipnet.IP); ok {
				out[i].Addrs = append(out[i].Addrs, ip.Unmap())
			}
		}
	}
	return ifaces, out
}
