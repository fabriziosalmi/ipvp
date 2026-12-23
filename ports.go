package main

import (
	"fmt"
	"strings"
)

// ServiceDefault defines an optional preferred port and transport for a well-known IPVP service name.
// These are convenience defaults only: the authoritative port and protocol are always read
// from the signed ServiceRecord.
//
// The defaults (5354, 7356-7370, 7380) are not assigned to IPVP by IANA and some overlap IANA
// registrations (7300-7359 swx, 7365 lcm-server, 5354 mdnsresponder IPC). They avoid system
// ports (<1024), mDNS (5353), and common dev ports (3000/8080).
type ServiceDefault struct {
	Name        string
	Port        uint16
	Proto       byte
	Description string
	Plane       string // "control" | "local" | "service"
}

var WellKnownServices = []ServiceDefault{
	// Control & local infrastructure plane
	{Name: "ctrl", Port: DefaultCtrlPort, Proto: ProtoUDP, Plane: "control", Description: "IPVP UDP control plane (Kademlia/gossip)"},
	{Name: "relay", Port: 7359, Proto: ProtoUDP, Plane: "control", Description: "Optional blind WAN relay for nodes behind NAT"},
	{Name: "dns", Port: 5354, Proto: ProtoUDP, Plane: "local", Description: "Local *.ipvp DNS bridge (avoids mDNS 5353)"},
	{Name: "metrics", Port: 7358, Proto: ProtoTCP, Plane: "local", Description: "Local /status (JSON) and /metrics (Prometheus)"},
	{Name: "proxy", Port: 7380, Proto: ProtoTCP, Plane: "local", Description: "Local HTTP/CONNECT pinned proxy for *.ipvp"},

	// Optional preferred application service ports (always overridable in the signed record)
	{Name: "web", Port: 7360, Proto: ProtoTLSTCP, Plane: "service", Description: "Web UI / pages"},
	{Name: "api", Port: 7361, Proto: ProtoTLSTCP, Plane: "service", Description: "REST / JSON API"},
	{Name: "ws", Port: 7362, Proto: ProtoTLSTCP, Plane: "service", Description: "WebSocket / event stream"},
	{Name: "mcp", Port: 7363, Proto: ProtoTLSTCP, Plane: "service", Description: "MCP / agent-to-agent endpoint"},
	{Name: "auth", Port: 7364, Proto: ProtoTLSTCP, Plane: "service", Description: "Identity / delegation / token service"},
	{Name: "git", Port: 7365, Proto: ProtoTLSTCP, Plane: "service", Description: "Git repository endpoint"},
	{Name: "files", Port: 7366, Proto: ProtoQUIC, Plane: "service", Description: "File / blob transfer"},
	{Name: "chat", Port: 7367, Proto: ProtoTLSTCP, Plane: "service", Description: "Messaging / notifications"},
	{Name: "media", Port: 7368, Proto: ProtoQUIC, Plane: "service", Description: "Audio / video streaming"},
	{Name: "mail", Port: 7369, Proto: ProtoTLSTCP, Plane: "service", Description: "Mail / inbox service"},
	{Name: "db", Port: 7370, Proto: ProtoTLSTCP, Plane: "service", Description: "Internal database / KV store"},
}

// PreferredService looks up an optional preferred port/proto default for a service label.
func PreferredService(name string) (ServiceDefault, bool) {
	key := strings.ToLower(strings.TrimSpace(name))
	for _, s := range WellKnownServices {
		if s.Name == key {
			return s, true
		}
	}
	return ServiceDefault{}, false
}

func cmdPorts() {
	printSection("IPVP preferred port registry")
	fmt.Println(cDim("Optional defaults; the signed ServiceRecord always wins."))
	fmt.Println()
	fmt.Printf("%s %s %s %s %s\n",
		cBold(fmt.Sprintf("%-10s", "SERVICE")),
		cBold(fmt.Sprintf("%-6s", "PORT")),
		cBold(fmt.Sprintf("%-8s", "PROTO")),
		cBold(fmt.Sprintf("%-9s", "PLANE")),
		cBold("DESCRIPTION"))
	fmt.Println(cDim("---------- ------ -------- --------- --------------------------------------------"))
	for _, s := range WellKnownServices {
		proto := fmt.Sprintf("%-8s", ProtoName(s.Proto))
		plane := fmt.Sprintf("%-9s", s.Plane)
		if s.Proto == ProtoQUIC {
			proto = cCyan(proto)
		}
		if s.Plane == "control" {
			plane = cYellow(plane)
		} else if s.Plane == "local" {
			plane = cDim(plane)
		}
		fmt.Printf("%s %-6d %s %s %s\n", cBold(fmt.Sprintf("%-10s", s.Name)), s.Port, proto, plane, s.Description)
	}
}
