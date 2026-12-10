package routeevidence

import (
	"net/netip"
	"strings"
	"testing"
)

func TestZapretEgressRequiresBoundedRouteIdentity(t *testing.T) {
	valid := ZapretEgress{
		NamespaceCookie: 2, IfIndex: 3, RouteRevision: strings.Repeat("a", 64),
		IPv4Gateway: netip.MustParseAddr("192.0.2.1"), IPv6Gateway: netip.MustParseAddr("fe80::1"),
	}
	if !valid.Valid() {
		t.Fatal("observed gateways were not accepted")
	}
	for name, change := range map[string]func(*ZapretEgress){
		"namespace": func(e *ZapretEgress) { e.NamespaceCookie = 0 },
		"device":    func(e *ZapretEgress) { e.IfIndex = 0 },
		"digest":    func(e *ZapretEgress) { e.RouteRevision = strings.ToUpper(e.RouteRevision) },
		"zone":      func(e *ZapretEgress) { e.IPv6Gateway = e.IPv6Gateway.WithZone("eth0") },
		"mapped":    func(e *ZapretEgress) { e.IPv6Gateway = netip.MustParseAddr("::ffff:192.0.2.1") },
		"multicast": func(e *ZapretEgress) { e.IPv4Gateway = netip.MustParseAddr("224.0.0.1") },
	} {
		t.Run(name, func(t *testing.T) {
			invalid := valid
			change(&invalid)
			if invalid.Valid() {
				t.Fatal("invalid egress accepted")
			}
		})
	}
}
