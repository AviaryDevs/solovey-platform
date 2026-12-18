// Package facts contains route observations shared by Platform and the
// planner, without importing OS execution.
package facts

import (
	"net/netip"
	"strings"
)

// ZapretTUNName is the reserved device of the existing installed ingress
// profile. The retained kernel deny fences it after the broker exits.
const ZapretTUNName = "svzap-tun0"

type ZapretEgress struct {
	NamespaceCookie uint64
	IfIndex         int32
	// A zero address means that family has no admitted gateway in table main.
	IPv4Gateway, IPv6Gateway netip.Addr
	// RoutingMarkBits includes kernel RPDB selectors, not firewall writers.
	RoutingMarkBits uint32
	RouteRevision   string
}

// Valid reports whether the snapshot is structurally complete. The caller
// must still establish freshness and bind the observation to its namespace.
func (e ZapretEgress) Valid() bool {
	return e.NamespaceCookie != 0 && e.IfIndex > 0 &&
		len(e.RouteRevision) == 64 && strings.Trim(e.RouteRevision, "0123456789abcdef") == "" &&
		(e.IPv4Gateway.IsValid() || e.IPv6Gateway.IsValid()) &&
		(!e.IPv4Gateway.IsValid() || e.IPv4Gateway.Is4() && ValidZapretGateway(e.IPv4Gateway)) &&
		(!e.IPv6Gateway.IsValid() || e.IPv6Gateway.Is6() && !e.IPv6Gateway.Is4In6() && ValidZapretGateway(e.IPv6Gateway))
}

// ValidZapretGateway checks the address form used in installed route evidence.
func ValidZapretGateway(addr netip.Addr) bool {
	return addr.Zone() == "" && (addr.IsGlobalUnicast() || addr.IsLinkLocalUnicast())
}
