//go:build linux && !minimal

package routeevidence

import (
	route "github.com/sagernet/netlink"
	"golang.org/x/sys/unix"
	"net"
	"net/netip"
	"testing"
)

func TestTUNReservationRequiresAnExclusiveMatchedLink(t *testing.T) {
	const alias = "admitted-generation"
	match := func(got string) bool { return got == alias }
	link := route.Tuntap{LinkAttrs: route.LinkAttrs{Name: ZapretTUNName, Index: 17, Alias: alias}, Mode: route.TUNTAP_MODE_TUN, NonPersist: true}
	if matchingZapretTUNIndex(&link, match) != 17 || matchingZapretTUNIndex(&link, nil) != 0 {
		t.Fatal("a reservation must have both a matching link and an admitted alias")
	}
	for _, change := range []func(*route.Tuntap){
		func(v *route.Tuntap) { v.Name = "other" },
		func(v *route.Tuntap) { v.Alias = "foreign" },
		func(v *route.Tuntap) { v.NonPersist = false },
		func(v *route.Tuntap) { v.Mode = route.TUNTAP_MODE_TAP },
	} {
		foreign := link
		change(&foreign)
		if matchingZapretTUNIndex(&foreign, match) != 0 {
			t.Fatalf("accepted a foreign reservation: %+v", foreign)
		}
	}
}

func TestZapretTUNPeerReservationIsExactlyOnLink(t *testing.T) {
	for _, ip := range []string{"192.0.2.2", "fd71:5::2"} {
		t.Run(ip, func(t *testing.T) {
			peer := netip.MustParseAddr(ip)
			wanted := route.Route{
				LinkIndex: 17, Scope: route.SCOPE_LINK, Protocol: unix.RTPROT_STATIC,
				Table: unix.RT_TABLE_MAIN, Type: unix.RTN_UNICAST,
				Dst: &net.IPNet{IP: peer.AsSlice(), Mask: net.CIDRMask(peer.BitLen(), peer.BitLen())},
			}
			if peer.Is6() {
				wanted.Scope = route.SCOPE_UNIVERSE
			}
			if !exactZapretTUNPeerRoute(wanted, peer, 17) {
				t.Fatal("did not recognize the broker's on-link host route")
			}
			for _, change := range []func(*route.Route){
				func(v *route.Route) { v.LinkIndex = 18 },
				func(v *route.Route) { v.Protocol = unix.RTPROT_BOOT },
				func(v *route.Route) { v.Gw = net.ParseIP(ip) },
				func(v *route.Route) {
					v.Dst = &net.IPNet{IP: peer.AsSlice(), Mask: net.CIDRMask(peer.BitLen()-1, peer.BitLen())}
				},
			} {
				foreign := wanted
				change(&foreign)
				if exactZapretTUNPeerRoute(foreign, peer, 17) {
					t.Fatalf("accepted a foreign route: %v", foreign)
				}
			}
		})
	}
}
