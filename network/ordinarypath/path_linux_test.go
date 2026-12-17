//go:build linux

package ordinarypath

import (
	"errors"
	"net"
	"net/netip"
	"testing"

	"github.com/sagernet/netlink"
)

func TestOrdinaryPathRejectsUnsupportedTransportAndLocalTargets(t *testing.T) {
	path := Path{}
	if conn, observed, err := path.Dial(t.Context(), "icmp", netip.MustParseAddrPort("198.51.100.1:443")); conn != nil || observed.Observed || !errors.Is(err, ErrUnobservable) {
		t.Fatalf("unsupported transport was not rejected: %v, %+v, %v", conn, observed, err)
	}
	if observed, err := path.EchoICMP(t.Context(), netip.IPv6Loopback()); observed.Observed || !errors.Is(err, ErrTargetRejected) {
		t.Fatalf("loopback Echo target was not rejected: %+v, %v", observed, err)
	}
}

func TestBaselineRejectsUnobservedLink(t *testing.T) {
	attrs := netlink.LinkAttrs{Name: "test-egress", Flags: net.FlagUp}
	if !baselineLinkObservable(&netlink.Device{LinkAttrs: attrs}) {
		t.Fatal("ordinary link denied")
	}
	if baselineLinkObservable(&netlink.Tuntap{LinkAttrs: attrs}) {
		t.Fatal("a TUN alone does not prove the flow avoids Solovey")
	}
	attrs.Flags |= net.FlagLoopback
	if baselineLinkObservable(&netlink.Device{LinkAttrs: attrs}) {
		t.Fatal("loopback cannot attest a resolver's upstream")
	}
}
