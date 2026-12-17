//go:build linux

package ordinarypath

import (
	"context"
	"net"
	"net/netip"
	"os"
	"syscall"
	"time"

	"github.com/AviaryDevs/solovey-host/operationref"
	"github.com/AviaryDevs/solovey-platform/network/routeevidence"
	"github.com/sagernet/netlink"
	"golang.org/x/sys/unix"
)

// Path observes traffic through ordinary sockets in the caller's expected network namespace.
type Path struct{ namespace uint64 }

// SocketEvidence identifies the observed egress of a validated socket.
type SocketEvidence struct {
	Interface string
	Observed  bool
}

// Open compares the expected namespace with an unsent, unprivileged socket.
// Namespace attestation and destination authorization are caller responsibilities.
func Open(ctx context.Context, namespace uint64) (Path, error) {
	path := Path{namespace: namespace}
	fd, err := unix.Socket(unix.AF_INET, unix.SOCK_DGRAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		return Path{}, ErrUnobservable
	}
	defer unix.Close(fd)
	if !routeevidence.OrdinarySocketMatchesNamespace(fd, namespace) {
		return Path{}, ErrUnobservable
	}
	return path, ctx.Err()
}

// Dial connects to an already admitted numeric destination and verifies the actual egress.
func (b Path) Dial(ctx context.Context, network string, target netip.AddrPort) (net.Conn, SocketEvidence, error) {
	addr := target.Addr()
	if network != "tcp" && network != "udp" || !addr.IsGlobalUnicast() || addr.Zone() != "" || addr.Is4In6() {
		return nil, SocketEvidence{}, ErrUnobservable
	}
	if addr.Is4() {
		network += "4"
	} else {
		network += "6"
	}
	handle, before, err := beginBaselineRoute(ctx, addr)
	if err != nil {
		return nil, SocketEvidence{}, err
	}
	defer handle.Close()
	dialer := net.Dialer{ControlContext: b.inspectSocket}
	conn, err := dialer.DialContext(ctx, network, target.String())
	if err != nil {
		// The network path is not independently observed for a failed socket.
		return nil, SocketEvidence{}, err
	}
	socket, ok := conn.(syscall.Conn)
	if !ok {
		_ = conn.Close()
		return nil, SocketEvidence{}, ErrUnobservable
	}
	raw, err := socket.SyscallConn()
	if err != nil || b.inspectSocket(ctx, "", "", raw) != nil {
		_ = conn.Close()
		return nil, SocketEvidence{}, ErrUnobservable
	}
	local, err := netip.ParseAddrPort(conn.LocalAddr().String())
	if err != nil || local.Addr() != before.source || conn.RemoteAddr().String() != target.String() {
		_ = conn.Close()
		return nil, SocketEvidence{}, ErrUnobservable
	}
	after, err := baselineLookup(ctx, handle, addr, local.Addr())
	if err != nil || after != before || ctx.Err() != nil {
		_ = conn.Close()
		return nil, SocketEvidence{}, ErrUnobservable
	}
	return conn, SocketEvidence{Interface: after.name, Observed: true}, nil
}

func (b Path) inspectSocket(ctx context.Context, _, _ string, conn syscall.RawConn) error {
	var valid bool
	err := conn.Control(func(fd uintptr) {
		valid = routeevidence.OrdinarySocketMatchesNamespace(int(fd), b.namespace)
	})
	if err != nil || !valid {
		return ErrUnobservable
	}
	return ctx.Err()
}

type baselineRoute struct {
	name    string
	index   int
	source  netip.Addr
	gateway netip.Addr
}

func beginBaselineRoute(ctx context.Context, addr netip.Addr) (*netlink.Handle, baselineRoute, error) {
	handle, err := netlink.NewHandle(unix.NETLINK_ROUTE)
	if err != nil {
		return nil, baselineRoute{}, ErrUnobservable
	}
	if err := handle.SetSocketTimeout(250 * time.Millisecond); err != nil {
		handle.Close()
		return nil, baselineRoute{}, ErrUnobservable
	}
	route, err := baselineLookup(ctx, handle, addr, netip.Addr{})
	if err != nil {
		handle.Close()
		return nil, baselineRoute{}, err
	}
	return handle, route, nil
}

func baselineLookup(ctx context.Context, handle *netlink.Handle, addr, source netip.Addr) (baselineRoute, error) {
	family := unix.AF_INET6
	if addr.Is4() {
		family = unix.AF_INET
	}
	if !routeevidence.OrdinaryRoutingRulesObservable(ctx, family) {
		return baselineRoute{}, ErrUnobservable
	}
	uid := uint32(os.Geteuid())
	options := &netlink.RouteGetOptions{UID: &uid}
	if source.IsValid() {
		options.SrcAddr = source.AsSlice()
	}
	routes, err := handle.RouteGetWithOptions(addr.AsSlice(), options)
	if err != nil || len(routes) != 1 {
		return baselineRoute{}, ErrUnobservable
	}
	route := routes[0]
	if route.Type != unix.RTN_UNICAST || route.Table != unix.RT_TABLE_MAIN || route.LinkIndex <= 0 || len(route.MultiPath) != 0 || route.Encap != nil || route.NewDst != nil || route.Via != nil {
		return baselineRoute{}, ErrUnobservable
	}
	// A lookup with the connected local address need not echo a preferred
	// source. When it does, require it to agree with the supplied source.
	routeSource := source
	if route.Src != nil {
		observed, _ := netip.AddrFromSlice(route.Src.IP)
		if source.IsValid() && observed.Unmap() != source {
			return baselineRoute{}, ErrUnobservable
		}
		routeSource = observed.Unmap()
	}
	if !routeSource.IsGlobalUnicast() {
		return baselineRoute{}, ErrUnobservable
	}
	link, err := handle.LinkByIndex(route.LinkIndex)
	if err != nil || link == nil || !baselineLinkObservable(link) {
		return baselineRoute{}, ErrUnobservable
	}
	gateway, _ := netip.AddrFromSlice(route.Gw)
	return baselineRoute{name: link.Attrs().Name, index: route.LinkIndex, source: routeSource.Unmap(), gateway: gateway.Unmap()}, nil
}

func baselineLinkObservable(link netlink.Link) bool {
	attrs := link.Attrs()
	if attrs == nil || attrs.Flags&(net.FlagUp|net.FlagLoopback) != net.FlagUp || !operationref.ValidToken(attrs.Name, 64) {
		return false
	}
	switch link.Type() {
	case "device", "veth", "bond", "bridge", "vlan", "macvlan", "ipvlan":
		return true
	default:
		return false
	}
}
