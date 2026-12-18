//go:build linux && !minimal

package routeevidence

import (
	"context"
	"errors"
	"fmt"
	route "github.com/sagernet/netlink"
	"golang.org/x/sys/unix"
	"net"
	"net/netip"
	"os"
	"time"
)

// PreparedZapretTUN is private to one admitted generation. The Planner
// validates the scope, but never opens or mutates the TUN device itself.
type PreparedZapretTUN struct {
	file    *os.File
	link    route.Link
	route   route.Route
	alias   string
	forward ZapretTUNForward
}

// CheckZapretTUNDevice checks access without creating a device.
func CheckZapretTUNDevice() error {
	fd, err := openZapretTUNDevice()
	if err != nil {
		return err
	}
	features, err := unix.IoctlGetUint32(fd, unix.TUNGETFEATURES)
	if err == nil && features&(unix.IFF_TUN|unix.IFF_NO_PI) != unix.IFF_TUN|unix.IFF_NO_PI {
		err = errors.New("TUN layer-3 device without packet headers is unavailable")
	}
	return errors.Join(err, unix.Close(fd))
}

func openZapretTUNDevice() (int, error) {
	fd, err := unix.Open("/dev/net/tun", unix.O_RDWR|unix.O_NONBLOCK|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0)
	if err != nil {
		return -1, fmt.Errorf("open broker TUN device: %w", err)
	}
	return fd, nil
}

// PrepareZapretTUN stages the admitted link. The caller supplies the generation alias
// and is responsible for admitting the scope and holding the protective guards.
func PrepareZapretTUN(ctx context.Context, s ZapretTUNScope, egress int, mtu uint32, alias string) (_ *PreparedZapretTUN, failure error) {
	ingress, err := CheckZapretTUNScope(ctx, s, egress)
	if err != nil {
		return nil, err
	}
	if mtu < 1280 || mtu > 1500 || alias == "" {
		return nil, errors.New("invalid installed Zapret TUN device parameters")
	}
	h, err := zapretTUNRouteHandle()
	if err != nil {
		return nil, err
	}
	defer h.Close()
	table := route.Route{Table: int(s.Table)}
	family := route.FAMILY_V4
	if s.Client.Is6() {
		family = route.FAMILY_V6
	}
	if rows, err := h.RouteListFiltered(family, &table, route.RT_FILTER_TABLE); err != nil || len(rows) != 0 {
		return nil, errors.Join(errors.New("reserved Zapret TUN route table is not empty"), err)
	}
	fd, err := openZapretTUNDevice()
	if err != nil {
		return nil, err
	}
	file := os.NewFile(uintptr(fd), "prepared-zapret-tun")
	defer func() {
		if failure != nil {
			failure = errors.Join(failure, file.Close())
		}
	}()
	request, err := unix.NewIfreq(ZapretTUNName)
	if err != nil {
		return nil, err
	}
	request.SetUint16(unix.IFF_TUN | unix.IFF_NO_PI | unix.IFF_TUN_EXCL)
	if err := unix.IoctlIfreq(fd, unix.TUNSETIFF, request); err != nil {
		return nil, fmt.Errorf("create exclusive Zapret TUN device: %w", err)
	}
	link, err := h.LinkByName(ZapretTUNName)
	if err != nil {
		return nil, err
	}
	if err := h.LinkSetAlias(link, alias); err != nil {
		return nil, err
	}
	if err := h.LinkSetMTU(link, int(mtu)); err != nil {
		return nil, err
	}
	forward := ZapretTUNForward{Scope: s, IngressIfIndex: ingress, DeviceIfIndex: link.Attrs().Index}
	table.LinkIndex, table.Scope, table.Protocol = forward.DeviceIfIndex, route.SCOPE_LINK, unix.RTPROT_STATIC
	table.Dst = &net.IPNet{IP: s.Destination.Addr().AsSlice(), Mask: net.CIDRMask(s.Destination.Bits(), s.Destination.Addr().BitLen())}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return &PreparedZapretTUN{file: file, link: link, route: table, alias: alias, forward: forward}, nil
}

func zapretTUNRouteHandle() (*route.Handle, error) {
	h, err := route.NewHandle(unix.NETLINK_ROUTE)
	if err != nil {
		return nil, err
	}
	if err := h.SetSocketTimeout(time.Second); err != nil {
		h.Close()
		return nil, err
	}
	return h, nil
}

func (t *PreparedZapretTUN) ForwardPlan() *ZapretTUNForward {
	if t == nil {
		return nil
	}
	plan := t.forward
	return &plan
}

// Activate only after both guards exist. Do not replace another owner's route.
func (t *PreparedZapretTUN) Activate() error {
	h, err := zapretTUNRouteHandle()
	if err != nil {
		return err
	}
	defer h.Close()
	if err := h.LinkSetUp(t.link); err != nil {
		return err
	}
	if err := t.activateLocalTCP(h); err != nil {
		return err
	}
	return h.RouteAdd(&t.route)
}

// Reserve only the listener and its synthetic peer. The prefix in the Core
// config still determines the native stack's address and broadcast handling.
func (t *PreparedZapretTUN) activateLocalTCP(h *route.Handle) error {
	address := t.forward.Scope.LocalTCP
	if !address.IsValid() {
		return nil
	}
	mask := net.CIDRMask(address.BitLen(), address.BitLen())
	local := route.Addr{
		IPNet: &net.IPNet{IP: address.AsSlice(), Mask: mask},
		Flags: unix.IFA_F_NODAD | unix.IFA_F_NOPREFIXROUTE,
	}
	if err := h.AddrAdd(t.link, &local); err != nil {
		return fmt.Errorf("assign Zapret TUN TCP listener: %w", err)
	}
	peer := route.Route{
		LinkIndex: t.forward.DeviceIfIndex, Table: unix.RT_TABLE_MAIN,
		Dst:      &net.IPNet{IP: address.Next().AsSlice(), Mask: mask},
		Protocol: unix.RTPROT_STATIC, Scope: route.SCOPE_LINK,
	}
	if err := h.RouteAdd(&peer); err != nil {
		return fmt.Errorf("add Zapret TUN TCP peer route: %w", err)
	}
	paths, err := h.RouteGetWithOptions(peer.Dst.IP, &route.RouteGetOptions{SrcAddr: local.IP})
	if err != nil || len(paths) != 1 || paths[0].LinkIndex != t.forward.DeviceIfIndex || len(paths[0].Gw) != 0 {
		return errors.Join(errors.New("prepared Zapret TUN link does not route to its TCP peer"), err)
	}
	return nil
}

// A link with an admitted alias must still be the exclusive nonpersistent TUN.
func matchingZapretTUNIndex(link route.Link, matchAlias func(string) bool) int {
	tun, ok := link.(*route.Tuntap)
	if !ok || tun == nil || tun.Name != ZapretTUNName || tun.Index <= 0 ||
		tun.Mode != route.TUNTAP_MODE_TUN || !tun.NonPersist || matchAlias == nil || !matchAlias(tun.Alias) {
		return 0
	}
	return tun.Index
}

// File returns the staged device descriptor. The handle retains ownership
// until Close; consumers must not close the borrowed descriptor.
func (t *PreparedZapretTUN) File() *os.File { return t.file }

func exactZapretTUNHostPrefix(network *net.IPNet, address netip.Addr) bool {
	bits, width := network.Mask.Size()
	return bits == address.BitLen() && width == bits && network.IP.Equal(address.AsSlice())
}

func exactZapretTUNPeerRoute(candidate route.Route, peer netip.Addr, ifindex int) bool {
	// The kernel reports IPv6 device routes with universe scope.
	return ifindex > 0 && candidate.LinkIndex == ifindex && candidate.ILinkIndex == 0 &&
		candidate.Table == unix.RT_TABLE_MAIN && candidate.Protocol == unix.RTPROT_STATIC && candidate.Type == unix.RTN_UNICAST &&
		(candidate.Scope == route.SCOPE_LINK || (peer.Is6() && candidate.Scope == route.SCOPE_UNIVERSE)) &&
		candidate.Dst != nil && exactZapretTUNHostPrefix(candidate.Dst, peer) && candidate.Src == nil &&
		len(candidate.Gw) == 0 && len(candidate.MultiPath) == 0 && candidate.Via == nil && candidate.NewDst == nil && candidate.Encap == nil
}

// ObserveZapretTUNReservation verifies that both parts of the reserved local
// socket path are absent or belong to one exact admitted device. A true result
// is kernel evidence, not authorization to retain or adopt that device.
func ObserveZapretTUNReservation(ctx context.Context, scope ZapretTUNScope, matchAlias func(string) bool) (bool, error) {
	if ctx == nil || !scope.LocalTCP.IsValid() || !scope.LocalTCP.Next().IsValid() {
		return false, errors.New("invalid Zapret TUN listener scope")
	}
	address, peer := scope.LocalTCP, scope.LocalTCP.Next()
	h, err := zapretTUNRouteHandle()
	if err != nil {
		return false, err
	}
	defer h.Close()
	var activeIndex int
	if link, err := h.LinkByName(ZapretTUNName); err == nil {
		activeIndex = matchingZapretTUNIndex(link, matchAlias)
	}
	family := route.FAMILY_V4
	if address.Is6() {
		family = route.FAMILY_V6
	}
	addresses, err := h.AddrList(nil, family)
	if err != nil {
		return false, fmt.Errorf("inspect local address ownership: %w", err)
	}
	var localReserved bool
	for _, candidate := range addresses {
		if candidate.IPNet == nil || !(candidate.Contains(address.AsSlice()) || candidate.Contains(peer.AsSlice())) {
			continue
		}
		if localReserved || activeIndex == 0 || candidate.LinkIndex != activeIndex || !exactZapretTUNHostPrefix(candidate.IPNet, address) {
			return false, errors.New("the reserved TCP addresses intersect a Host interface subnet")
		}
		localReserved = true
	}
	table := route.Route{Table: unix.RT_TABLE_MAIN}
	paths, err := h.RouteListFiltered(family, &table, route.RT_FILTER_TABLE)
	if err != nil {
		return false, fmt.Errorf("inspect TCP peer route ownership: %w", err)
	}
	var peerReserved bool
	for _, candidate := range paths {
		if candidate.Dst == nil {
			continue
		}
		bits, _ := candidate.Dst.Mask.Size()
		if bits <= 0 || !(candidate.Dst.Contains(address.AsSlice()) || candidate.Dst.Contains(peer.AsSlice())) {
			continue
		}
		if peerReserved || !exactZapretTUNPeerRoute(candidate, peer, activeIndex) {
			return false, errors.New("the reserved TCP addresses intersect an existing Host route")
		}
		peerReserved = true
	}
	if localReserved != peerReserved {
		return false, errors.New("the installed TUN TCP reservation is incomplete")
	}
	return localReserved, ctx.Err()
}

// Revoke the link, not merely the broker's copy of the FD. The retained
// guard is required when broker death prevents this method from running.
func (t *PreparedZapretTUN) Close() error {
	h, err := zapretTUNRouteHandle()
	if err != nil {
		return errors.Join(err, t.file.Close())
	}
	defer h.Close()
	live, err := h.LinkByIndex(t.forward.DeviceIfIndex)
	var missing route.LinkNotFoundError
	if err == nil && (live.Attrs().Name != ZapretTUNName || live.Attrs().Alias != t.alias) {
		err = errors.New("refusing to retire a replaced Zapret TUN link")
	} else if err == nil {
		err = h.LinkDel(live)
	} else if errors.As(err, &missing) {
		err = nil
	}
	return errors.Join(err, t.file.Close())
}
