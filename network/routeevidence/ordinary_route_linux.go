package routeevidence

import (
	"context"
	"encoding/binary"
	"syscall"
	"time"

	rtnl "github.com/mdlayher/netlink"
	"github.com/mdlayher/socket"
	"golang.org/x/sys/unix"
)

// OrdinarySocketMatchesNamespace observes the existing socket only. It
// accepts a nonzero attested namespace and an unmarked, device-unbound socket.
func OrdinarySocketMatchesNamespace(fd int, expected uint64) bool {
	namespace, nsErr := unix.GetsockoptUint64(fd, unix.SOL_SOCKET, unix.SO_NETNS_COOKIE)
	mark, markErr := unix.GetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_MARK)
	device, devErr := unix.GetsockoptString(fd, unix.SOL_SOCKET, unix.SO_BINDTODEVICE)
	return nsErr == nil && namespace != 0 && namespace == expected && markErr == nil && mark == 0 && devErr == nil && device == ""
}

const fibRuleHeaderSize = 12

// OrdinaryRoutingRulesObservable validates Linux default rules without changing them.
// RuleList omits the kernel action and selectors, and Execute hides the dump
// terminator. Validate the complete read-only snapshot for a tuple-less lookup.
func OrdinaryRoutingRulesObservable(ctx context.Context, family int) bool {
	if family != unix.AF_INET && family != unix.AF_INET6 {
		return false
	}
	ctx, cancel := context.WithTimeout(ctx, 250*time.Millisecond)
	defer cancel()
	conn, err := socket.Socket(unix.AF_NETLINK, unix.SOCK_RAW, unix.NETLINK_ROUTE, "blockcheck-route-rules", nil)
	if err != nil {
		return false
	}
	defer conn.Close()
	kernel := &unix.SockaddrNetlink{Family: unix.AF_NETLINK}
	if err := conn.Bind(kernel); err != nil {
		return false
	}
	addr, err := conn.Getsockname()
	local, ok := addr.(*unix.SockaddrNetlink)
	if err != nil || !ok {
		return false
	}
	request := rtnl.Message{Header: rtnl.Header{Length: unix.NLMSG_HDRLEN + fibRuleHeaderSize,
		Type: unix.RTM_GETRULE, Flags: rtnl.Request | rtnl.Dump, Sequence: 1, PID: local.Pid}, Data: make([]byte, fibRuleHeaderSize)}
	request.Data[0] = byte(family)
	wire, err := request.MarshalBinary()
	if err != nil {
		return false
	}
	if n, err := conn.Sendmsg(ctx, wire, nil, kernel, 0); err != nil || n != len(wire) {
		return false
	}
	buffer := make([]byte, 32<<10) // Each datagram is bounded; dumps can span multiple datagrams.
	found := false
	for ctx.Err() == nil {
		n, _, flags, from, err := conn.Recvmsg(ctx, buffer, nil, 0)
		peer, ok := from.(*unix.SockaddrNetlink)
		if err != nil || !ok || peer.Pid != 0 || peer.Groups != 0 || flags&unix.MSG_TRUNC != 0 {
			return false
		}
		messages, err := syscall.ParseNetlinkMessage(buffer[:n])
		if err != nil || len(messages) == 0 {
			return false
		}
		for i, msg := range messages {
			if msg.Header.Seq != request.Header.Sequence || msg.Header.Pid != local.Pid || msg.Header.Flags&unix.NLM_F_DUMP_INTR != 0 {
				return false
			}
			if msg.Header.Type == unix.NLMSG_DONE {
				return found && i == len(messages)-1 && len(msg.Data) >= 4 && binary.NativeEndian.Uint32(msg.Data) == 0 && ctx.Err() == nil
			}
			if msg.Header.Type != unix.RTM_NEWRULE || !baselineRuleObservable(msg.Data, byte(family)) {
				return false
			}
			found = true
		}
	}
	return false
}

func baselineRuleObservable(rule []byte, family byte) bool {
	if len(rule) < fibRuleHeaderSize || rule[0] != family || rule[1] != 0 || rule[2] != 0 || rule[3] != 0 ||
		rule[5] != 0 || rule[6] != 0 || rule[7] != unix.FR_ACT_TO_TBL ||
		binary.NativeEndian.Uint32(rule[8:fibRuleHeaderSize]) & ^uint32(unix.FIB_RULE_PERMANENT) != 0 {
		return false
	}
	table := uint32(rule[4])
	attrs, err := rtnl.NewAttributeDecoder(rule[fibRuleHeaderSize:])
	if err != nil {
		return false
	}
	for attrs.Next() {
		if attrs.TypeFlags() != 0 {
			return false
		}
		switch attrs.Type() {
		case unix.FRA_TABLE:
			value := attrs.Uint32()
			if table != unix.RT_TABLE_UNSPEC && table != value {
				return false
			}
			table = value
		case unix.FRA_PRIORITY:
			_ = attrs.Uint32()
		case unix.FRA_PROTOCOL:
			_ = attrs.Uint8() // Rule provenance, not the packet's IP protocol.
		case unix.FRA_SUPPRESS_PREFIXLEN, unix.FRA_SUPPRESS_IFGROUP:
			if attrs.Uint32() != ^uint32(0) {
				return false
			}
		default:
			return false
		}
	}
	return attrs.Err() == nil && (table == unix.RT_TABLE_MAIN || table == unix.RT_TABLE_LOCAL || table == unix.RT_TABLE_DEFAULT)
}
