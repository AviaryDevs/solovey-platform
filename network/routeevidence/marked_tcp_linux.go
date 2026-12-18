//go:build linux

package routeevidence

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"syscall"

	"github.com/mdlayher/netlink"
	"github.com/mdlayher/socket"
	"golang.org/x/sys/unix"
)

// TCPMarkScope is supplied by the caller's admitted packet plan. A socket
// needs all Required bits and at least one Nonzero bit; no bits outside
// Required and Optional may be present before the kernel cookie can retire it.
type TCPMarkScope struct{ Required, Optional, Nonzero uint32 }

const (
	sockDiagByFamily    = 20 // linux/sock_diag.h
	inetDiagReqBytecode = 1  // linux/inet_diag.h
	inetDiagBCMarkCond  = 10
	inetDiagMark        = 15
	tcpTimeWait         = 6
	tcpClose            = 7
)

var ErrMarkedTCPStillDraining = errors.New("marked TCP sockets may still transmit; waiting for kernel drain")

// Kernels with INET_DIAG but without SOCK_DESTROY can prove natural drain.
// A nonempty or interrupted inventory is never proof that deny can retire.
// When available, abort only orphans with the exact reserved mark and cookie.
func RetireMarkedTCP(ctx context.Context, ownerUID uint32, marks TCPMarkScope, destroyOrphans bool) error {
	if ctx == nil || marks.Required == 0 || marks.Required&marks.Optional != 0 || marks.Nonzero == 0 || marks.Nonzero&^marks.Optional != 0 {
		return errors.New("invalid TCP drain scope")
	}
	if err := retireMarkedTCPFamily(ctx, unix.AF_INET, ownerUID, marks, destroyOrphans); err != nil {
		return err
	}
	err := retireMarkedTCPFamily(ctx, unix.AF_INET6, ownerUID, marks, destroyOrphans)
	if errors.Is(err, unix.EAFNOSUPPORT) {
		// Skip the inventory only if the kernel cannot create IPv6 sockets.
		fd, probeErr := unix.Socket(unix.AF_INET6, unix.SOCK_STREAM|unix.SOCK_CLOEXEC, unix.IPPROTO_TCP)
		if errors.Is(probeErr, unix.EAFNOSUPPORT) {
			return nil
		}
		if probeErr == nil {
			_ = unix.Close(fd)
		}
	}
	return err
}

func retireMarkedTCPFamily(ctx context.Context, family byte, ownerUID uint32, marks TCPMarkScope, destroyOrphans bool) error {
	conn, err := socket.Socket(unix.AF_NETLINK, unix.SOCK_RAW, unix.NETLINK_SOCK_DIAG, "marked-tcp-drain", nil)
	if err != nil {
		return err
	}
	defer conn.Close()
	if err := conn.Bind(&unix.SockaddrNetlink{Family: unix.AF_NETLINK}); err != nil {
		return err
	}
	request := make([]byte, 56) // struct inet_diag_req_v2
	request[0], request[1] = family, unix.IPPROTO_TCP
	binary.NativeEndian.PutUint32(request[4:], ^uint32(1<<tcpTimeWait|1<<tcpClose))
	mark := marks.Required
	filter := []byte{inetDiagBCMarkCond, 12, 0, 0}
	binary.NativeEndian.PutUint16(filter[2:], 16)
	filter = binary.NativeEndian.AppendUint32(filter, mark)
	filter = binary.NativeEndian.AppendUint32(filter, mark)
	attrs, err := netlink.MarshalAttributes([]netlink.Attribute{{Type: inetDiagReqBytecode, Data: filter}})
	if err != nil {
		return err
	}
	dump := append(request, attrs...)
	replies, err := markedSockDiag(ctx, conn, sockDiagByFamily, netlink.Dump, 1, dump)
	if err != nil {
		return fmt.Errorf("list draining sockets: %w", err)
	}
	if !destroyOrphans && len(replies) != 0 {
		return ErrMarkedTCPStillDraining
	}
	for _, entry := range replies {
		id, err := retiredTCPID(entry, family, ownerUID, marks)
		if err != nil {
			return err
		}
		copy(request[8:], id)
		if _, err := markedSockDiag(ctx, conn, unix.SOCK_DESTROY, netlink.Acknowledge, 2, request); err != nil && !errors.Is(err, unix.ENOENT) {
			return fmt.Errorf("retire buffered TCP: %w", err)
		}
	}
	if len(replies) != 0 {
		remaining, err := markedSockDiag(ctx, conn, sockDiagByFamily, netlink.Dump, 3, dump)
		if err != nil || len(remaining) != 0 {
			return errors.Join(errors.New("marked TCP sockets may still transmit"), err)
		}
	}
	return ctx.Err()
}

func retiredTCPID(entry []byte, family byte, ownerUID uint32, marks TCPMarkScope) ([]byte, error) {
	if len(entry) < 72 || entry[0] != family {
		return nil, errors.New("invalid marked socket inventory entry")
	}
	// An orphan has no socket inode. Kernels using sk_uid for INET_DIAG
	// preserve the original UID after orphaning; older kernels report zero.
	if binary.NativeEndian.Uint32(entry[68:72]) != 0 {
		return nil, errors.New("a marked socket still has a userspace owner")
	}
	if uid := binary.NativeEndian.Uint32(entry[64:68]); uid != 0 && uid != ownerUID {
		return nil, errors.New("a marked socket has an unexpected original UID")
	}
	if cookie := binary.NativeEndian.Uint64(entry[44:52]); cookie == 0 || cookie == ^uint64(0) {
		return nil, errors.New("kernel did not identify the retired socket cookie")
	}
	decoder, err := netlink.NewAttributeDecoder(entry[72:])
	if err != nil {
		return nil, err
	}
	var mark uint32
	for decoder.Next() {
		if decoder.Type() == inetDiagMark {
			mark = decoder.Uint32()
		}
	}
	if decoder.Err() != nil || mark&^marks.Optional != marks.Required || mark&marks.Nonzero == 0 {
		return nil, errors.New("kernel did not identify the retired socket mark")
	}
	return entry[4:52], nil // inet_diag_sockid (includes the kernel cookie)
}

func markedSockDiag(ctx context.Context, conn *socket.Conn, operation netlink.HeaderType, flags netlink.HeaderFlags, sequence uint32, payload []byte) ([][]byte, error) {
	msg := netlink.Message{Header: netlink.Header{
		Length: uint32(unix.SizeofNlMsghdr + len(payload)), Type: operation, Flags: netlink.Request | flags, Sequence: sequence,
	}, Data: payload}
	data, err := msg.MarshalBinary()
	if err != nil {
		return nil, err
	}
	if err := conn.Sendto(ctx, data, 0, &unix.SockaddrNetlink{Family: unix.AF_NETLINK}); err != nil {
		return nil, err
	}
	var packet [8192]byte
	var entries [][]byte
	for {
		n, _, received, from, err := conn.Recvmsg(ctx, packet[:], nil, 0)
		if err != nil {
			return nil, err
		}
		peer, ok := from.(*unix.SockaddrNetlink)
		if !ok || peer.Pid != 0 || received&unix.MSG_TRUNC != 0 {
			return nil, errors.New("unexpected socket inventory sender or length")
		}
		replies, err := syscall.ParseNetlinkMessage(packet[:n])
		if err != nil || len(replies) == 0 {
			return nil, errors.New("invalid socket inventory reply")
		}
		for _, reply := range replies {
			if reply.Header.Seq != sequence || reply.Header.Flags&unix.NLM_F_DUMP_INTR != 0 {
				return nil, errors.New("interrupted socket inventory")
			}
			switch reply.Header.Type {
			case unix.NLMSG_DONE, unix.NLMSG_ERROR:
				if len(reply.Data) < 4 {
					return nil, errors.New("missing socket inventory status")
				}
				status := int32(binary.NativeEndian.Uint32(reply.Data))
				if status < 0 {
					return nil, unix.Errno(-status)
				}
				if status != 0 || (flags == netlink.Dump) != (reply.Header.Type == unix.NLMSG_DONE) {
					return nil, errors.New("unexpected socket inventory status")
				}
				return entries, nil
			case sockDiagByFamily:
				if flags != netlink.Dump || len(entries) >= 4096 {
					return nil, errors.New("unexpected or excessive socket inventory")
				}
				entries = append(entries, append([]byte(nil), reply.Data...))
			default:
				return nil, errors.New("unexpected socket inventory message")
			}
		}
	}
}
