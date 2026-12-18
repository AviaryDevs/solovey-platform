//go:build linux

package processevidence

import (
	"context"
	"errors"
	"strconv"

	"golang.org/x/sys/unix"
)

var (
	ErrMarkedSocketHeld           = errors.New("process still holds a marked socket")
	ErrSocketDescriptorUnverified = errors.New("socket descriptor could not be verified")
)

// VerifyNoMarkedSocketDescriptors inspects the attested process through an
// existing pidfd. The caller must fence new admission and check process
// identity before and after the inventory.
func VerifyNoMarkedSocketDescriptors(ctx context.Context, pid, pidfd int, markMask uint32) error {
	if ctx == nil || pidfd < 0 || markMask == 0 {
		return ErrSocketDescriptorUnverified
	}
	snapshot, err := ObserveDescriptorSnapshot(pid)
	if err != nil {
		return err
	}
	for fd, identity := range snapshot.SocketInodes {
		if err := ctx.Err(); err != nil {
			return err
		}
		inode, err := strconv.ParseUint(identity, 10, 64)
		if err != nil {
			return err
		}
		duplicate, err := unix.PidfdGetfd(pidfd, fd, 0)
		if errors.Is(err, unix.EBADF) {
			continue // The original descriptor closed after the snapshot.
		}
		if err != nil {
			return err
		}
		var stat unix.Stat_t
		statErr := unix.Fstat(duplicate, &stat)
		mark, markErr := unix.GetsockoptInt(duplicate, unix.SOL_SOCKET, unix.SO_MARK)
		_ = unix.Close(duplicate)
		if statErr == nil && stat.Ino != inode {
			continue // No new admission can occur while the caller holds its fence.
		}
		if statErr != nil || markErr != nil {
			return ErrSocketDescriptorUnverified
		}
		if uint32(mark)&markMask != 0 {
			return ErrMarkedSocketHeld
		}
	}
	return nil
}
