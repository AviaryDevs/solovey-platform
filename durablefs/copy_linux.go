//go:build linux

package durablefs

import (
	"errors"
	"io"
	"math"
	"os"

	"golang.org/x/sys/unix"
)

var (
	ErrDescriptor   = errors.New("source descriptor is unavailable")
	ErrUnsafeSource = errors.New("source is not an admitted bounded regular file")
	ErrSourceChange = errors.New("source changed while copying")
)

// CopyStableRegular publishes a bounded, owner-verified, unchanged source file
// without following its final symlink. Both containing directories must have
// been admitted by the caller. It uses the same publication as Write.
func CopyStableRegular(ops ReplaceOps, copyFile func(io.Writer, io.Reader) (int64, error), source string, sourceUID uint32, maxBytes int64, target Target) (visible bool, err error) {
	if !ops.valid() || copyFile == nil || maxBytes < 0 || maxBytes == math.MaxInt64 {
		return false, ErrOperations
	}
	fd, err := unix.Open(source, unix.O_RDONLY|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0)
	if err != nil {
		return false, err
	}
	input := os.NewFile(uintptr(fd), source)
	if input == nil {
		_ = unix.Close(fd)
		return false, ErrDescriptor
	}
	defer input.Close()
	var before unix.Stat_t
	if err := unix.Fstat(fd, &before); err != nil || before.Mode&unix.S_IFMT != unix.S_IFREG || before.Uid != sourceUID || before.Size < 0 || before.Size > maxBytes {
		return false, ErrUnsafeSource
	}
	return replace(ops, target, func(temporary TemporaryFile) error {
		written, err := copyFile(temporary, io.LimitReader(input, before.Size+1))
		var after unix.Stat_t
		statErr := unix.Fstat(fd, &after)
		if err != nil || written != before.Size || statErr != nil || before.Dev != after.Dev || before.Ino != after.Ino || before.Size != after.Size || before.Mtim != after.Mtim || before.Ctim != after.Ctim {
			return ErrSourceChange
		}
		return nil
	})
}
