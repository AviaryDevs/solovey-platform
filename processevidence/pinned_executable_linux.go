//go:build linux

package processevidence

import (
	"errors"
	"os"
	"path/filepath"
	"strconv"

	"golang.org/x/sys/unix"
)

// MappedExecutable holds one authenticated root-owned inode for the lifetime
// of its caller's process lease. It does not attest process liveness or roles.
type MappedExecutable struct {
	file   *os.File
	pid    int
	stamp  unix.Stat_t
	digest string
}

func PinMappedExecutable(pid int, device, inode uint64, expectedDigest string) (*MappedExecutable, error) {
	if pid <= 1 || device == 0 || inode == 0 || len(expectedDigest) != 64 {
		return nil, errors.New("incomplete mapped executable authority")
	}
	link := filepath.Join("/proc", strconv.Itoa(pid), "exe")
	file, err := os.Open(link)
	if err != nil {
		return nil, err
	}
	pinned, err := pinMappedExecutable(file, pid, device, inode, expectedDigest)
	if err != nil {
		_ = file.Close()
	}
	return pinned, err
}

func pinMappedExecutable(file *os.File, pid int, device, inode uint64, expectedDigest string) (*MappedExecutable, error) {
	var before, after unix.Stat_t
	if err := unix.Fstat(int(file.Fd()), &before); err != nil || uint64(before.Dev) != device || before.Ino != inode ||
		before.Mode&unix.S_IFMT != unix.S_IFREG || before.Mode&0o111 == 0 || before.Mode&0o022 != 0 ||
		before.Uid != 0 || before.Gid != 0 || before.Nlink == 0 || before.Ctim.Sec <= 0 ||
		before.Size <= 0 || before.Size > maxExecutableBytes {
		return nil, errors.New("mapped executable cannot be pinned as a trusted object")
	}
	digest, err := hashMappedExecutable(file, before.Size)
	if err != nil || digest != expectedDigest || unix.Fstat(int(file.Fd()), &after) != nil || !sameExecutableContents(before, after) {
		return nil, errors.New("mapped executable digest or metadata changed during pinning")
	}
	return &MappedExecutable{file: file, pid: pid, stamp: before, digest: digest}, nil
}

// Observe reopens the actual mapped object and re-observes the process. The
// open anchor prevents inode recycling. Changes to trusted filesystem metadata
// close the lease; never infer write exclusion from the kernel version.
func (p *MappedExecutable) Observe(pid int) (Fact, error) {
	if p == nil || pid != p.pid {
		return Fact{}, errors.New("process does not own the pinned executable")
	}
	return observeAtWithExecutable("/proc", pid, p)
}

// CheckMapping is a readiness check, not authorization. Every socket grant
// still calls Observe, which rehashes on systems without text write exclusion.
func (p *MappedExecutable) CheckMapping() error {
	var current unix.Stat_t
	if p == nil || unix.Stat(filepath.Join("/proc", strconv.Itoa(p.pid), "exe"), &current) != nil ||
		!sameExecutableContents(p.stamp, current) {
		return errors.New("pinned executable mapping changed")
	}
	return p.withAnchor(nil)
}

func (p *MappedExecutable) digestFor(current *os.File, pid int, observed unix.Stat_t, deleted bool) (string, error) {
	if p == nil || pid != p.pid || deleted || !sameExecutableContents(p.stamp, observed) {
		return "", errors.New("pinned executable authority changed")
	}
	var writeExcluded bool
	err := p.withAnchor(func(fd uintptr) {
		// Ask about the exact open object, not a second resolution of the
		// peer's /proc/PID/exe. Never write to it or truncate it.
		link := "/proc/self/fd/" + strconv.FormatUint(uint64(fd), 10)
		writer, openErr := unix.Open(link, unix.O_WRONLY|unix.O_CLOEXEC|unix.O_NONBLOCK, 0)
		writeExcluded = errors.Is(openErr, unix.ETXTBSY)
		if openErr == nil {
			_ = unix.Close(writer)
		}
	})
	if err != nil {
		return "", err
	}
	if writeExcluded {
		return p.digest, nil
	}
	// Timestamps are not a digest on kernels lacking text write exclusion.
	digest, err := hashMappedExecutable(current, observed.Size)
	if err != nil || digest != p.digest {
		return "", errors.New("pinned executable content no longer matches its digest")
	}
	return digest, nil
}

func (p *MappedExecutable) withAnchor(check func(uintptr)) error {
	raw, err := p.file.SyscallConn()
	if err != nil {
		return err
	}
	var matches bool
	err = raw.Control(func(fd uintptr) {
		var anchor unix.Stat_t
		matches = unix.Fstat(int(fd), &anchor) == nil && sameExecutableContents(p.stamp, anchor)
		if matches && check != nil {
			check(fd)
		}
	})
	if err != nil || !matches {
		return errors.New("pinned executable authority changed")
	}
	return nil
}

func (p *MappedExecutable) Close() error {
	if p == nil || p.file == nil {
		return nil
	}
	return p.file.Close()
}
