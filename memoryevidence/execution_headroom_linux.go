//go:build linux

package memoryevidence

import (
	"context"
	"errors"

	"github.com/AviaryDevs/solovey-platform/mountevidence"
	"github.com/AviaryDevs/solovey-platform/processevidence"
	"github.com/shirou/gopsutil/v4/mem"
	"golang.org/x/sys/unix"
)

// ExecutionHeadroom separates host availability from the limits of the
// calling process's cgroup. A non-finite limit does not constrain execution.
type ExecutionHeadroom struct {
	HostAvailable uint64
	Cgroup        CgroupHeadroom
}

// ObserveExecutionHeadroom reads host memory and, on the unified mount,
// verifies that the descendant limits belong to the same current membership.
// The caller still decides how much memory an operation needs.
func ObserveExecutionHeadroom(ctx context.Context) (ExecutionHeadroom, error) {
	host, err := mem.VirtualMemoryWithContext(ctx)
	if err != nil {
		return ExecutionHeadroom{}, errors.New("Host MemAvailable is unavailable")
	}
	result := ExecutionHeadroom{HostAvailable: host.Available}
	const root = "/sys/fs/cgroup"
	if !IsCgroup2Filesystem(root) {
		return result, nil
	}
	result.Cgroup, err = observeMountedHeadroom(root, mountevidence.ObserveUniqueMount, processevidence.SelfCgroup, ReadDescendantHeadroom)
	if err != nil {
		return ExecutionHeadroom{}, err
	}
	return result, nil
}

func IsCgroup2Filesystem(path string) bool {
	var stat unix.Statfs_t
	return unix.Statfs(path, &stat) == nil && stat.Type == unix.CGROUP2_SUPER_MAGIC
}

func observeMountedHeadroom(root string, observeMount func(string) (mountevidence.Fact, error),
	membership func() processevidence.Fact, read func(string, string) (CgroupHeadroom, error),
) (CgroupHeadroom, error) {
	mount, err := observeMount(root)
	if err != nil || mount.MountPoint != root || mount.Root != "/" {
		return CgroupHeadroom{}, ErrMountInvalid
	}
	before := membership()
	leaf, ok := processevidence.UnifiedCgroup(before)
	if !ok {
		return CgroupHeadroom{}, ErrMembershipInvalid
	}
	observed, err := read(root, leaf)
	after := membership()
	if err != nil {
		return CgroupHeadroom{}, err
	}
	if before.CgroupRevision != after.CgroupRevision {
		return CgroupHeadroom{}, ErrMembershipChanged
	}
	return observed, nil
}
