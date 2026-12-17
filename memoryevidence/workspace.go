package memoryevidence

import (
	"errors"
	"strings"

	"github.com/AviaryDevs/solovey-platform/mountevidence"
)

// ObserveWorkspaceHeadroom reads the tightest finite hard/soft limit in the
// complete local hierarchy. Unlimited returns MaxUint64. Do not treat an
// unavailable observation as unlimited; the caller chooses its fallback.
func ObserveWorkspaceHeadroom() (uint64, error) {
	return observeWorkspaceHeadroom(openBounded)
}

func observeWorkspaceHeadroom(read readBounded) (uint64, error) {
	const membership = "/proc/self/cgroup"
	before, err := read(membership, 64<<10)
	if err != nil {
		return 0, err
	}
	leaf, err := parseUnifiedCgroupLeaf(before)
	if err != nil {
		return 0, err
	}
	info, err := read("/proc/self/mountinfo", mountevidence.MaxMountInfo)
	if err != nil {
		return 0, err
	}
	points, err := mountevidence.FilesystemMountPoints(info, "cgroup2")
	if err != nil || len(points) != 1 {
		return 0, mountevidence.ErrUnavailable
	}
	root := points[0]
	mount, err := mountevidence.ParseUniqueMount(info, root)
	if err != nil || mount.Root != "/" || mount.MountPoint != root || mount.Filesystem != "cgroup2" {
		return 0, mountevidence.ErrUnavailable
	}
	limits, err := readCgroupHeadroom(root, leaf, true, counterReader(read, 128))
	if err != nil {
		return 0, err
	}
	after, err := read(membership, 64<<10)
	if err != nil || string(after) != string(before) {
		return 0, errors.New("cgroup membership changed during memory observation")
	}
	remaining := ^uint64(0)
	for _, limit := range []Headroom{limits.Hard, limits.High} {
		if limit.Finite {
			remaining = min(remaining, limit.Bytes)
		}
	}
	return remaining, nil
}

func parseUnifiedCgroupLeaf(data []byte) (string, error) {
	if len(data) == 0 || len(data) > 64<<10 {
		return "", errors.New("cgroup membership is unavailable")
	}
	leaf := ""
	for _, line := range strings.Split(strings.TrimSuffix(string(data), "\n"), "\n") {
		parts := strings.Split(line, ":")
		if len(parts) != 3 || strings.ContainsAny(line, "\x00\r\t") {
			return "", errors.New("cgroup membership is malformed")
		}
		if parts[0] != "0" || parts[1] != "" {
			continue
		}
		if leaf != "" || !canonicalAbsolute(parts[2]) {
			return "", errors.New("unified cgroup leaf is malformed")
		}
		leaf = parts[2]
	}
	if leaf == "" {
		return "", errors.New("unified cgroup leaf is absent")
	}
	return leaf, nil
}
