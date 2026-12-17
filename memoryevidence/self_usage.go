package memoryevidence

import (
	"errors"
	"path"
	"runtime"
	"strconv"
	"strings"

	"github.com/AviaryDevs/solovey-platform/mountevidence"
)

var (
	ErrUnsupported           = errors.New("Linux memory evidence is unsupported")
	ErrMembershipUnavailable = errors.New("current cgroup membership is unavailable")
	ErrMembershipInvalid     = errors.New("current cgroup membership is invalid")
	ErrMembershipChanged     = errors.New("cgroup membership changed during memory observation")
	ErrMountUnavailable      = errors.New("current cgroup mount evidence is unavailable")
	ErrMountInvalid          = errors.New("current cgroup mount evidence is invalid")
	ErrLimitUnavailable      = errors.New("finite cgroup memory limit is unavailable")
	ErrLimitInvalid          = errors.New("cgroup memory counters are invalid")
)

type LeafUsage struct {
	Current, Maximum uint64
}

// ObserveSelfLeafUsage reads the current leaf's charge and finite hard limit.
// It is not a capacity budget: use the hierarchy reader for ancestor limits.
func ObserveSelfLeafUsage() (LeafUsage, error) {
	if runtime.GOOS != "linux" {
		return LeafUsage{}, ErrUnsupported
	}
	return observeSelfLeafUsage(openBounded)
}

func observeSelfLeafUsage(read readBounded) (LeafUsage, error) {
	const membership = "/proc/self/cgroup"
	before, err := read(membership, 64<<10)
	if err != nil || len(before) == 0 {
		return LeafUsage{}, ErrMembershipUnavailable
	}
	leaf, err := parseUnifiedCgroupLeaf(before)
	if err != nil {
		return LeafUsage{}, ErrMembershipInvalid
	}
	mountInfo, err := read("/proc/self/mountinfo", mountevidence.MaxMountInfo)
	if err != nil || len(mountInfo) == 0 {
		return LeafUsage{}, ErrMountUnavailable
	}
	points, err := mountevidence.FilesystemMountPoints(mountInfo, "cgroup2")
	if err != nil || len(points) != 1 {
		return LeafUsage{}, ErrMountInvalid
	}
	leafRoot := path.Join(points[0], strings.TrimPrefix(leaf, "/"))
	if leafRoot != points[0] && !strings.HasPrefix(leafRoot, points[0]+"/") {
		return LeafUsage{}, ErrMembershipInvalid
	}
	currentRaw, currentErr := read(path.Join(leafRoot, "memory.current"), 128)
	maximumRaw, maximumErr := read(path.Join(leafRoot, "memory.max"), 128)
	after, afterErr := read(membership, 64<<10)
	if afterErr != nil || string(before) != string(after) {
		return LeafUsage{}, ErrMembershipChanged
	}
	maximumText := strings.TrimSpace(string(maximumRaw))
	if currentErr != nil || maximumErr != nil || len(currentRaw) == 0 || len(maximumRaw) == 0 || maximumText == "max" {
		return LeafUsage{}, ErrLimitUnavailable
	}
	current, currentErr := strconv.ParseUint(strings.TrimSpace(string(currentRaw)), 10, 64)
	maximum, maximumErr := strconv.ParseUint(maximumText, 10, 64)
	if currentErr != nil || maximumErr != nil || maximum == 0 {
		return LeafUsage{}, ErrLimitInvalid
	}
	return LeafUsage{Current: current, Maximum: maximum}, nil
}
