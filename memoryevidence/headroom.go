// Package memoryevidence reads local memory constraints. It does not choose
// workload budgets, attest an application peer, or grant resource authority.
package memoryevidence

import (
	"errors"
	"io"
	"os"
	"path"
	"strconv"
	"strings"
)

// Headroom is the least remaining capacity under a finite kernel limit.
// Finite distinguishes exhausted capacity from an inapplicable limit.
type Headroom struct {
	Bytes  uint64
	Finite bool
}

// CgroupHeadroom preserves the distinction between denial by memory.max and
// throttling by memory.high. Both include usage charged to each ancestor.
type CgroupHeadroom struct {
	Hard, High Headroom
}

// ReadDescendantHeadroom reads limits below an already verified unified mount.
// The caller must attest both that root is the kernel cgroup mount and that
// leaf is its own stable membership; recheck that evidence before admission.
// This observation deliberately excludes the mount root itself.
func ReadDescendantHeadroom(root, leaf string) (CgroupHeadroom, error) {
	return readCgroupHeadroom(root, leaf, false, counterReader(openBounded, 64))
}

func readCgroupHeadroom(root, leaf string, includeRoot bool, read func(string) (string, error)) (CgroupHeadroom, error) {
	if !canonicalAbsolute(root) || !canonicalAbsolute(leaf) {
		return CgroupHeadroom{}, errors.New("noncanonical cgroup membership")
	}
	var result CgroupHeadroom
	for dir := path.Join(root, strings.TrimPrefix(leaf, "/")); dir != root || includeRoot; dir = path.Dir(dir) {
		var current uint64
		measured := false
		for i, file := range []string{"memory.max", "memory.high"} {
			raw, err := read(path.Join(dir, file))
			if errors.Is(err, os.ErrNotExist) || err == nil && raw == "max" {
				continue
			}
			limit, parseErr := strconv.ParseUint(raw, 10, 64)
			if err != nil || parseErr != nil {
				return CgroupHeadroom{}, errors.New("finite cgroup memory limit is unreadable")
			}
			// Workspace observations historically treat MaxUint64 as unlimited.
			if includeRoot && limit == ^uint64(0) {
				continue
			}
			if !measured {
				raw, err = read(path.Join(dir, "memory.current"))
				current, parseErr = strconv.ParseUint(raw, 10, 64)
				if err != nil || parseErr != nil {
					return CgroupHeadroom{}, errors.New("current cgroup memory charge is unreadable")
				}
				measured = true
			}
			target := &result.Hard
			if i != 0 {
				target = &result.High
			}
			if bytes := max(limit, current) - current; !target.Finite || bytes < target.Bytes {
				*target = Headroom{Bytes: bytes, Finite: true}
			}
		}
		if dir == root {
			break
		}
	}
	return result, nil
}

func canonicalAbsolute(value string) bool {
	return path.IsAbs(value) && path.Clean(value) == value
}

type readBounded func(name string, limit int) ([]byte, error)

func counterReader(read readBounded, limit int) func(string) (string, error) {
	return func(name string) (string, error) {
		data, err := read(name, limit)
		return strings.TrimSpace(string(data)), err
	}
}

func openBounded(name string, limit int) ([]byte, error) {
	file, err := os.Open(name) // #nosec G304 -- caller supplies kernel-reported membership below a verified mount.
	if err != nil {
		return nil, err
	}
	defer file.Close()
	data, err := io.ReadAll(io.LimitReader(file, int64(limit)+1))
	if len(data) > limit {
		return nil, errors.New("bounded cgroup fact is unavailable")
	}
	return data, err
}
