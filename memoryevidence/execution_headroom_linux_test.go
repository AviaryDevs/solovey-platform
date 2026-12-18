//go:build linux

package memoryevidence

import (
	"errors"
	"testing"

	"github.com/AviaryDevs/solovey-platform/mountevidence"
	"github.com/AviaryDevs/solovey-platform/processevidence"
)

func TestMountedHeadroomRequiresAnUnchangedMembership(t *testing.T) {
	const root = "/sys/fs/cgroup"
	observeMount := func(name string) (mountevidence.Fact, error) {
		return mountevidence.Fact{Root: "/", MountPoint: name}, nil
	}
	before := processevidence.Fact{CgroupAvailability: processevidence.CgroupAvailable, CgroupRevision: "initial",
		Cgroups: []processevidence.CgroupEntry{{HierarchyID: "0", Path: "/fixture"}}}
	want := CgroupHeadroom{Hard: Headroom{Bytes: 12, Finite: true}, High: Headroom{Bytes: 7, Finite: true}}
	read := func(path, leaf string) (CgroupHeadroom, error) {
		if path != root || leaf != "/fixture" {
			t.Fatalf("headroom escaped the attested mount or leaf: %q %q", path, leaf)
		}
		return want, nil
	}
	got, err := observeMountedHeadroom(root, observeMount, func() processevidence.Fact { return before }, read)
	if err != nil || got != want {
		t.Fatalf("headroom=%+v error=%v", got, err)
	}
	calls := 0
	got, err = observeMountedHeadroom(root, observeMount, func() processevidence.Fact {
		calls++
		next := before
		if calls > 1 {
			next.CgroupRevision = "changed"
		}
		return next
	}, read)
	if !errors.Is(err, ErrMembershipChanged) || got != (CgroupHeadroom{}) {
		t.Fatalf("stale cgroup supplied headroom: %+v, %v", got, err)
	}
	partialMount := func(name string) (mountevidence.Fact, error) {
		return mountevidence.Fact{Root: "/fragment", MountPoint: name}, nil
	}
	if _, err := observeMountedHeadroom(root, partialMount, func() processevidence.Fact { return before }, func(string, string) (CgroupHeadroom, error) {
		t.Fatal("non-root mount reached the counter reader")
		return CgroupHeadroom{}, nil
	}); !errors.Is(err, ErrMountInvalid) {
		t.Fatalf("non-root mount was not rejected: %v", err)
	}
}
