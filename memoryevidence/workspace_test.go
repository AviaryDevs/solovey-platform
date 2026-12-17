package memoryevidence

import (
	"os"
	"testing"
)

func TestCgroupWorkspaceHeadroomUsesTightestAncestor(t *testing.T) {
	const root = "/sys/fs/cgroup"
	files := map[string]string{
		"/proc/self/cgroup":                                   "0::/system.slice/fixture.service\n",
		"/proc/self/mountinfo":                                "50 36 0:50 / /sys/fs/cgroup rw - cgroup2 cgroup rw\n",
		root + "/system.slice/fixture.service/memory.max":     "10000\n",
		root + "/system.slice/fixture.service/memory.current": "2000\n",
		root + "/system.slice/memory.max":                     "max\n",
		root + "/system.slice/memory.high":                    "5000\n",
		root + "/system.slice/memory.current":                 "3000\n",
	}
	read := func(name string, _ int) ([]byte, error) {
		if value, ok := files[name]; ok {
			return []byte(value), nil
		}
		return nil, os.ErrNotExist
	}
	if got, err := observeWorkspaceHeadroom(read); err != nil || got != 2000 {
		t.Fatalf("headroom=%d err=%v", got, err)
	}
	files[root+"/system.slice/memory.current"] = "6000\n"
	if got, err := observeWorkspaceHeadroom(read); err != nil || got != 0 {
		t.Fatalf("over soft limit: headroom=%d err=%v", got, err)
	}
	files["/proc/self/mountinfo"] = "50 36 0:50 /different /sys/fs/cgroup rw - cgroup2 cgroup rw\n"
	if _, err := observeWorkspaceHeadroom(read); err == nil {
		t.Fatal("cannot infer headroom when the mount hides ancestors")
	}
}

func TestObserveWorkspaceRejectsChangedMembership(t *testing.T) {
	calls := 0
	read := func(name string, _ int) ([]byte, error) {
		switch name {
		case "/proc/self/cgroup":
			calls++
			if calls == 1 {
				return []byte("0::/first\n"), nil
			}
			return []byte("0::/changed\n"), nil
		case "/proc/self/mountinfo":
			return []byte("50 36 0:50 / /sys/fs/cgroup rw - cgroup2 cgroup rw\n"), nil
		default:
			return nil, os.ErrNotExist
		}
	}
	if _, err := observeWorkspaceHeadroom(read); err == nil || calls != 2 {
		t.Fatalf("changed membership accepted: reads=%d error=%v", calls, err)
	}
}
