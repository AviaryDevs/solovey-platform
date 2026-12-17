package memoryevidence

import (
	"errors"
	"fmt"
	"testing"
)

func TestCgroupMemoryReadsCurrentUnifiedLeafAndRoot(t *testing.T) {
	mounts := []byte("50 36 0:50 / /sys/fs/cgroup rw,nosuid,nodev,noexec - cgroup2 cgroup rw\n")
	for _, test := range []struct {
		name    string
		leaf    string
		current string
		maximum string
		want    float64
	}{
		{name: "nested leaf", leaf: "/system.slice/solovey-ui.service", current: "25\n", maximum: "100\n", want: 0.25},
		{name: "root leaf", leaf: "/", current: "2\n", maximum: "8\n", want: 0.25},
	} {
		t.Run(test.name, func(t *testing.T) {
			leafRoot := "/sys/fs/cgroup"
			if test.leaf != "/" {
				leafRoot += test.leaf
			}
			files := map[string][]byte{
				"/proc/self/cgroup":          []byte("0::" + test.leaf + "\n"),
				"/proc/self/mountinfo":       mounts,
				leafRoot + "/memory.current": []byte(test.current),
				leafRoot + "/memory.max":     []byte(test.maximum),
			}
			usage, err := observeSelfLeafUsage(func(name string, _ int) ([]byte, error) {
				value, ok := files[name]
				if !ok {
					return nil, fmt.Errorf("unexpected cgroup path %s", name)
				}
				return value, nil
			})
			if err != nil || float64(usage.Current)/float64(usage.Maximum) != test.want {
				t.Fatalf("usage = %#v; error = %v", usage, err)
			}
		})
	}
}

func TestCgroupMemoryRejectsUnboundedMalformedAndMovingLeaf(t *testing.T) {
	mounts := []byte("50 36 0:50 / /sys/fs/cgroup rw - cgroup2 cgroup rw\n")
	tests := []struct {
		name       string
		membership []string
		maximum    string

		wantErr error
	}{
		{name: "unbounded", membership: []string{"0::/panel\n", "0::/panel\n"}, maximum: "max\n", wantErr: ErrLimitUnavailable},
		{name: "malformed", membership: []string{"0:memory:/panel\n"}, maximum: "100\n", wantErr: ErrMembershipInvalid},
		{name: "moving", membership: []string{"0::/panel\n", "0::/other\n"}, maximum: "100\n", wantErr: ErrMembershipChanged},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			membershipRead := 0
			usage, err := observeSelfLeafUsage(func(name string, _ int) ([]byte, error) {
				switch name {
				case "/proc/self/cgroup":
					index := membershipRead
					if index >= len(test.membership) {
						index = len(test.membership) - 1
					}
					membershipRead++
					return []byte(test.membership[index]), nil
				case "/proc/self/mountinfo":
					return mounts, nil
				case "/sys/fs/cgroup/panel/memory.current":
					return []byte("25\n"), nil
				case "/sys/fs/cgroup/panel/memory.max":
					return []byte(test.maximum), nil
				default:
					return nil, fmt.Errorf("unexpected cgroup path %s", name)
				}
			})
			if usage != (LeafUsage{}) || !errors.Is(err, test.wantErr) {
				t.Fatalf("usage = %#v; error = %v", usage, err)
			}
		})
	}
}
