package memoryevidence

import (
	"context"
	"errors"
	"testing"

	"github.com/shirou/gopsutil/v4/mem"
)

func TestObserveWorkspaceBudgetCombinesEvidenceConservatively(t *testing.T) {
	const fallback, ceiling = 6 << 20, 128 << 20
	const unlimited = ^uint64(0)
	unknown := errors.New("evidence unavailable")
	for _, tc := range []struct {
		name     string
		host     uint64
		cgroup   uint64
		hostErr  error
		groupErr error
		want     int
	}{
		{"normal", 512 << 20, unlimited, nil, nil, 32 << 20},
		{"large", 8 << 30, unlimited, nil, nil, ceiling},
		{"tight", 8 << 30, 16 << 20, nil, nil, 1 << 20},
		{"no headroom", 0, unlimited, nil, nil, 0},
		{"no observation", 0, 0, unknown, unknown, fallback},
		{"unknown cgroup, observed low host memory", 16 << 20, 0, nil, unknown, 1 << 20},
		{"unknown host, observed low cgroup headroom", 0, 16 << 20, unknown, nil, 1 << 20},
		{"unknown host, observed high cgroup headroom", 0, 8 << 30, unknown, nil, fallback},
	} {
		t.Run(tc.name, func(t *testing.T) {
			host := func(context.Context) (*mem.VirtualMemoryStat, error) {
				return &mem.VirtualMemoryStat{Total: 8 << 30, Available: tc.host}, tc.hostErr
			}
			cgroup := func() (uint64, error) { return tc.cgroup, tc.groupErr }
			if got := observeWorkspaceBudget(t.Context(), fallback, ceiling, host, cgroup); got != tc.want {
				t.Fatalf("workspace=%d want %d", got, tc.want)
			}
		})
	}
}

func TestCanceledWorkspaceBudgetDoesNotReadEvidence(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if got := observeWorkspaceBudget(ctx, 32, 64, nil, nil); got != 0 {
		t.Fatalf("workspace for canceled context=%d", got)
	}
}
