package memoryevidence

import (
	"context"
	"runtime"

	"github.com/shirou/gopsutil/v4/mem"
)

// ObserveWorkspaceBudget budgets buffered input using the tighter of system
// memory and local cgroup headroom. It is not a reservation or an RSS limit.
func ObserveWorkspaceBudget(ctx context.Context, fallback, ceiling int) int {
	var cgroup func() (uint64, error)
	if runtime.GOOS == "linux" {
		cgroup = ObserveWorkspaceHeadroom
	}
	return observeWorkspaceBudget(ctx, fallback, ceiling, mem.VirtualMemoryWithContext, cgroup)
}

func observeWorkspaceBudget(ctx context.Context, fallback, ceiling int,
	host func(context.Context) (*mem.VirtualMemoryStat, error), cgroup func() (uint64, error),
) int {
	if ctx == nil || ctx.Err() != nil {
		return 0
	}
	available := ^uint64(0)
	known := false
	if memory, err := host(ctx); err == nil && memory != nil && memory.Total > 0 {
		available, known = memory.Available, true
	}
	if cgroup != nil {
		remaining, err := cgroup()
		if err == nil {
			available = min(available, remaining)
		} else {
			known = false
		}
	}
	return WorkspaceBudget(available, known, fallback, ceiling)
}
