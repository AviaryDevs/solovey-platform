package memoryevidence

// WorkspaceBudget converts observed headroom into a bounded input workspace.
// It deliberately reserves space for decoded and canonical copies outside the
// returned budget; callers remain responsible for workload-specific policy.
func WorkspaceBudget(available uint64, known bool, fallback, ceiling int) int {
	if !known {
		ceiling = min(ceiling, fallback)
	}
	return int(min(available/16, uint64(max(ceiling, 0))))
}
