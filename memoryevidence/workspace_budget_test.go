package memoryevidence

import "testing"

func TestWorkspaceBudgetUsesObservedHeadroomAndCapsUnknown(t *testing.T) {
	const fallback, ceiling = 6 << 20, 128 << 20
	for _, tc := range []struct {
		name      string
		available uint64
		known     bool
		want      int
	}{
		{"normal", 512 << 20, true, 32 << 20},
		{"large", 8 << 30, true, ceiling},
		{"tight", 16 << 20, true, 1 << 20},
		{"no headroom", 0, true, 0},
		{"no observation", ^uint64(0), false, fallback},
		{"unknown cgroup, observed low host memory", 16 << 20, false, 1 << 20},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := WorkspaceBudget(tc.available, tc.known, fallback, ceiling); got != tc.want {
				t.Fatalf("workspace=%d want %d", got, tc.want)
			}
		})
	}
}
