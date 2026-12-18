package pressureevidence

import (
	"context"
	"testing"
	"time"

	domain "github.com/AviaryDevs/solovey-host/resourcepressure"
)

func TestSystemCollectorHasBoundedTypedInventory(t *testing.T) {
	now := time.Now().UTC()
	signals := (SystemCollector{Thresholds: []domain.Threshold{{ID: "filesystem.data.free_ratio", Direction: domain.LowerIsWorse, Warning: .2}, {ID: "filesystem.data.free_bytes", Direction: domain.LowerIsWorse, Warning: 2 << 30}}}).Collect(context.Background(), now)
	if len(signals) == 0 || len(signals) > domain.MaxSignals {
		t.Fatalf("inventory size=%d", len(signals))
	}
	seen := map[string]bool{}
	for _, signal := range signals {
		if seen[signal.ID] || signal.Status == "" || signal.ObservedAt != now.Unix() || signal.ExpiresAt <= signal.ObservedAt {
			t.Fatalf("invalid signal: %#v", signal)
		}
		seen[signal.ID] = true
	}
	for _, id := range []string{
		"filesystem.data.free_ratio", "filesystem.data.free_bytes", "filesystem.data.free_inode_ratio",
		"filesystem.temp.free_ratio", "filesystem.temp.free_bytes", "filesystem.temp.free_inode_ratio",
		"memory.used_ratio", "sqlite.wal.bytes", "sqlite.busy.rate", "process.goroutines",
		"process.fd.count", "process.fd.used_ratio", "cgroup.memory.used_ratio", "psi.memory.some_avg10",
		"http.active", "audit.queue.used_ratio", "operations.heavy.active",
	} {
		if !seen[id] {
			t.Errorf("missing %s", id)
		}
	}
}

func TestBoundedFilesystemUsesRatioWithoutPermanentPressure(t *testing.T) {
	const total = uint64(2_090_624 * 1024)
	const free = uint64(1_624_158_208)
	thresholds := []domain.Threshold{
		{ID: "filesystem.data.free_ratio", Direction: domain.LowerIsWorse, Warning: .20, Constrained: .10, Critical: .05, Required: true},
		{ID: "filesystem.data.free_bytes", Direction: domain.LowerIsWorse, Warning: 2 << 30, Constrained: 1 << 30, Critical: 512 << 20, Required: true},
		{ID: "filesystem.data.free_inode_ratio", Direction: domain.LowerIsWorse, Warning: .10, Constrained: .05, Critical: .02},
		{ID: "filesystem.temp.free_ratio", Direction: domain.LowerIsWorse, Warning: .20, Constrained: .10, Critical: .05},
		{ID: "filesystem.temp.free_bytes", Direction: domain.LowerIsWorse, Warning: 2 << 30, Constrained: 1 << 30, Critical: 512 << 20},
	}
	collector := SystemCollector{Thresholds: thresholds}
	for _, test := range []struct{ id, reason string }{
		{"filesystem.data.free_bytes", "filesystem_data_absolute_bytes_inapplicable"},
		{"filesystem.temp.free_bytes", "filesystem_temp_absolute_bytes_inapplicable"},
	} {
		got := collector.boundedFilesystemFreeBytesSignal(test.id, test.reason, total, free)
		if got.Status != domain.ProviderUnsupported || got.ReasonCode != test.reason {
			t.Fatalf("bounded filesystem signal=%#v", got)
		}
		got = collector.boundedFilesystemFreeBytesSignal(test.id, test.reason, 16<<30, 3<<30)
		if got.Status != domain.ProviderSupported || got.Value != float64(3<<30) {
			t.Fatalf("large filesystem signal=%#v", got)
		}
	}
	evaluator, err := domain.NewEvaluator(thresholds[:3])
	if err != nil {
		t.Fatal(err)
	}
	now := time.Unix(1_800_000_000, 0)
	var observed domain.Snapshot
	for range 2 {
		bytesSignal := collector.boundedFilesystemFreeBytesSignal("filesystem.data.free_bytes", "filesystem_data_absolute_bytes_inapplicable", total, free)
		ratioSignal := domain.Signal{ID: "filesystem.data.free_ratio", Status: domain.ProviderSupported, Value: float64(free) / float64(total), Unit: "ratio"}
		inodeSignal := domain.Signal{ID: "filesystem.data.free_inode_ratio", Status: domain.ProviderSupported, Value: .7968, Unit: "ratio"}
		signals := []domain.Signal{ratioSignal, bytesSignal, inodeSignal}
		for i := range signals {
			signals[i].ObservedAt, signals[i].ExpiresAt = now.Unix(), now.Add(domain.DefaultFreshness).Unix()
		}
		observed = evaluator.Evaluate(now, signals)
		if observed.State == domain.StateCritical {
			t.Fatalf("bounded healthy data filesystem became critical: %#v", observed)
		}
		now = now.Add(domain.SampleInterval)
	}
	if observed.State != domain.StateNormal {
		t.Fatalf("bounded healthy data filesystem did not establish normal pressure: %#v", observed)
	}
}
