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
	for _, id := range []string{"filesystem.data.free_ratio", "filesystem.temp.free_ratio", "memory.used_ratio", "process.goroutines", "cgroup.memory.used_ratio", "psi.memory.some_avg10"} {
		if !seen[id] {
			t.Errorf("missing %s", id)
		}
	}
}

func TestBoundedFilesystemUsesRatioWithoutPermanentPressure(t *testing.T) {
	collector := SystemCollector{Thresholds: []domain.Threshold{
		{ID: "filesystem.data.free_ratio", Direction: domain.LowerIsWorse, Warning: .20},
		{ID: "filesystem.data.free_bytes", Direction: domain.LowerIsWorse, Warning: 2 << 30},
	}}
	got := collector.boundedFilesystemFreeBytesSignal("filesystem.data.free_bytes", "bounded", 2_090_624*1024, 1_624_158_208)
	if got.Status != domain.ProviderUnsupported || got.ReasonCode != "bounded" {
		t.Fatalf("bounded filesystem signal=%#v", got)
	}
	got = collector.boundedFilesystemFreeBytesSignal("filesystem.data.free_bytes", "bounded", 16<<30, 3<<30)
	if got.Status != domain.ProviderSupported || got.Value != float64(3<<30) {
		t.Fatalf("large filesystem signal=%#v", got)
	}
}
