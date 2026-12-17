package fileevidence_test

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/AviaryDevs/solovey-platform/fileevidence"
)

func TestStableRegularFileReadStaysWithinTheCallerLimit(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	name := filepath.Join(dir, "source.fixture")
	const content = "file snapshot"
	if err := os.WriteFile(name, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	got, err := fileevidence.ReadStableRegularFile(ctx, name, int64(len(content)))
	if err != nil || string(got) != content {
		t.Fatalf("read at exact limit: %q, %v", got, err)
	}
	for _, path := range []string{dir, filepath.Join(dir, "absent"), name} {
		if got, err := fileevidence.ReadStableRegularFile(ctx, path, 2); got != nil || err != fileevidence.ErrStableRead {
			t.Fatalf("non-regular, absent or oversized source: %v", err)
		}
	}
	ctx, cancel := context.WithCancel(ctx)
	cancel()
	if got, err := fileevidence.ReadStableRegularFile(ctx, name, int64(len(content))); got != nil || err != context.Canceled {
		t.Fatalf("canceled snapshot: %v", err)
	}
}
