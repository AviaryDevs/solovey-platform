package durablefs

import (
	"os"
	"path/filepath"
	"testing"
)

func TestCachePublicationReplacesCompleteFileAndCleansFailedStage(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "cache")
	path := filepath.Join(dir, "asset")
	for _, data := range []string{"previous complete cache", "replacement"} {
		if err := WriteCacheFile(path, []byte(data), 0o644); err != nil {
			t.Fatal(err)
		}
		if got, err := os.ReadFile(path); err != nil || string(got) != data {
			t.Fatalf("cache publication: %q, %v", got, err)
		}
	}
	blocked := filepath.Join(dir, "directory")
	if err := os.Mkdir(blocked, 0o750); err != nil {
		t.Fatal(err)
	}
	if err := WriteCacheFile(blocked, []byte("must not publish"), 0o644); err == nil {
		t.Fatal("replaced a directory with a file")
	}
	entries, err := os.ReadDir(dir)
	if err != nil || len(entries) != 2 || entries[0].Name() != "asset" || !entries[1].IsDir() {
		t.Fatalf("cache stage leaked or replaced unrelated state: %v (%v)", entries, err)
	}
}
