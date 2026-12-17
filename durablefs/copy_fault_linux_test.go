//go:build linux

package durablefs

import (
	"errors"
	"io"
	"os"
	"path/filepath"
	"testing"
)

func TestGenerationEverySQLiteGenerationFileHasDurableCopyBoundaries(t *testing.T) {
	fault := errors.New("generation SQLite publication fault")
	for _, name := range []string{"solovey-ui.db", "solovey-ui.db-wal", "solovey-ui.db-shm"} {
		for _, faultAt := range []string{"create", "copy", "sync", "close", "rename", "sync-dir"} {
			t.Run(name+"-"+faultAt, func(t *testing.T) {
				sourceRoot, targetRoot := t.TempDir(), t.TempDir()
				source := filepath.Join(sourceRoot, name)
				target := filepath.Join(targetRoot, name)
				data := []byte("coherent-" + name)
				if err := os.WriteFile(source, data, 0o600); err != nil {
					t.Fatal(err)
				}
				ops := LocalReplaceOps()
				copyFaultReached := false
				copyFile := io.Copy
				ops.CreateTemp = func(directory, pattern string) (TemporaryFile, error) {
					if faultAt == "create" {
						return nil, fault
					}
					file, err := os.CreateTemp(directory, pattern)
					if err != nil {
						return nil, err
					}
					return &generationFaultCopyFile{File: file, faultAt: faultAt, fault: fault}, nil
				}
				if faultAt == "copy" {
					copyFile = func(io.Writer, io.Reader) (int64, error) {
						copyFaultReached = true
						return 0, fault
					}
				}
				if faultAt == "rename" {
					ops.Rename = func(string, string) error { return fault }
				}
				if faultAt == "sync-dir" {
					ops.SyncDirectory = func(string) error { return fault }
				}
				visible, err := CopyStableRegular(ops, copyFile, source, uint32(os.Getuid()), 4<<30, Target{Path: target, TempPattern: ".copy-", Mode: 0o600, UID: os.Getuid(), GID: os.Getgid()})
				if visible != (faultAt == "sync-dir") || err == nil || faultAt != "copy" && !errors.Is(err, fault) || faultAt == "copy" && !copyFaultReached {
					t.Fatalf("fault result=%v copyFaultReached=%v", err, copyFaultReached)
				}
				reopened, err := os.ReadFile(target)
				if faultAt == "sync-dir" {
					if err != nil || string(reopened) != string(data) {
						t.Fatalf("published nonterminal file=%q err=%v", reopened, err)
					}
				} else if !errors.Is(err, os.ErrNotExist) {
					t.Fatalf("pre-publication fault exposed target: data=%q err=%v", reopened, err)
				}
			})
		}
	}
}

type generationFaultCopyFile struct {
	*os.File
	faultAt string
	fault   error
}

func (f *generationFaultCopyFile) Sync() error {
	if f.faultAt == "sync" {
		return f.fault
	}
	return f.File.Sync()
}

func (f *generationFaultCopyFile) Close() error {
	err := f.File.Close()
	if f.faultAt == "close" && err == nil {
		return f.fault
	}
	return err
}
