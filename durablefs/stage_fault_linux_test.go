//go:build linux

package durablefs

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func TestPublicationExtractedMemberFaultMatrixRequiresWriteSyncAndClose(t *testing.T) {
	data := []byte("release-member")
	fault := errors.New("publication member fault")
	for _, faultAt := range []string{"create", "write", "chmod", "sync", "close"} {
		t.Run(faultAt, func(t *testing.T) {
			target := filepath.Join(t.TempDir(), "solovey-ui")
			open := func(path string, flags int, mode os.FileMode) (StagedFile, error) {
				if faultAt == "create" {
					return nil, fault
				}
				file, err := os.OpenFile(path, flags, mode)
				if err != nil {
					return nil, err
				}
				return &stagingFaultFile{File: file, faultAt: faultAt, fault: fault}, nil
			}
			if _, err := StageExclusive(open, target, bytes.NewReader(data), int64(len(data)), 0o755); !errors.Is(err, fault) {
				t.Fatalf("fault result=%v", err)
			}
		})
	}
	target := filepath.Join(t.TempDir(), "solovey-ui")
	member, err := StageExclusive(OpenLocalStageFile, target, bytes.NewReader(data), int64(len(data)), 0o755)
	if err != nil {
		t.Fatal(err)
	}
	if reopened, err := os.ReadFile(target); err != nil || !bytes.Equal(reopened, data) || member != sha256.Sum256(data) {
		t.Fatalf("reopened=%q member=%#v err=%v", reopened, member, err)
	}
}

type stagingFaultFile struct {
	*os.File
	faultAt string
	fault   error
}

func (f *stagingFaultFile) Chmod(mode os.FileMode) error {
	if f.faultAt == "chmod" {
		return f.fault
	}
	return f.File.Chmod(mode)
}

func (f *stagingFaultFile) Write(data []byte) (int, error) {
	if f.faultAt == "write" {
		return 0, f.fault
	}
	return f.File.Write(data)
}

func (f *stagingFaultFile) Sync() error {
	if f.faultAt == "sync" {
		return f.fault
	}
	return f.File.Sync()
}

func (f *stagingFaultFile) Close() error {
	err := f.File.Close()
	if f.faultAt == "close" && err == nil {
		return f.fault
	}
	return err
}
