// Package durablefs implements file publication barriers for paths already
// admitted by the caller. It does not select privileged paths or own rollback.
package durablefs

import (
	"crypto/sha256"
	"errors"
	"io"
	"math"
	"os"
	"path/filepath"
)

var (
	ErrOperations = errors.New("file operations are unavailable")
	ErrDirectory  = errors.New("publication directory is not an ordinary directory")
	ErrStage      = errors.New("staged file is incomplete")
)

type StagedFile interface {
	io.Writer
	Chmod(os.FileMode) error
	Sync() error
	Close() error
}

type TemporaryFile interface {
	StagedFile
	Name() string
	Chown(int, int) error
}

// ReplaceOps exposes only the file boundaries needed for fault qualification.
type ReplaceOps struct {
	CreateTemp    func(string, string) (TemporaryFile, error)
	Remove        func(string) error
	Rename        func(string, string) error
	SyncDirectory func(string) error
}

func LocalReplaceOps() ReplaceOps {
	return ReplaceOps{
		CreateTemp: func(directory, pattern string) (TemporaryFile, error) { return os.CreateTemp(directory, pattern) },
		Remove:     os.Remove, Rename: os.Rename, SyncDirectory: SyncDirectory,
	}
}

type Target struct {
	Path, TempPattern string
	Mode              os.FileMode
	UID, GID          int
}

// Write publishes complete data and durably syncs the parent directory. visible
// is true after rename, even if the last sync fails. The caller still owns any
// post-publication reread and deciding what a visible error means.
func Write(ops ReplaceOps, target Target, data []byte) (visible bool, err error) {
	if !ops.valid() {
		return false, ErrOperations
	}
	info, err := os.Lstat(filepath.Dir(target.Path))
	if err != nil || !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
		return false, ErrDirectory
	}
	return replace(ops, target, func(temporary TemporaryFile) error {
		written, err := temporary.Write(data)
		if err == nil && written != len(data) {
			err = io.ErrShortWrite
		}
		return err
	})
}

func (ops ReplaceOps) valid() bool {
	return ops.CreateTemp != nil && ops.Remove != nil && ops.Rename != nil && ops.SyncDirectory != nil
}

func replace(ops ReplaceOps, target Target, fill func(TemporaryFile) error) (visible bool, err error) {
	directory := filepath.Dir(target.Path)
	temporary, err := ops.CreateTemp(directory, target.TempPattern)
	if err != nil {
		return false, err
	}
	name := temporary.Name()
	closed := false
	defer func() {
		if !closed {
			_ = temporary.Close()
		}
		if !visible {
			_ = ops.Remove(name)
		}
	}()
	if err := temporary.Chmod(target.Mode); err != nil {
		return false, err
	}
	if err := temporary.Chown(target.UID, target.GID); err != nil {
		return false, err
	}
	if err := fill(temporary); err != nil {
		return false, err
	}
	if err := temporary.Sync(); err != nil {
		return false, err
	}
	err = temporary.Close()
	closed = true
	if err != nil {
		return false, err
	}
	if err := ops.Rename(name, target.Path); err != nil {
		return false, err
	}
	return true, ops.SyncDirectory(directory)
}

// SyncDirectory persists directory metadata after a publication or removal.
func SyncDirectory(path string) error {
	directory, err := os.Open(path)
	if err != nil {
		return err
	}
	syncErr := directory.Sync()
	closeErr := directory.Close()
	if syncErr != nil {
		return syncErr
	}
	return closeErr
}

type OpenStageFile func(path string, flags int, mode os.FileMode) (StagedFile, error)

func OpenLocalStageFile(path string, flags int, mode os.FileMode) (StagedFile, error) {
	return os.OpenFile(path, flags, mode)
}

// StageExclusive writes and hashes a member inside an admitted, unpublished
// generation. On failure the caller owns cleanup of that generation. It may
// only publish the directory after every member and the directory are synced.
func StageExclusive(openFile OpenStageFile, target string, source io.Reader, size int64, mode os.FileMode) ([32]byte, error) {
	if openFile == nil || source == nil || size < 0 || size == math.MaxInt64 {
		return [32]byte{}, ErrOperations
	}
	output, err := openFile(target, os.O_CREATE|os.O_EXCL|os.O_WRONLY, mode)
	if err != nil {
		return [32]byte{}, err
	}
	closed := false
	defer func() {
		if !closed {
			_ = output.Close()
		}
	}()
	hash := sha256.New()
	written, copyErr := io.Copy(io.MultiWriter(output, hash), io.LimitReader(source, size+1))
	modeErr := output.Chmod(mode.Perm())
	syncErr := output.Sync()
	closeErr := output.Close()
	closed = true
	if copyErr != nil || modeErr != nil || syncErr != nil || closeErr != nil || written != size {
		return [32]byte{}, errors.Join(copyErr, modeErr, syncErr, closeErr, ErrStage)
	}
	return [32]byte(hash.Sum(nil)), nil
}
