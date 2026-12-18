package durablefs

import (
	"io"
	"os"
	"path/filepath"
)

// WriteCacheFile publishes a reproducible cache at an already admitted path.
// It syncs the file before replacing it. Unlike Write, it does not change
// ownership or require directory durability, including on Windows.
func WriteCacheFile(path string, data []byte, perm os.FileMode) (err error) {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o750); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, "."+filepath.Base(path)+"-*.tmp")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	defer func() {
		if err != nil {
			_ = os.Remove(tmpPath)
		}
	}()

	if n, writeErr := tmp.Write(data); writeErr != nil || n != len(data) {
		_ = tmp.Close()
		if writeErr != nil {
			return writeErr
		}
		return io.ErrShortWrite
	}
	if err = tmp.Chmod(perm); err != nil {
		_ = tmp.Close()
		return err
	}
	if err = tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err = tmp.Close(); err != nil {
		return err
	}
	if err = os.Rename(tmpPath, path); err != nil {
		return err
	}
	return os.Chmod(path, perm)
}
