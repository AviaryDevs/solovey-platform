// Package fileevidence reads bounded local file snapshots.
package fileevidence

import (
	"context"
	"errors"
	"io"
	"math"
	"os"
)

var ErrStableRead = errors.New("unable to read a stable regular file")

// ReadStableRegularFile reads an already admitted path and returns a complete
// snapshot when its size and modification time agree before and after reading.
// It accepts only a nonempty regular file within limit bytes.
func ReadStableRegularFile(ctx context.Context, path string, limit int64) ([]byte, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if limit < 1 || limit == math.MaxInt64 {
		return nil, ErrStableRead
	}
	// Check the file type before opening and check the opened file before reading.
	info, err := os.Stat(path)
	if err != nil || !info.Mode().IsRegular() || info.Size() == 0 || info.Size() > limit {
		return nil, ErrStableRead
	}
	file, err := os.Open(path)
	if err != nil {
		return nil, ErrStableRead
	}
	defer file.Close()
	before, err := file.Stat()
	if err != nil || !before.Mode().IsRegular() || before.Size() == 0 || before.Size() > limit {
		return nil, ErrStableRead
	}
	raw, err := io.ReadAll(io.LimitReader(file, limit+1))
	if err != nil || len(raw) == 0 || int64(len(raw)) > limit {
		return nil, ErrStableRead
	}
	after, err := file.Stat()
	if err != nil || before.Size() != after.Size() || !before.ModTime().Equal(after.ModTime()) || int64(len(raw)) != after.Size() {
		return nil, ErrStableRead
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return raw, nil
}
