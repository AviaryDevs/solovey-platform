//go:build !windows

package listen

import (
	"errors"
	"syscall"
)

func isAddrNotAvailable(err error) bool {
	return errors.Is(err, syscall.EADDRNOTAVAIL)
}
