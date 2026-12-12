//go:build !linux

package listenerevidence

import (
	"context"
	"errors"

	hostfacts "github.com/AviaryDevs/solovey-host/componenthost/hostsurface"
)

// ObserveInventory is unsupported outside Linux.
func ObserveInventory(context.Context, hostfacts.Limits) (PlatformSnapshot, error) {
	return PlatformSnapshot{}, errors.New("host surface collection is available only on Linux")
}
