// Package pressureevidence collects bounded local resource facts. It does not
// choose thresholds, persist snapshots, or decide whether a Panel operation is
// allowed.
package pressureevidence

import (
	"context"
	"errors"
	"os"
	"runtime"
	"strings"
	"time"

	domain "github.com/AviaryDevs/solovey-host/resourcepressure"
	"github.com/AviaryDevs/solovey-platform/memoryevidence"
	"github.com/AviaryDevs/solovey-platform/processevidence"
	"github.com/shirou/gopsutil/v4/disk"
	"github.com/shirou/gopsutil/v4/mem"
	"github.com/shirou/gopsutil/v4/process"
)

type Paths struct {
	DataPath string
	TempPath string
	WALPath  string
}

// SystemCollector observes host facts using caller-supplied paths and policy
// thresholds. Thresholds are data, not Platform policy.
type SystemCollector struct {
	Paths      Paths
	Thresholds []domain.Threshold
}

func (c SystemCollector) Collect(ctx context.Context, now time.Time) []domain.Signal {
	result := make([]domain.Signal, 0, 24)
	expires := now.Add(domain.DefaultFreshness).Unix()
	add := func(signal domain.Signal) {
		signal.ObservedAt, signal.ExpiresAt = now.Unix(), expires
		result = append(result, signal)
	}
	dataPath := c.Paths.DataPath
	if dataPath == "" {
		dataPath = "."
	}
	tempPath := c.Paths.TempPath
	if tempPath == "" {
		tempPath = os.TempDir()
	}
	if usage, err := disk.Usage(dataPath); err == nil && usage.Total > 0 {
		add(domain.Signal{ID: "filesystem.data.free_ratio", Status: domain.ProviderSupported, Value: float64(usage.Free) / float64(usage.Total), Unit: "ratio"})
		add(c.boundedFilesystemFreeBytesSignal("filesystem.data.free_bytes", "filesystem_data_absolute_bytes_inapplicable", usage.Total, usage.Free))
		if usage.InodesTotal > 0 {
			add(domain.Signal{ID: "filesystem.data.free_inode_ratio", Status: domain.ProviderSupported, Value: float64(usage.InodesFree) / float64(usage.InodesTotal), Unit: "ratio"})
		} else {
			add(domain.Signal{ID: "filesystem.data.free_inode_ratio", Status: domain.ProviderUnsupported, ReasonCode: "filesystem_data_inode_limit_unavailable"})
		}
	} else {
		add(domain.Signal{ID: "filesystem.data.free_ratio", Status: domain.ProviderUnavailable, ReasonCode: "filesystem_data_unavailable"})
		add(domain.Signal{ID: "filesystem.data.free_bytes", Status: domain.ProviderUnavailable, ReasonCode: "filesystem_data_unavailable"})
		add(domain.Signal{ID: "filesystem.data.free_inode_ratio", Status: domain.ProviderUnavailable, ReasonCode: "filesystem_data_unavailable"})
	}
	if usage, err := disk.Usage(tempPath); err == nil && usage.Total > 0 {
		add(domain.Signal{ID: "filesystem.temp.free_ratio", Status: domain.ProviderSupported, Value: float64(usage.Free) / float64(usage.Total), Unit: "ratio"})
		add(c.boundedFilesystemFreeBytesSignal("filesystem.temp.free_bytes", "filesystem_temp_absolute_bytes_inapplicable", usage.Total, usage.Free))
		if usage.InodesTotal > 0 {
			add(domain.Signal{ID: "filesystem.temp.free_inode_ratio", Status: domain.ProviderSupported, Value: float64(usage.InodesFree) / float64(usage.InodesTotal), Unit: "ratio"})
		} else {
			add(domain.Signal{ID: "filesystem.temp.free_inode_ratio", Status: domain.ProviderUnsupported, ReasonCode: "filesystem_temp_inode_limit_unavailable"})
		}
	} else {
		add(domain.Signal{ID: "filesystem.temp.free_ratio", Status: domain.ProviderUnavailable, ReasonCode: "filesystem_temp_unavailable"})
		add(domain.Signal{ID: "filesystem.temp.free_bytes", Status: domain.ProviderUnavailable, ReasonCode: "filesystem_temp_unavailable"})
		add(domain.Signal{ID: "filesystem.temp.free_inode_ratio", Status: domain.ProviderUnavailable, ReasonCode: "filesystem_temp_unavailable"})
	}
	if memory, err := mem.VirtualMemoryWithContext(ctx); err == nil && memory.Total > 0 {
		add(domain.Signal{ID: "memory.used_ratio", Status: domain.ProviderSupported, Value: float64(memory.Used) / float64(memory.Total), Unit: "ratio"})
	} else {
		add(domain.Signal{ID: "memory.used_ratio", Status: domain.ProviderUnavailable, ReasonCode: "memory_observation_unavailable"})
	}
	if c.Paths.WALPath == "" {
		add(domain.Signal{ID: "sqlite.wal.bytes", Status: domain.ProviderUnavailable, ReasonCode: "sqlite_wal_path_unavailable"})
	} else if info, err := os.Stat(c.Paths.WALPath); err == nil {
		add(domain.Signal{ID: "sqlite.wal.bytes", Status: domain.ProviderSupported, Value: float64(info.Size()), Unit: "bytes"})
	} else if errors.Is(err, os.ErrNotExist) {
		add(domain.Signal{ID: "sqlite.wal.bytes", Status: domain.ProviderSupported, Value: 0, Unit: "bytes"})
	} else {
		add(domain.Signal{ID: "sqlite.wal.bytes", Status: domain.ProviderUnavailable, ReasonCode: "sqlite_wal_unavailable"})
	}
	add(domain.Signal{ID: "sqlite.busy.rate", Status: domain.ProviderUnavailable, ReasonCode: "sqlite_busy_rate_not_instrumented"})
	add(domain.Signal{ID: "process.goroutines", Status: domain.ProviderSupported, Value: float64(runtime.NumGoroutine()), Unit: "count"})
	if current, err := process.NewProcessWithContext(ctx, int32(os.Getpid())); err == nil {
		if count, fdErr := current.NumFDsWithContext(ctx); fdErr == nil {
			add(domain.Signal{ID: "process.fd.count", Status: domain.ProviderSupported, Value: float64(count), Unit: "count"})
			if limit, limitErr := processevidence.ObserveSelfOpenFileSoftLimit(); limitErr == nil && limit > 0 {
				add(domain.Signal{ID: "process.fd.used_ratio", Status: domain.ProviderSupported, Value: float64(count) / float64(limit), Unit: "ratio"})
			} else {
				add(domain.Signal{ID: "process.fd.used_ratio", Status: domain.ProviderUnsupported, ReasonCode: "process_fd_limit_unavailable"})
			}
		} else {
			add(domain.Signal{ID: "process.fd.count", Status: domain.ProviderUnsupported, ReasonCode: "process_fd_ratio_unsupported"})
			add(domain.Signal{ID: "process.fd.used_ratio", Status: domain.ProviderUnsupported, ReasonCode: "process_fd_ratio_unsupported"})
		}
	} else {
		add(domain.Signal{ID: "process.fd.count", Status: domain.ProviderUnavailable, ReasonCode: "process_fd_observation_unavailable"})
		add(domain.Signal{ID: "process.fd.used_ratio", Status: domain.ProviderUnavailable, ReasonCode: "process_fd_observation_unavailable"})
	}
	add(cgroupMemorySignal(memoryevidence.ObserveSelfLeafUsage()))
	add(psiMemorySignal(memoryevidence.ObserveMemoryPSISomeAvg10()))
	for _, id := range []string{"http.active", "audit.queue.used_ratio", "operations.heavy.active", "websocket.active", "background.tasks.active", "artifacts.bytes", "logs.retention.bytes", "docker.posture", "deployment.posture", "host.protection.posture"} {
		add(domain.Signal{ID: id, Status: domain.ProviderUnavailable, ReasonCode: strings.ReplaceAll(id, ".", "_") + "_unavailable"})
	}
	return result
}

func (c SystemCollector) boundedFilesystemFreeBytesSignal(id, boundedReason string, total, free uint64) domain.Signal {
	var absoluteWarning, ratioWarning float64
	ratioID := strings.TrimSuffix(id, ".free_bytes") + ".free_ratio"
	for _, threshold := range c.Thresholds {
		switch threshold.ID {
		case id:
			absoluteWarning = threshold.Warning
		case ratioID:
			ratioWarning = threshold.Warning
		}
	}
	if absoluteWarning <= 0 || ratioWarning <= 0 {
		return domain.Signal{ID: id, Status: domain.ProviderUnavailable, ReasonCode: "pressure_threshold_unavailable"}
	}
	if float64(total) <= absoluteWarning/ratioWarning {
		return domain.Signal{ID: id, Status: domain.ProviderUnsupported, ReasonCode: boundedReason}
	}
	return domain.Signal{ID: id, Status: domain.ProviderSupported, Value: float64(free), Unit: "bytes"}
}

func cgroupMemorySignal(usage memoryevidence.LeafUsage, err error) domain.Signal {
	const id = "cgroup.memory.used_ratio"
	if err == nil {
		return domain.Signal{ID: id, Status: domain.ProviderSupported, Value: float64(usage.Current) / float64(usage.Maximum), Unit: "ratio"}
	}
	status, reason := domain.ProviderUnavailable, "cgroup_memory_limit_unavailable"
	switch {
	case errors.Is(err, memoryevidence.ErrUnsupported):
		status, reason = domain.ProviderUnsupported, "cgroup_not_supported"
	case errors.Is(err, memoryevidence.ErrMembershipUnavailable):
		reason = "cgroup_memory_leaf_unavailable"
	case errors.Is(err, memoryevidence.ErrMembershipInvalid):
		status, reason = domain.ProviderError, "cgroup_memory_leaf_invalid"
	case errors.Is(err, memoryevidence.ErrMountUnavailable):
		reason = "cgroup_memory_mount_unavailable"
	case errors.Is(err, memoryevidence.ErrMountInvalid):
		status, reason = domain.ProviderError, "cgroup_memory_mount_invalid"
	case errors.Is(err, memoryevidence.ErrMembershipChanged):
		reason = "cgroup_memory_leaf_changed"
	case errors.Is(err, memoryevidence.ErrLimitInvalid):
		status, reason = domain.ProviderError, "cgroup_memory_limit_invalid"
	}
	return domain.Signal{ID: id, Status: status, ReasonCode: reason}
}

func psiMemorySignal(value float64, err error) domain.Signal {
	const id = "psi.memory.some_avg10"
	switch {
	case err == nil:
		return domain.Signal{ID: id, Status: domain.ProviderSupported, Value: value, Unit: "percent"}
	case errors.Is(err, memoryevidence.ErrUnsupported):
		return domain.Signal{ID: id, Status: domain.ProviderUnsupported, ReasonCode: "psi_not_supported"}
	case errors.Is(err, memoryevidence.ErrPSIInvalid):
		return domain.Signal{ID: id, Status: domain.ProviderError, ReasonCode: "psi_memory_invalid"}
	default:
		return domain.Signal{ID: id, Status: domain.ProviderUnavailable, ReasonCode: "psi_memory_unavailable"}
	}
}
