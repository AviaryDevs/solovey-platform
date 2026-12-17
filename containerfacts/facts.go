// Package containerfacts reads local Linux process and mount observations.
// The facts do not attest the container engine or grant operation authority.
package containerfacts

import (
	"bufio"
	"bytes"
	"errors"
	"io"
	"os"
	"runtime"
	"strconv"
	"strings"

	"github.com/AviaryDevs/solovey-platform/mountevidence"
)

const maxProcessFactBytes = 64 << 10

type Facts struct {
	UID, GID              int
	NoNewPrivileges       bool
	EffectiveCapabilities uint64
	CapabilitiesKnown     bool
	Mounts                mountevidence.ExactMountOptions
	TUNDevice             bool
	UserNamespace         string
}

func Parse(uid, gid int, status, mountInfo, uidMap []byte, tun bool) Facts {
	properties := make(map[string]string)
	scanner := bufio.NewScanner(bytes.NewReader(status))
	for scanner.Scan() {
		if key, value, found := strings.Cut(scanner.Text(), ":"); found {
			properties[key] = strings.TrimSpace(value)
		}
	}
	bits, err := strconv.ParseUint(properties["CapEff"], 16, 64)
	return Facts{UID: uid, GID: gid, NoNewPrivileges: properties["NoNewPrivs"] == "1",
		EffectiveCapabilities: bits, CapabilitiesKnown: err == nil,
		Mounts: mountevidence.ParseExactMountOptions(mountInfo), TUNDevice: tun, UserNamespace: userNamespaceMode(uidMap)}
}

// DockerCompatible reports the existing local Docker/OCI detection heuristic.
// It neither connects to an engine nor certifies what started this process.
func DockerCompatible() bool {
	if runtime.GOOS != "linux" {
		return false
	}
	for _, path := range []string{"/.dockerenv", "/run/.containerenv"} {
		if info, err := os.Stat(path); err == nil && !info.IsDir() {
			return true
		}
	}
	data, _ := readProc("/proc/1/cgroup", maxProcessFactBytes)
	text := strings.ToLower(string(data))
	return strings.Contains(text, "docker") || strings.Contains(text, "containerd") || strings.Contains(text, "podman")
}

func ObserveSelf() (Facts, error) {
	if runtime.GOOS != "linux" {
		return Facts{}, errors.New("Linux container facts are unavailable")
	}
	status, err := readProc("/proc/self/status", maxProcessFactBytes)
	if err != nil {
		return Facts{}, err
	}
	mountInfo, err := readProc("/proc/self/mountinfo", mountevidence.MaxMountInfo)
	if err != nil {
		return Facts{}, err
	}
	uidMap, _ := readProc("/proc/self/uid_map", maxProcessFactBytes)
	_, tunErr := os.Stat("/dev/net/tun")
	return Parse(os.Geteuid(), os.Getegid(), status, mountInfo, uidMap, tunErr == nil), nil
}

func readProc(path string, maxBytes int64) ([]byte, error) {
	file, err := os.Open(path) // #nosec G304 -- callers supply fixed procfs paths.
	if err != nil {
		return nil, err
	}
	defer file.Close()
	data, err := io.ReadAll(io.LimitReader(file, maxBytes+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > maxBytes {
		return nil, errors.New("procfs container evidence exceeds bounds")
	}
	return data, nil
}

func userNamespaceMode(data []byte) string {
	fields := strings.Fields(string(data))
	if len(fields) != 3 || fields[0] != "0" {
		return "unknown"
	}
	length, err := strconv.ParseUint(fields[2], 10, 64)
	if err != nil {
		return "unknown"
	}
	if fields[1] == "0" && length >= 4294967295 {
		return "initial"
	}
	return "remapped"
}
