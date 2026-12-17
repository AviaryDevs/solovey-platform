package memoryevidence

import (
	"errors"
	"os"
	"strconv"
	"strings"
	"testing"
)

func TestCgroupHeadroomDistinguishesHardLimitAndThrottle(t *testing.T) {
	const mib = 1 << 20
	const root = "/sys/fs/cgroup"
	const leaf = "/system.slice/broker.service"
	files := map[string]string{
		root + leaf + "/memory.max":           strconv.Itoa(64 * mib),
		root + leaf + "/memory.high":          "max",
		root + leaf + "/memory.current":       strconv.Itoa(16 * mib),
		root + "/system.slice/memory.max":     strconv.Itoa(100 * mib),
		root + "/system.slice/memory.high":    strconv.Itoa(50 * mib),
		root + "/system.slice/memory.current": strconv.Itoa(47 * mib),
		root + "/memory.max":                  strconv.Itoa(2 * mib),
		root + "/memory.current":              strconv.Itoa(mib),
	}
	read := func(name string) (string, error) {
		if raw, ok := files[name]; ok {
			return raw, nil
		}
		return "", os.ErrNotExist
	}
	check := func(includeRoot bool, want CgroupHeadroom) {
		t.Helper()
		got, err := readCgroupHeadroom(root, leaf, includeRoot, read)
		if err != nil || got != want {
			t.Fatalf("headroom = %+v (%v), want %+v", got, err, want)
		}
	}
	check(false, CgroupHeadroom{Hard: Headroom{48 * mib, true}, High: Headroom{3 * mib, true}})
	check(true, CgroupHeadroom{Hard: Headroom{mib, true}, High: Headroom{3 * mib, true}})
	files[root+"/system.slice/memory.high"] = "max"
	check(false, CgroupHeadroom{Hard: Headroom{48 * mib, true}})
	files[root+leaf+"/memory.current"] = strconv.Itoa(65 * mib)
	files[root+leaf+"/memory.high"] = strconv.Itoa(50 * mib)
	check(false, CgroupHeadroom{Hard: Headroom{0, true}, High: Headroom{0, true}})
	delete(files, root+leaf+"/memory.current")
	if _, err := readCgroupHeadroom(root, leaf, false, read); err == nil {
		t.Fatal("a finite limit with unavailable usage was accepted")
	}
	if _, err := readCgroupHeadroom(root, "/system.slice/../other", false, read); err == nil {
		t.Fatal("noncanonical membership was accepted")
	}
}

func TestReadDescendantCounterIsBounded(t *testing.T) {
	file := t.TempDir() + "/memory.high"
	if err := os.WriteFile(file, []byte(strings.Repeat("0", 65)), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := counterReader(openBounded, 64)(file); err == nil || errors.Is(err, os.ErrNotExist) {
		t.Fatalf("overlength counter was treated as absent: %v", err)
	}
}
