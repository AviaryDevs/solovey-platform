package processevidence

import (
	"bufio"
	"errors"
	"io"
	"os"
	"runtime"
	"strconv"
	"strings"
)

// ObserveSelfOpenFileSoftLimit observes the process's finite Linux file limit.
// An unsupported or unlimited limit is not represented as zero capacity.
func ObserveSelfOpenFileSoftLimit() (uint64, error) {
	if runtime.GOOS != "linux" {
		return 0, errors.New("process limits are unsupported")
	}
	file, err := os.Open("/proc/self/limits")
	if err != nil {
		return 0, err
	}
	defer file.Close()
	return parseOpenFileSoftLimit(file)
}

func parseOpenFileSoftLimit(read io.Reader) (uint64, error) {
	scanner := bufio.NewScanner(io.LimitReader(read, 64<<10))
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if !strings.HasPrefix(line, "Max open files") {
			continue
		}
		fields := strings.Fields(strings.TrimPrefix(line, "Max open files"))
		if len(fields) == 0 || fields[0] == "unlimited" {
			return 0, errors.New("process open-file limit is unbounded")
		}
		return strconv.ParseUint(fields[0], 10, 64)
	}
	return 0, errors.Join(scanner.Err(), errors.New("process open-file limit is absent"))
}
