package memoryevidence

import (
	"bufio"
	"errors"
	"io"
	"os"
	"runtime"
	"strconv"
	"strings"
)

var ErrPSIInvalid = errors.New("memory PSI some avg10 is invalid")

// ObserveMemoryPSISomeAvg10 reads Linux memory pressure stall time in percent.
func ObserveMemoryPSISomeAvg10() (float64, error) {
	if runtime.GOOS != "linux" {
		return 0, ErrUnsupported
	}
	file, err := os.Open("/proc/pressure/memory")
	if err != nil {
		return 0, err
	}
	defer file.Close()
	return parseMemoryPSISomeAvg10(file)
}

func parseMemoryPSISomeAvg10(read io.Reader) (float64, error) {
	scanner := bufio.NewScanner(io.LimitReader(read, 64<<10))
	for scanner.Scan() {
		fields := strings.Fields(scanner.Text())
		if len(fields) == 0 || fields[0] != "some" {
			continue
		}
		for _, field := range fields[1:] {
			if raw, ok := strings.CutPrefix(field, "avg10="); ok {
				value, err := strconv.ParseFloat(raw, 64)
				if err == nil {
					return value, nil
				}
			}
		}
	}
	return 0, errors.Join(ErrPSIInvalid, scanner.Err())
}
