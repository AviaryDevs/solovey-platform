package processevidence

import (
	"strings"
	"testing"
)

func TestOpenFileLimitReportsFiniteSoftLimit(t *testing.T) {
	for _, test := range []struct {
		input string
		want  uint64
	}{
		{"Max processes   100 200 processes\nMax open files   512 32768 files\n", 512},
		{"Max open files  unlimited unlimited files\n", 0},
		{"Max open files  invalid 1024 files\n", 0},
		{"Max processes 1024 2048 processes\n", 0},
	} {
		value, err := parseOpenFileSoftLimit(strings.NewReader(test.input))
		if value != test.want || (err != nil) != (test.want == 0) {
			t.Errorf("%q: limit=%d error=%v", test.input, value, err)
		}
	}
}
