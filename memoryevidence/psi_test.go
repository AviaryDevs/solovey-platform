package memoryevidence

import (
	"errors"
	"strings"
	"testing"
)

func TestMemoryPSISomeUsesOnlyTheTenSecondSomeWindow(t *testing.T) {
	input := "full avg10=2.00 avg60=3.00 avg300=4.00 total=10\nsome avg10=17.25 avg60=7.00 avg300=3.00 total=42\n"
	if value, err := parseMemoryPSISomeAvg10(strings.NewReader(input)); err != nil || value != 17.25 {
		t.Fatalf("memory stall observation = %v, %v", value, err)
	}
	for _, input := range []string{"full avg10=2.00", "some avg60=20.0", "some avg10=invalid", strings.Repeat("x", 64<<10) + "\nsome avg10=1"} {
		if _, err := parseMemoryPSISomeAvg10(strings.NewReader(input)); !errors.Is(err, ErrPSIInvalid) {
			t.Fatalf("malformed or oversized PSI became known: %v", err)
		}
	}
}
