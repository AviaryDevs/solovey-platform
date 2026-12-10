// Package capability describes observed operating-system capabilities. Facts
// are evidence, not authorization, admission, or product readiness.
package capability

type Availability string

const (
	Available   Availability = "AVAILABLE"
	Unavailable Availability = "UNAVAILABLE"
	Unknown     Availability = "UNKNOWN"
)

// Fact describes availability at the selected provider boundary.
type Fact struct {
	Availability Availability `json:"availability"`
	Backend      string       `json:"backend"`
	Reason       string       `json:"reason"`
}
