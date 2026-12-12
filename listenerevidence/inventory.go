package listenerevidence

import hostfacts "github.com/AviaryDevs/solovey-host/componenthost/hostsurface"

// RawProcess is observed process evidence, not an ownership decision.
type RawProcess struct {
	PID              int
	ParentPID        int
	SessionID        int
	StartTime        string
	Executable       string
	ExeDevice        uint64
	ExeInode         uint64
	UID              int
	GID              int
	ControlGroup     string
	EvidenceRevision string
	ProviderRevision string
}

// RawSocket describes a listening candidate and any observed processes.
type RawSocket struct {
	Network   hostfacts.Network
	Family    hostfacts.Family
	Bind      string
	Port      uint16
	Protocol  string
	Inode     string
	Processes []RawProcess
}

// PlatformSnapshot reports an inventory within the requested observation budget.
type PlatformSnapshot struct {
	Sockets     []RawSocket
	Truncated   bool
	ReasonCodes []string
}
