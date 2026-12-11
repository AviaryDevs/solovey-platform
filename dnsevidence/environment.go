package dnsevidence

import (
	"net"
	"net/netip"
	"slices"
)

type Interface struct {
	Name     string
	Eligible bool
}

type Resolve1NameState string

const (
	Resolve1NameUnknown        Resolve1NameState = "unknown"
	Resolve1NameUnclaimed      Resolve1NameState = "unclaimed"
	Resolve1NameCurrentProcess Resolve1NameState = "current-process"
	Resolve1NameOtherProcess   Resolve1NameState = "other-process"
)

// Environment is an observation, not a grant of network or D-Bus permission.
// The official runtime owner still authorizes/claims resources when starting.
// Deployment-specific tests/adapters can supply observations without OS guesses.
type Environment struct {
	InterfacesAvailable bool
	Interfaces          []Interface
	SystemBusAvailable  bool
	Resolve1Name        Resolve1NameState
}

func (e Environment) MulticastNames() []string {
	var names []string
	if e.InterfacesAvailable {
		for _, candidate := range e.Interfaces {
			if candidate.Eligible && candidate.Name != "" {
				names = append(names, candidate.Name)
			}
		}
	}
	slices.Sort(names)
	return slices.Compact(names)
}

// ObserveEnvironment reads local interface and system bus eligibility.
func ObserveEnvironment() Environment {
	var result Environment
	interfaces, err := net.Interfaces()
	if err == nil {
		result.InterfacesAvailable = true
		for _, candidate := range interfaces {
			eligible := candidate.Flags&net.FlagUp != 0 && candidate.Flags&net.FlagMulticast != 0 && candidate.Flags&net.FlagLoopback == 0
			if eligible {
				eligible = false
				addresses, addressErr := candidate.Addrs()
				if addressErr == nil {
					for _, address := range addresses {
						prefix, parseErr := netip.ParsePrefix(address.String())
						if parseErr == nil && !prefix.Addr().IsLoopback() && !prefix.Addr().Is4In6() {
							eligible = true
							break
						}
					}
				}
			}
			result.Interfaces = append(result.Interfaces, Interface{Name: candidate.Name, Eligible: eligible})
		}
	}
	result.SystemBusAvailable, result.Resolve1Name = observeResolve1()
	return result
}
