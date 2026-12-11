//go:build !linux

package dnsevidence

func observeResolve1() (bool, Resolve1NameState) { return false, Resolve1NameUnknown }
