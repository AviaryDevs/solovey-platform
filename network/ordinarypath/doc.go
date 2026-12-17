// Package ordinarypath provides unprivileged Linux socket execution with
// before/after egress evidence. It does not attest caller authority, configure
// networking, enforce application-specific destination policy or use raw ICMP
// sockets. Execution is available only on Linux.
package ordinarypath

import "errors"

var (
	ErrUnobservable    = errors.New("ordinary socket path could not be observed")
	ErrTargetRejected  = errors.New("address is not an ordinary unicast target")
	ErrEchoUnavailable = errors.New("ordinary ICMP echo socket is unavailable")
	ErrEchoNotSent     = errors.New("ordinary ICMP echo was not sent")
)
