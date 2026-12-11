//go:build !linux

package brokertransport

import "net"

func PrepareListener(*net.UnixListener) error { return nil }
func PrepareConnection(*net.UnixConn) error   { return nil }
