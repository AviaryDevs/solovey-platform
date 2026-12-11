// Package listen provides TCP listener operations for the local platform.
package listen

import "net"

// ListenResult records the effective listener and any admitted fallback.
type ListenResult struct {
	Listener      net.Listener
	RequestedAddr string
	FallbackAddr  string
	Fallback      bool
	BindError     error
}

// TCPWithLoopbackFallback listens on addr. If the requested host is explicit
// and its address is unavailable locally, it retries on IPv4 loopback. The
// optional report callback runs before the retry, including a failed retry.
func TCPWithLoopbackFallback(addr, host, port string, report func(requested string, cause error, fallback string)) (ListenResult, error) {
	result := ListenResult{RequestedAddr: addr}
	listener, err := net.Listen("tcp", addr)
	if err == nil {
		result.Listener = listener
		return result, nil
	}
	if !shouldFallback(err) || host == "" {
		return result, err
	}
	fallback := net.JoinHostPort("127.0.0.1", port)
	if report != nil {
		report(addr, err, fallback)
	}
	listener, fallbackErr := net.Listen("tcp", fallback)
	if fallbackErr != nil {
		return result, fallbackErr
	}
	result.Listener = listener
	result.FallbackAddr = fallback
	result.Fallback = true
	result.BindError = err
	return result, nil
}

// shouldFallback reports whether err is the kind of bind error that points
// at a stale listen address inherited from another machine (the address is
// syntactically valid but the kernel does not own it).
func shouldFallback(err error) bool {
	return isAddrNotAvailable(err)
}
