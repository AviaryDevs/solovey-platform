//go:build linux

package brokertransport

import (
	"context"
	"errors"
	"io"
	"net"
	"path/filepath"
	"testing"
	"time"
)

func TestListenerBoundsConnectionsAndWaitsForHandlers(t *testing.T) {
	addr := &net.UnixAddr{Name: filepath.Join(t.TempDir(), "broker.sock"), Net: "unix"}
	listener, err := net.ListenUnix("unix", addr)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	server := NewServer()
	served := make(chan error, 1)
	done := make(chan struct{})
	entered := make(chan struct{}, 33)
	exits := make(chan error, 33)
	go func() {
		defer close(done)
		served <- server.Serve(ctx, listener, func(_ context.Context, connection *net.UnixConn) {
			entered <- struct{}{}
			var request [1]byte
			_, err := connection.Read(request[:])
			exits <- err
		})
	}()
	t.Cleanup(func() {
		cancel()
		_ = listener.Close()
		<-done
		server.ShutdownConnections()
		server.WaitConnections()
	})
	dial := func() *net.UnixConn {
		t.Helper()
		connection, err := net.DialUnix("unix", nil, addr)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = connection.Close() })
		return connection
	}
	for i := 0; i < 32; i++ {
		dial()
		select {
		case <-entered:
		case <-time.After(5 * time.Second):
			t.Fatalf("connection %d was not dispatched", i)
		}
	}
	extra := dial()
	if err := extra.SetReadDeadline(time.Now().Add(5 * time.Second)); err != nil {
		t.Fatal(err)
	}
	var response [1]byte
	if _, err := extra.Read(response[:]); !errors.Is(err, io.EOF) {
		t.Fatalf("over-limit connection was not closed: %v", err)
	}
	cancel()
	if err := listener.Close(); err != nil {
		t.Fatal(err)
	}
	if err := <-served; err != nil {
		t.Fatal(err)
	}
	server.ShutdownConnections()
	server.WaitConnections()
	if len(entered) != 0 || len(exits) != 32 {
		t.Fatalf("extra dispatches=%d finished handlers=%d", len(entered), len(exits))
	}
	for range 32 {
		if err := <-exits; !errors.Is(err, net.ErrClosed) {
			t.Fatalf("shutdown did not interrupt the active read: %v", err)
		}
	}
}
