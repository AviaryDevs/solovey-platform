package brokertransport

import (
	"context"
	"errors"
	"io"
	"net"
	"testing"
	"time"

	"github.com/AviaryDevs/solovey-platform/brokerstate"
)

func TestClientCancellationClosesConnectedResponseWait(t *testing.T) {
	clientSide, serverSide := net.Pipe()
	t.Cleanup(func() { _ = clientSide.Close(); _ = serverSide.Close() })
	requestRead, serverDone := make(chan struct{}), make(chan struct{})
	go func() {
		defer close(serverDone)
		var request brokerstate.Request
		if brokerstate.ReadFrame(serverSide, &request, brokerstate.MaxRequestBytes) == nil {
			close(requestRead)
		}
		_, _ = io.Copy(io.Discard, serverSide)
	}()
	request := brokerstate.Request{ProtocolVersion: brokerstate.ProtocolVersion, CapabilityRevision: "test-1",
		RequestID: "request-1", OperationID: "cancellation-fixture", Role: "fixture", Verb: "fixture.observe",
		BootID: "fixture-boot", DeadlineAt: time.Now().Add(2 * time.Minute).UnixMilli(), Payload: []byte("{}")}
	request.PayloadDigest = brokerstate.Digest(request.Payload)
	exchange, err := PrepareClientExchange(request, true)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	done := make(chan error, 1)
	go func() {
		_, err := exchange.Invoke(ctx, time.UnixMilli(request.DeadlineAt), func(context.Context) (net.Conn, error) { return clientSide, nil }, nil, nil)
		done <- err
	}()
	select {
	case <-requestRead:
	case <-time.After(2 * time.Second):
		t.Fatal("request did not reach the connected broker")
	}
	cancel()
	select {
	case err := <-done:
		if !errors.Is(err, ErrOutcomeUnconfirmed) {
			t.Fatalf("cancelled exchange returned %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("connected broker ignored caller cancellation")
	}
	select {
	case <-serverDone:
	case <-time.After(2 * time.Second):
		t.Fatal("cancelled request left its connection worker alive")
	}
}
