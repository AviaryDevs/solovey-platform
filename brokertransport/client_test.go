package brokertransport

import (
	"context"
	"errors"
	"io"
	"net"
	"testing"
	"time"

	"github.com/AviaryDevs/solovey-platform/brokerframe"
	"github.com/AviaryDevs/solovey-platform/brokerstate"
)

func TestClientExchangeAttestsBeforeRequestBytes(t *testing.T) {
	conn, peer := net.Pipe()
	t.Cleanup(func() { _ = conn.Close(); _ = peer.Close() })
	req := brokerstate.Request{ProtocolVersion: brokerstate.ProtocolVersion, RequestID: "test-1"}
	exchange, err := PrepareClientExchange(req, true)
	if err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(2 * time.Second)
	if err := peer.SetReadDeadline(deadline); err != nil {
		t.Fatal(err)
	}
	denied := errors.New("peer not admitted")
	receipt, err := exchange.Invoke(t.Context(), deadline,
		func(context.Context) (net.Conn, error) { return conn, nil },
		func(net.Conn) error { return denied }, nil)
	if receipt != nil || !errors.Is(err, denied) || errors.Is(err, ErrOutcomeUnconfirmed) {
		t.Fatalf("pre-write rejection changed outcome: %v %v", receipt, err)
	}
	var b [1]byte
	if n, err := peer.Read(b[:]); n != 0 || err != io.EOF {
		t.Fatalf("rejected peer must see closed connection without request bytes, got %d %v", n, err)
	}
}

func TestClientExchangeChecksReplyBeforeDecodingTarget(t *testing.T) {
	request := brokerstate.Request{ProtocolVersion: brokerstate.ProtocolVersion, CapabilityRevision: "test-1",
		Role: "fixture", Verb: "fixture.observe", RequestID: "read-1", OperationID: "receipt-test"}
	payload := []byte(`{"value":"fixture"}`)
	for _, test := range []struct {
		name  string
		alter func(*brokerstate.Response)
		valid bool
	}{
		{name: "valid", valid: true},
		{name: "other operation", alter: func(r *brokerstate.Response) { r.OperationID = "other" }},
		{name: "unconfirmed digest", alter: func(r *brokerstate.Response) { r.PayloadDigest = "mismatch" }},
	} {
		t.Run(test.name, func(t *testing.T) {
			deadline := time.Now().Add(2 * time.Second)
			conn, peer := net.Pipe()
			t.Cleanup(func() { _ = conn.Close(); _ = peer.Close() })
			if err := peer.SetDeadline(deadline); err != nil {
				t.Fatal(err)
			}
			exchange, err := PrepareClientExchange(request, true)
			if err != nil {
				t.Fatal(err)
			}
			reply := brokerstate.Response{ProtocolVersion: request.ProtocolVersion, CapabilityRevision: request.CapabilityRevision,
				Verb: request.Verb, RequestID: request.RequestID, OperationID: request.OperationID,
				OK: true, Payload: payload, PayloadDigest: brokerstate.Digest(payload)}
			if test.alter != nil {
				test.alter(&reply)
			}
			done := make(chan error, 1)
			go func() {
				var actual brokerstate.Request
				if err := brokerstate.ReadFrame(peer, &actual, brokerstate.MaxRequestBytes); err != nil {
					done <- err
					return
				}
				done <- brokerframe.WriteFrame(peer, reply, brokerstate.MaxResponseBytes)
			}()
			target := struct {
				Value string `json:"value"`
			}{"unchanged"}
			_, err = exchange.Invoke(t.Context(), deadline, func(context.Context) (net.Conn, error) { return conn, nil }, nil, &target)
			if err := <-done; err != nil {
				t.Fatal(err)
			}
			if test.valid && (err != nil || target.Value != "fixture") {
				t.Fatalf("valid exchange lost payload: %+v %v", target, err)
			}
			if !test.valid && (!errors.Is(err, ErrOutcomeUnconfirmed) || target.Value != "unchanged") {
				t.Fatalf("unconfirmed exchange changed target: %+v %v", target, err)
			}
		})
	}
}
