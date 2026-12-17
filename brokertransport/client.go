package brokertransport

import (
	"context"
	"errors"
	"fmt"
	"net"
	"time"

	"github.com/AviaryDevs/solovey-platform/brokerframe"
	"github.com/AviaryDevs/solovey-platform/brokerstate"
)

// ErrOutcomeUnconfirmed means the request may have reached the broker, but
// the client did not receive a usable reply. It does not authorize a retry.
var ErrOutcomeUnconfirmed = errors.New("privileged broker outcome unconfirmed")

// ClientExchange binds the response identity to the exact framed request.
// The caller chooses the existing typed operation and supplies endpoint authority.
type ClientExchange struct {
	request brokerstate.Request
	encoded []byte
}

// PrepareClientExchange encodes the existing local envelope. The caller can
// require the same strict JSON shape as the receiver before acquiring a socket.
func PrepareClientExchange(request brokerstate.Request, strictJSON bool) (ClientExchange, error) {
	encoded, err := brokerframe.MarshalFrame(request, brokerstate.MaxRequestBytes)
	if err == nil && strictJSON {
		err = brokerframe.ValidateJSON(encoded)
	}
	if err != nil {
		return ClientExchange{}, err
	}
	return ClientExchange{request: request, encoded: encoded}, nil
}

// Invoke owns one connected exchange, never a retry or a role/path decision.
// In production the endpoint owner attests the connected peer before any write.
// Fixtures may supply a trusted in-process connection and omit attestation.
func (exchange ClientExchange) Invoke(ctx context.Context, deadline time.Time, connect func(context.Context) (net.Conn, error), attest func(net.Conn) error, target any) (*brokerstate.Receipt, error) {
	if ctx == nil || connect == nil || len(exchange.encoded) == 0 {
		return nil, errors.New("broker client exchange is not configured")
	}
	connection, err := connect(ctx)
	if err != nil {
		return nil, fmt.Errorf("connect privileged broker: %w", err)
	}
	defer connection.Close()
	// Caller cancellation also bounds a connected read/write, not just the dial.
	stopCancellation := context.AfterFunc(ctx, func() { _ = connection.Close() })
	defer stopCancellation()
	if attest != nil {
		if err := attest(connection); err != nil {
			return nil, fmt.Errorf("attest privileged broker: %w", err)
		}
	}
	_ = connection.SetDeadline(deadline)
	if err := brokerframe.WriteFrameBytes(connection, exchange.encoded); err != nil {
		return nil, fmt.Errorf("%w: write request: %w", ErrOutcomeUnconfirmed, err)
	}
	request := exchange.request
	var response brokerstate.Response
	if err := brokerstate.ReadFrame(connection, &response, brokerstate.MaxResponseBytes); err != nil {
		return nil, fmt.Errorf("%w: read response: %w", ErrOutcomeUnconfirmed, err)
	}
	if response.ProtocolVersion != request.ProtocolVersion || response.CapabilityRevision != request.CapabilityRevision ||
		response.RequestID != request.RequestID || response.OperationID != request.OperationID || response.Verb != request.Verb {
		return nil, fmt.Errorf("%w: response identity mismatch", ErrOutcomeUnconfirmed)
	}
	if !response.OK {
		return response.Receipt, &brokerstate.PublicError{Code: response.Code, Safe: response.Message}
	}
	if len(response.Payload) > 0 {
		if response.PayloadDigest != brokerstate.Digest(response.Payload) {
			return response.Receipt, fmt.Errorf("%w: response digest mismatch", ErrOutcomeUnconfirmed)
		}
		if target != nil {
			if err := brokerstate.DecodePayload(response.Payload, target); err != nil {
				return response.Receipt, fmt.Errorf("%w: decode payload: %w", ErrOutcomeUnconfirmed, err)
			}
		}
	} else if target != nil {
		return response.Receipt, fmt.Errorf("%w: response payload is absent", ErrOutcomeUnconfirmed)
	}
	return response.Receipt, nil
}
