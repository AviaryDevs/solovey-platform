package brokerstate

import (
	"context"
	"sync"
	"time"
)

// Dispatcher runs operations already bound by the host's typed registry.
// The zero value is ready to use. Use one per authority domain and do not
// copy it after first use. It does not grant authority or add verbs.
type Dispatcher struct{ mutation sync.Mutex }

// LockLocalAuthority serializes an installed owner's non-request cleanup with
// ordinary durable mutations and non-replayable local authority operations.
func (d *Dispatcher) LockLocalAuthority() func() {
	d.mutation.Lock()
	return d.mutation.Unlock
}

// DispatchPolicy comes from the admitted definition, not the request payload.
type DispatchPolicy struct {
	Role               Role
	BootID             string
	CapabilityRevision string
	Mutation           bool
	SerialLocal        bool
	Completion         CompletionPolicy
}

// DispatchHooks are supplied by the composing broker. Recheck verifies the
// authenticated connection/authority generation immediately before effects.
// A caller without a connection supplies its admitted in-process operation.
type DispatchHooks struct {
	Recheck func() error
	Invoke  func(context.Context) (any, error)
	Begin   func(digest string, now time.Time) (*Response, *Receipt, error)
	Commit  func(*Receipt, Response, CompletionPolicy, time.Time) (Response, error)
}

// DispatchOutcome contains a bounded wire response. The errors are for local
// classification only; neither is serialized into the reply.
type DispatchOutcome struct {
	Response     Response
	GateError    error `json:"-"`
	HandlerError error `json:"-"`
}

func (d *Dispatcher) Dispatch(ctx context.Context, request Request, policy DispatchPolicy, now func() time.Time, hooks DispatchHooks) DispatchOutcome {
	var outcome DispatchOutcome
	fail := func(code ErrorCode, message string) {
		outcome.Response = FailureResponse(request, policy.CapabilityRevision, code, message)
	}
	if request.BootID != policy.BootID {
		fail(CodeCapability, "broker boot identity changed")
		return outcome
	}
	if now == nil {
		now = time.Now
	}
	started := now().UTC()
	if err := request.Validate(started, policy.CapabilityRevision, policy.Role, policy.Mutation); err != nil {
		fail(PublicFailure(err))
		return outcome
	}
	if hooks.Invoke == nil || (policy.Mutation && (hooks.Begin == nil || hooks.Commit == nil)) {
		fail(CodeInternal, "broker operation is not bound")
		return outcome
	}
	if ctx == nil {
		ctx = context.Background()
	}
	operationContext, cancel := context.WithDeadline(ctx, time.UnixMilli(request.DeadlineAt))
	defer cancel()
	checkGate := func() bool {
		if hooks.Recheck != nil {
			if err := hooks.Recheck(); err != nil {
				outcome.GateError = err
				fail(CodeUnauthorized, "broker peer identity changed")
				return false
			}
		}
		return true
	}
	if policy.SerialLocal || policy.Mutation {
		unlock := d.LockLocalAuthority()
		defer unlock()
	}
	var receipt *Receipt
	if policy.Mutation {
		if !checkGate() {
			return outcome
		}
		replay, active, err := hooks.Begin(RequestDigest(request), started)
		if err != nil {
			outcome.HandlerError = err
			fail(PublicFailure(err))
			return outcome
		}
		if replay != nil {
			outcome.Response = *replay
			return outcome
		}
		receipt = active
	}
	if checkGate() {
		result, err := invokeDispatch(operationContext, policy.Mutation, hooks.Invoke)
		outcome.Response = SuccessResponse(request, policy.CapabilityRevision)
		if err != nil {
			outcome.HandlerError = err
			fail(PublicFailure(err))
		} else if result != nil {
			payload, digest, marshalErr := MarshalPayload(result)
			if marshalErr != nil || len(payload)+4096 > MaxResponseBytes {
				fail(CodeInternal, "broker response exceeds its bounded contract")
			} else {
				outcome.Response.Payload, outcome.Response.PayloadDigest = payload, digest
			}
		}
	}
	if policy.Mutation {
		committed, err := hooks.Commit(receipt, outcome.Response, policy.Completion, time.Now().UTC())
		if err != nil {
			fail(CodeRecoveryRequired, "broker receipt persistence requires recovery")
			return outcome
		}
		outcome.Response = committed
	}
	return outcome
}

func invokeDispatch(ctx context.Context, mutation bool, invoke func(context.Context) (any, error)) (result any, err error) {
	defer func() {
		if recover() != nil {
			code := CodeInternal
			message := "broker handler failed"
			if mutation {
				code = CodeRecoveryRequired
				message = "broker mutation outcome requires recovery"
			}
			result, err = nil, Failure(code, message)
		}
	}()
	return invoke(ctx)
}

func SuccessResponse(request Request, capabilityRevision string) Response {
	return Response{ProtocolVersion: ProtocolVersion, CapabilityRevision: capabilityRevision,
		RequestID: request.RequestID, OperationID: request.OperationID, Verb: request.Verb, OK: true}
}

func FailureResponse(request Request, capabilityRevision string, code ErrorCode, message string) Response {
	if len(message) > 160 {
		message = "broker operation failed"
	}
	return Response{ProtocolVersion: ProtocolVersion, CapabilityRevision: capabilityRevision,
		RequestID: request.RequestID, OperationID: request.OperationID, Verb: request.Verb,
		Code: code, Message: message}
}
