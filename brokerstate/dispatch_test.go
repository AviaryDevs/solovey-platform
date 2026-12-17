package brokerstate

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

func TestDispatcherGatesReceiptReplayAndEffects(t *testing.T) {
	var d Dispatcher
	now := time.Now().UTC()
	policy := DispatchPolicy{Role: "panel", BootID: "boot", CapabilityRevision: testCapabilityRevision, Mutation: true,
		Completion: CompletionPolicy{RetainUntilRelease: true}}
	request := brokerMutationRequest(t, now, 1, "dispatch-one")
	j := dispatchTestJournal(t, policy.BootID)
	denied := errors.New("private attestation detail")
	var calls []string
	var rejectAt, gates int
	hooks := DispatchHooks{
		Recheck: func() error {
			calls = append(calls, "gate")
			gates++
			if gates == rejectAt {
				return denied
			}
			return nil
		},
		Begin: func(digest string, started time.Time) (*Response, *Receipt, error) {
			calls = append(calls, "begin")
			if digest != RequestDigest(request) || !started.Equal(now) {
				t.Fatalf("begin lost request identity or start time: %q %s", digest, started)
			}
			return j.Begin(request, Digest([]byte("peer")), digest, started)
		},
		Invoke: func(ctx context.Context) (any, error) {
			calls = append(calls, "invoke")
			if deadline, ok := ctx.Deadline(); !ok || deadline.UnixMilli() != request.DeadlineAt {
				t.Fatalf("operation context deadline = %s, set = %v", deadline, ok)
			}
			return "result", nil
		},
		Commit: func(receipt *Receipt, response Response, completion CompletionPolicy, finished time.Time) (Response, error) {
			calls = append(calls, "commit")
			if receipt == nil || completion != policy.Completion || finished.Before(now) {
				t.Fatalf("commit lost receipt, completion policy or clock: %+v %+v %s", receipt, completion, finished)
			}
			return j.Commit(request, receipt, response, completion, finished)
		},
	}
	run := func(reject int, order ...string) DispatchOutcome {
		t.Helper()
		calls, gates, rejectAt = nil, 0, reject
		result := d.Dispatch(t.Context(), request, policy, func() time.Time { return now }, hooks)
		if !slices.Equal(calls, order) {
			t.Fatalf("dispatch order = %v, want %v", calls, order)
		}
		return result
	}
	first := run(0, "gate", "begin", "gate", "invoke", "commit").Response
	if !first.OK || first.Replay || first.Receipt == nil || string(first.Payload) != `"result"` || first.PayloadDigest != Digest(first.Payload) {
		t.Fatalf("first dispatch = %+v", first)
	}
	blocked := run(1, "gate")
	if blocked.Response.Code != CodeUnauthorized || blocked.Response.Receipt != nil || !errors.Is(blocked.GateError, denied) {
		t.Fatalf("denied replay exposed a stored result: %+v", blocked)
	}
	if data, err := json.Marshal(blocked); err != nil || strings.Contains(string(data), denied.Error()) || strings.Contains(string(data), "GateError") {
		t.Fatalf("diagnostic escaped its local boundary: %s (%v)", data, err)
	}
	replayed := run(0, "gate", "begin").Response
	if !replayed.OK || !replayed.Replay || replayed.Receipt == nil || replayed.Receipt.ReceiptDigest != first.Receipt.ReceiptDigest || !slices.Equal(replayed.Payload, first.Payload) {
		t.Fatalf("replay changed committed result: %+v", replayed)
	}
	request = brokerMutationRequest(t, now, 2, "dispatch-two")
	blocked = run(2, "gate", "begin", "gate", "commit")
	if blocked.Response.Code != CodeUnauthorized || blocked.Response.Receipt == nil || blocked.Response.Receipt.Outcome != "failed" || !errors.Is(blocked.GateError, denied) {
		t.Fatalf("post-begin denial did not close the receipt: %+v", blocked)
	}
}

func TestDispatcherClassifiesFailureWithoutLeakingEffects(t *testing.T) {
	for _, tc := range []struct {
		name       string
		mutation   bool
		commitFail bool
		invoke     func(context.Context) (any, error)
		code       ErrorCode
		message    string
	}{
		{"read panic", false, false, func(context.Context) (any, error) { panic("private") }, CodeInternal, "broker handler failed"},
		{"mutation panic", true, false, func(context.Context) (any, error) { panic("private") }, CodeRecoveryRequired, "broker mutation outcome requires recovery"},
		{"persistence failure", true, true, func(context.Context) (any, error) { return "uncommitted", nil }, CodeRecoveryRequired, "broker receipt persistence requires recovery"},
		{"oversize result", false, false, func(context.Context) (any, error) { return strings.Repeat("x", MaxResponseBytes), nil }, CodeInternal, "broker response exceeds its bounded contract"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var d Dispatcher
			now := time.Now().UTC()
			request := brokerMutationRequest(t, now, 1, "dispatch-one")
			policy := DispatchPolicy{Role: "panel", BootID: request.BootID, CapabilityRevision: request.CapabilityRevision, Mutation: tc.mutation}
			if !tc.mutation {
				request.IdempotencyKey, request.Fence = "", Fence{}
			}
			j := dispatchTestJournal(t, request.BootID)
			outcome := d.Dispatch(t.Context(), request, policy, nil, DispatchHooks{
				Invoke: tc.invoke,
				Begin: func(digest string, started time.Time) (*Response, *Receipt, error) {
					return j.Begin(request, Digest([]byte("peer")), digest, started)
				},
				Commit: func(receipt *Receipt, response Response, completion CompletionPolicy, finished time.Time) (Response, error) {
					if tc.commitFail {
						return response, errors.New("private persistence detail")
					}
					return j.Commit(request, receipt, response, completion, finished)
				},
			})
			r := outcome.Response
			if r.OK || r.Code != tc.code || r.Message != tc.message || r.Payload != nil || r.PayloadDigest != "" {
				t.Fatalf("failure response = %+v", r)
			}
			if tc.commitFail {
				unresolved := j.Unresolved()
				if r.Receipt != nil || len(unresolved) != 1 || unresolved[0].Outcome != "active" {
					t.Fatalf("failed persistence returned completed authority: %+v, unresolved = %+v", r, unresolved)
				}
			} else if tc.mutation && (r.Receipt == nil || r.Receipt.Outcome != "failed") {
				t.Fatalf("mutation failure receipt = %+v", r.Receipt)
			}
		})
	}
}

func TestDispatcherSerializesAuthorityOnOneLock(t *testing.T) {
	var d Dispatcher
	now := time.Now().UTC()
	wantLocked := func(held bool) {
		t.Helper()
		acquired := d.mutation.TryLock()
		if acquired {
			d.mutation.Unlock()
		}
		if acquired == held {
			t.Fatalf("authority lock held = %v, want %v", !acquired, held)
		}
	}
	request := brokerMutationRequest(t, now, 1, "dispatch-one")
	policy := DispatchPolicy{Role: "panel", BootID: request.BootID, CapabilityRevision: request.CapabilityRevision, Mutation: true}
	result := d.Dispatch(t.Context(), request, policy, nil, DispatchHooks{
		Recheck: func() error { wantLocked(true); return nil },
		Begin:   func(string, time.Time) (*Response, *Receipt, error) { wantLocked(true); return nil, &Receipt{}, nil },
		Invoke:  func(context.Context) (any, error) { wantLocked(true); return nil, nil },
		Commit: func(_ *Receipt, r Response, _ CompletionPolicy, _ time.Time) (Response, error) {
			wantLocked(true)
			return r, nil
		},
	})
	if !result.Response.OK {
		t.Fatalf("mutation response = %+v", result.Response)
	}
	request.IdempotencyKey, request.Fence = "", Fence{}
	policy.Mutation = false
	for _, serial := range []bool{true, false} {
		policy.SerialLocal = serial
		result = d.Dispatch(t.Context(), request, policy, nil, DispatchHooks{
			Invoke: func(context.Context) (any, error) { wantLocked(serial); return nil, nil },
		})
		if !result.Response.OK {
			t.Fatalf("read response = %+v", result.Response)
		}
	}
	unlock := d.LockLocalAuthority()
	wantLocked(true)
	unlock()
	wantLocked(false)
}

func dispatchTestJournal(t *testing.T, bootID string) *FileJournal {
	t.Helper()
	root := filepath.Join(t.TempDir(), "test-broker")
	if err := os.Mkdir(root, 0o700); err != nil {
		t.Fatal(err)
	}
	j, err := openTestJournal(root, bootID)
	if err != nil {
		t.Fatal(err)
	}
	return j
}
