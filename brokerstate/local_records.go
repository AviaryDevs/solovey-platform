package brokerstate

import (
	"encoding/json"
	"errors"
	"sync"
	"time"
)

// LocalRecords covers server-owned transitions that are never replayed as
// framed requests. It is usable only inside its journal callback.
type LocalRecords struct {
	mu       sync.Mutex
	journal  *FileJournal
	resource string
}

type LocalStatus struct {
	Sequence      uint64
	FenceSequence uint64
	Unresolved    bool
}

// WithLocalRecords holds the same lock as Begin/Commit. A callback must use
// only the provided LocalRecords, not re-enter the parent journal.
func (j *FileJournal) WithLocalRecords(resource string, use func(*LocalRecords) error) error {
	if j == nil || !safeIdentifier(resource) || use == nil {
		return errors.New("broker local record scope is invalid")
	}
	j.mu.Lock()
	defer j.mu.Unlock()
	records := &LocalRecords{journal: j, resource: resource}
	defer func() {
		records.mu.Lock()
		records.journal = nil
		records.mu.Unlock()
	}()
	return use(records)
}

func (records *LocalRecords) Status() LocalStatus {
	records.mu.Lock()
	defer records.mu.Unlock()
	j := records.journal
	if j == nil {
		return LocalStatus{Unresolved: true}
	}
	return LocalStatus{Sequence: j.sequence, FenceSequence: j.fences[records.resource], Unresolved: len(j.unresolved) != 0}
}

func (records *LocalRecords) Seen(idempotencyKey string) bool {
	records.mu.Lock()
	defer records.mu.Unlock()
	if records.journal == nil {
		return true
	}
	_, exists := records.journal.replays[idempotencyKey]
	return exists
}

// Retained returns only a live, committed result for the scoped resource.
// Copies keep callers from modifying indexed receipt authority.
func (records *LocalRecords) Retained(verb Verb) (Response, bool, error) {
	records.mu.Lock()
	defer records.mu.Unlock()
	j := records.journal
	if j == nil || !validVerb(string(verb)) {
		return Response{}, false, errors.New("broker local record scope is invalid")
	}
	row, ok := j.liveCompleted[completedMutationKey(records.resource, verb, records.resource)]
	if !ok {
		return Response{}, false, nil
	}
	if row.Receipt == nil || row.Response == nil || !row.Response.OK || validateJournalRow(row) != nil {
		return Response{}, true, errors.New("broker retained local receipt is invalid")
	}
	response, receipt := *row.Response, *row.Receipt
	response.Receipt = &receipt
	response.Payload = append(json.RawMessage(nil), row.Payload...)
	return response, true, nil
}

// Complete adds one completed row. There is no active row to replay for a
// local checkpoint, but it consumes the next fence in the shared ledger.
func (records *LocalRecords) Complete(request Request, peerRevision string, response Response, policy CompletionPolicy, now time.Time) error {
	records.mu.Lock()
	defer records.mu.Unlock()
	j := records.journal
	if j == nil || request.OperationID != records.resource || request.Fence.Resource != records.resource ||
		request.BootID != j.bootID || !validVerb(string(request.Verb)) || !digestPattern.MatchString(peerRevision) {
		return errors.New("broker local record authority is invalid")
	}
	if request.Fence.Sequence == 0 || request.Fence.Sequence != j.fences[records.resource]+1 || j.sequence+1 == 0 || len(j.unresolved) != 0 {
		return Failure(CodeRecoveryRequired, "broker journal has unresolved or exhausted mutation authority")
	}
	receipt := j.newMutationReceiptLocked(request, peerRevision, now)
	_, err := j.commitLocked(request, receipt, response, policy, now)
	return err
}
