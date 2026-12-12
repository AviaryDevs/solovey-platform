package brokerstate

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func testResponse(request Request) Response {
	return Response{ProtocolVersion: request.ProtocolVersion, CapabilityRevision: request.CapabilityRevision,
		RequestID: request.RequestID, OperationID: request.OperationID, Verb: request.Verb, OK: true}
}

func TestBrokerJournalReplayFenceRecoveryAndRestart(t *testing.T) {
	root := filepath.Join(t.TempDir(), "test-broker")
	if err := os.Mkdir(root, 0o700); err != nil {
		t.Fatal(err)
	}
	journal, err := openTestJournal(root, "boot-one")
	if err != nil {
		t.Fatal(err)
	}
	now := time.Unix(1_900_000_000, 0).UTC()
	request := brokerMutationRequest(t, now, 1, "idem-one")
	peer := Digest([]byte("peer"))
	digest := RequestDigest(request)
	replay, receipt, err := journal.Begin(request, peer, digest, now)
	if err != nil || replay != nil || receipt == nil {
		t.Fatalf("begin replay=%v receipt=%v err=%v", replay, receipt, err)
	}
	response, err := journal.Commit(request, receipt, testResponse(request), CompletionPolicy{}, now.Add(time.Second))
	if err != nil || response.Receipt == nil {
		t.Fatal(err)
	}
	if journal.rows[0].Receipt == nil || journal.rows[0].Receipt.Outcome != "active" || validateJournalRow(journal.rows[0]) != nil {
		t.Fatal("committing a mutation changed its persisted active receipt")
	}
	restartedAuthority, err := openTestJournal(root, "boot-two")
	if err != nil {
		t.Fatal(err)
	}
	authority, err := restartedAuthority.CompletedMutation(request.OperationID, request.Verb, request.Fence.Resource)
	if err != nil || !authority.OK || authority.OperationID != request.OperationID || authority.Verb != request.Verb {
		t.Fatalf("completed mutation authority=%#v err=%v", authority, err)
	}
	replay, _, err = journal.Begin(request, peer, digest, now.Add(2*time.Second))
	if err != nil || replay == nil || !replay.Replay {
		t.Fatalf("idempotent replay missing: %#v %v", replay, err)
	}
	conflict := request
	conflict.Payload = json.RawMessage(`{"value":"changed"}`)
	conflict.PayloadDigest = Digest(conflict.Payload)
	conflictDigest := RequestDigest(conflict)
	if _, _, err := journal.Begin(conflict, peer, conflictDigest, now); publicCode(err) != CodeIdempotency {
		t.Fatalf("conflicting replay code=%v err=%v", publicCode(err), err)
	}
	stale := brokerMutationRequest(t, now, 1, "idem-two")
	staleDigest := RequestDigest(stale)
	if _, _, err := journal.Begin(stale, peer, staleDigest, now); publicCode(err) != CodeFence {
		t.Fatalf("stale fence code=%v err=%v", publicCode(err), err)
	}
	active := brokerMutationRequest(t, now, 2, "idem-active")
	activeDigest := RequestDigest(active)
	if _, _, err := journal.Begin(active, peer, activeDigest, now); err != nil {
		t.Fatal(err)
	}
	restarted, err := openTestJournal(root, "boot-two")
	if err != nil || len(restarted.Unresolved()) != 1 {
		t.Fatalf("restart unresolved=%v err=%v", restarted.Unresolved(), err)
	}
	if _, _, err := restarted.Begin(active, peer, activeDigest, now); publicCode(err) != CodeRecoveryRequired {
		t.Fatalf("unresolved replay code=%v err=%v", publicCode(err), err)
	}
	other := brokerMutationRequest(t, now, 3, "idem-other")
	otherDigest := RequestDigest(other)
	if _, _, err := restarted.Begin(other, peer, otherDigest, now); publicCode(err) != CodeRecoveryRequired {
		t.Fatalf("second writer bypassed unresolved authority code=%v err=%v", publicCode(err), err)
	}
}

func TestBrokerJournalRejectsCorruptCompletedMutationAuthority(t *testing.T) {
	root := filepath.Join(t.TempDir(), "test-broker")
	if err := os.Mkdir(root, 0o700); err != nil {
		t.Fatal(err)
	}
	journal, err := openTestJournal(root, "boot")
	if err != nil {
		t.Fatal(err)
	}
	now := time.Unix(1_900_000_000, 0).UTC()
	request := brokerMutationRequest(t, now, 1, "idem-authority")
	peer := Digest([]byte("peer"))
	requestDigest := RequestDigest(request)
	_, receipt, err := journal.Begin(request, peer, requestDigest, now)
	if err != nil {
		t.Fatal(err)
	}
	payload, payloadDigest, err := MarshalPayload(struct {
		Checkpoint string `json:"checkpoint"`
	}{Checkpoint: "server-owned"})
	if err != nil {
		t.Fatal(err)
	}
	response := testResponse(request)
	response.Payload, response.PayloadDigest = payload, payloadDigest
	if _, err := journal.Commit(request, receipt, response, CompletionPolicy{}, now.Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	complete := journal.rows[len(journal.rows)-1]
	complete.Payload = json.RawMessage(`{"checkpoint":"modified"}`)
	if validateJournalRow(complete) == nil {
		t.Fatal("modified completed-mutation payload retained broker authority")
	}
}
