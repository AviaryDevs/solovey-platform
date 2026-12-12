package brokerstate

import (
	"errors"
	"io"
	"path/filepath"
	"testing"
	"time"
)

func TestLocalRecordsKeepResourceAndReceiptAuthority(t *testing.T) {
	j, err := Open(testLayout(testJournalRoot(t), "boot"))
	if err != nil {
		t.Fatal(err)
	}
	now := time.Unix(1_900_000_000, 0).UTC()
	request := brokerMutationRequest(t, now, 1, "local-record")
	request.OperationID = request.Fence.Resource
	peer := Digest([]byte("attested peer"))
	result := Response{ProtocolVersion: request.ProtocolVersion, CapabilityRevision: request.CapabilityRevision,
		RequestID: request.RequestID, OperationID: request.OperationID, Verb: request.Verb, OK: true,
		Payload: request.Payload, PayloadDigest: request.PayloadDigest}
	policy := CompletionPolicy{RetainUntilRelease: true}
	var expired *LocalRecords
	var copied LocalRecords
	if err := j.WithLocalRecords(request.OperationID, func(records *LocalRecords) error {
		expired = records
		copied = *records
		foreign := request
		foreign.Fence.Resource = "another-owner"
		if err := records.Complete(foreign, peer, result, policy, now); err == nil {
			t.Fatal("local checkpoint escaped its journal scope")
		}
		if got := records.Status(); got != (LocalStatus{}) {
			t.Fatalf("a denied transition changed authority: %+v", got)
		}
		if err := records.Complete(request, peer, result, policy, now); err != nil {
			return err
		}
		if got := records.Status(); got != (LocalStatus{Sequence: 1, FenceSequence: 1}) || !records.Seen(request.IdempotencyKey) {
			t.Fatalf("completed local checkpoint is missing: %+v", got)
		}
		first, ok, err := records.Retained(request.Verb)
		if err != nil || !ok || first.Receipt == nil {
			t.Fatalf("retained local checkpoint is unavailable: %t %v", ok, err)
		}
		first.Receipt.PeerRevision = "changed"
		first.Payload[0] = 'x'
		second, ok, err := records.Retained(request.Verb)
		if err != nil || !ok || second.Receipt == nil || second.Receipt.PeerRevision != peer || string(second.Payload) != string(request.Payload) {
			t.Fatalf("caller changed retained authority: %t %v", ok, err)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if err := expired.Complete(request, peer, result, policy, now); err == nil || !expired.Status().Unresolved {
		t.Fatal("escaped journal callback can still access authority")
	}
	if _, _, err := expired.Retained(request.Verb); err == nil {
		t.Fatal("escaped journal callback can still read authority")
	}
	if err := copied.Complete(request, peer, result, policy, now); err == nil || !copied.Status().Unresolved {
		t.Fatal("copy of a journal scope outlived its callback")
	}
	if err := j.WithLocalRecords("another-owner", func(records *LocalRecords) error {
		if _, ok, err := records.Retained(request.Verb); err != nil || ok {
			t.Fatalf("unrelated owner observed the retained result: %t %v", ok, err)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}

func TestLocalRecordsAfterWriteFailure(t *testing.T) {
	for _, fault := range []string{"short-write", "directory-sync"} {
		t.Run(fault, func(t *testing.T) {
			root := testJournalRoot(t)
			j, err := openTestJournal(root, "boot")
			if err != nil {
				t.Fatal(err)
			}
			now := time.Unix(1_900_000_000, 0).UTC()
			request := brokerMutationRequest(t, now, 1, "failed-local-record")
			request.OperationID = request.Fence.Resource
			peer := Digest([]byte("attested peer"))
			result := Response{ProtocolVersion: request.ProtocolVersion, CapabilityRevision: request.CapabilityRevision,
				RequestID: request.RequestID, OperationID: request.OperationID, Verb: request.Verb, OK: true,
				Payload: request.Payload, PayloadDigest: request.PayloadDigest}
			want := error(io.ErrShortWrite)
			if fault == "short-write" {
				j.fs = journalFilesystemWithFileFault(j.fs, j.path, fault)
			} else {
				want = errors.New("injected local directory sync failure")
				j.fs.syncDirectory = func(string) error { return want }
			}
			err = j.WithLocalRecords(request.OperationID, func(records *LocalRecords) error {
				return records.Complete(request, peer, result, CompletionPolicy{RetainUntilRelease: true}, now)
			})
			if !errors.Is(err, want) {
				t.Fatalf("persistence returned %v, expected %v", err, want)
			}
			reopened, err := openTestJournal(root, "boot")
			if err != nil {
				t.Fatal(err)
			}
			assertJournalDiskLiveEqual(t, j, reopened)
			if err := reopened.WithLocalRecords(request.OperationID, func(records *LocalRecords) error {
				retained, exists, err := records.Retained(request.Verb)
				if err != nil || exists != (fault == "directory-sync") || records.Status().Unresolved {
					t.Fatalf("closed local write recovery: %+v, present=%t, %v", retained, exists, err)
				}
				return nil
			}); err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestOpenRequiresAnAdmittedJournalRoot(t *testing.T) {
	root := testJournalRoot(t)
	layout := testLayout(root, "boot")
	layout.VerifyOwner = nil
	if _, err := Open(layout); err == nil {
		t.Fatal("journal was admitted without a caller ownership policy")
	}
	denied := errors.New("unowned journal")
	layout.VerifyOwner = func(path string) error {
		if path != filepath.Clean(root) {
			t.Fatalf("checked the wrong journal root: %q", path)
		}
		return denied
	}
	if _, err := Open(layout); !errors.Is(err, denied) {
		t.Fatalf("caller ownership check was not enforced: %v", err)
	}
}
