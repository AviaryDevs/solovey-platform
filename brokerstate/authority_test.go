package brokerstate

import (
	"context"
	"testing"
	"time"
)

type revisionAttestor struct{ revision string }

func (a revisionAttestor) AuthorityRevision() string { return a.revision }

func TestAuthorityRotationFencesOldGenerationAndSupportsRollback(t *testing.T) {
	first := Digest([]byte("authority-first"))
	second := Digest([]byte("authority-second"))
	drained := make(chan struct{}, 2)
	server, err := NewAuthority(revisionAttestor{revision: first}, first, func() { drained <- struct{}{} })
	if err != nil {
		t.Fatal(err)
	}
	lease, err := server.Acquire(context.Background())
	if err != nil || lease.Revision != first {
		t.Fatalf("initial lease=%+v err=%v", lease, err)
	}
	rotated := make(chan error, 1)
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		rotated <- server.Rotate(ctx, revisionAttestor{revision: second}, second)
	}()
	select {
	case <-lease.Context.Done():
	case <-time.After(time.Second):
		t.Fatal("retiring generation did not cancel its active lease")
	}
	if _, err := server.Acquire(context.Background()); err == nil {
		t.Fatalf("request admitted during retirement: %v", err)
	}
	if err := lease.WhileCurrent(func() error { t.Fatal("retiring lease executed a final operation"); return nil }); err == nil {
		t.Fatal("retiring lease was not fenced")
	}
	select {
	case <-drained:
	case <-time.After(time.Second):
		t.Fatal("rotation did not request connection drain")
	}
	lease.Release()
	if err := <-rotated; err != nil {
		t.Fatal(err)
	}
	if server.Revision() != second || server.Current(first) {
		t.Fatal("new authority generation was not sealed")
	}
	newLease, err := server.Acquire(context.Background())
	if err != nil || newLease.Revision != second {
		t.Fatalf("new lease=%+v err=%v", newLease, err)
	}
	var applied bool
	if err := newLease.WhileCurrent(func() error { applied = true; return nil }); err != nil || !applied {
		t.Fatalf("current lease was unable to apply: %v", err)
	}
	newLease.Release()
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	if err := server.Rotate(ctx, revisionAttestor{revision: first}, first); err != nil || server.Revision() != first {
		t.Fatalf("authority rollback failed: %v", err)
	}
	if err := lease.WhileCurrent(func() error { t.Fatal("rollback resurrected a released lease"); return nil }); err == nil {
		t.Fatal("released lease was not fenced")
	}
}

func TestAuthorityRotationTimeoutLeavesFailClosedRetiringFence(t *testing.T) {
	first := Digest([]byte("authority-timeout-first"))
	second := Digest([]byte("authority-timeout-second"))
	server, err := NewAuthority(revisionAttestor{revision: first}, first, func() {})
	if err != nil {
		t.Fatal(err)
	}
	lease, err := server.Acquire(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Millisecond)
	defer cancel()
	if err := server.Rotate(ctx, revisionAttestor{revision: second}, second); err == nil {
		t.Fatal("undrained authority generation unexpectedly rotated")
	}
	if _, err := server.Acquire(context.Background()); err == nil {
		t.Fatalf("retiring fence reopened after timeout: %v", err)
	}
	lease.Release()
}

func TestAuthorityRotationRejectsRevisionSubstitution(t *testing.T) {
	first := Digest([]byte("authority-substitution-first"))
	second := Digest([]byte("authority-substitution-second"))
	server, err := NewAuthority(revisionAttestor{revision: first}, first, func() {})
	if err != nil {
		t.Fatal(err)
	}
	if err := server.Rotate(context.Background(), revisionAttestor{revision: first}, second); err == nil {
		t.Fatal("attestor revision substitution unexpectedly accepted")
	}
}
