package brokerstate

import (
	"context"
	"errors"
	"sync"
)

// Authority fences one broker's admitted work across authority generations.
// The product supplies the authenticated generation and connection drain.
type Authority[T any] struct {
	mu       sync.Mutex
	value    T
	revision string
	retiring bool
	sequence uint64
	active   map[uint64]context.CancelFunc
	idle     chan struct{}
	close    func()
}

type AuthorityLease[T any] struct {
	owner      *Authority[T]
	id         uint64
	Value      T
	Revision   string
	Revisioned bool
	Context    context.Context
	once       sync.Once
}

func NewAuthority[T any](initial T, fallbackRevision string, closeConnections func()) (*Authority[T], error) {
	if any(initial) == nil || !ValidDigest(fallbackRevision) || closeConnections == nil {
		return nil, errors.New("broker authority generation is invalid")
	}
	revision := fallbackRevision
	if actual, ok := valueRevision(initial); ok {
		revision = actual
	}
	idle := make(chan struct{})
	close(idle)
	return &Authority[T]{value: initial, revision: revision, active: make(map[uint64]context.CancelFunc), idle: idle, close: closeConnections}, nil
}

func valueRevision[T any](value T) (string, bool) {
	revisioned, ok := any(value).(interface{ AuthorityRevision() string })
	if !ok {
		return "", false
	}
	valueRevision := revisioned.AuthorityRevision()
	return valueRevision, ValidDigest(valueRevision)
}

func (a *Authority[T]) Acquire(parent context.Context) (*AuthorityLease[T], error) {
	if parent == nil {
		parent = context.Background()
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.retiring {
		return nil, errors.New("broker authority generation is retiring")
	}
	actual, revisioned := valueRevision(a.value)
	if revisioned && actual != a.revision {
		return nil, errors.New("broker authority generation is inconsistent")
	}
	if len(a.active) == 0 {
		a.idle = make(chan struct{})
	}
	a.sequence++
	ctx, cancel := context.WithCancel(parent)
	a.active[a.sequence] = cancel
	return &AuthorityLease[T]{owner: a, id: a.sequence, Value: a.value, Revision: a.revision, Revisioned: revisioned, Context: ctx}, nil
}

func (l *AuthorityLease[T]) Release() {
	if l == nil || l.owner == nil {
		return
	}
	l.once.Do(func() {
		a := l.owner
		a.mu.Lock()
		defer a.mu.Unlock()
		if cancel, ok := a.active[l.id]; ok {
			cancel()
			delete(a.active, l.id)
			if len(a.active) == 0 {
				close(a.idle)
			}
		}
	})
}

func (a *Authority[T]) Current(revision string) bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	return !a.retiring && a.revision == revision
}

// WhileCurrent fences a bounded final operation against concurrent retirement.
// The callback must not call back into this authority.
func (l *AuthorityLease[T]) WhileCurrent(apply func() error) error {
	if l == nil || l.owner == nil || apply == nil {
		return errors.New("broker authority lease is invalid")
	}
	a := l.owner
	a.mu.Lock()
	defer a.mu.Unlock()
	if _, active := a.active[l.id]; !active || a.retiring || a.revision != l.Revision || l.Context.Err() != nil {
		return errors.New("broker authority generation changed before dispatch")
	}
	return apply()
}

// Rotate cancels and drains the old generation before installing the next.
// A timed-out drain deliberately leaves this authority fenced.
func (a *Authority[T]) Rotate(ctx context.Context, next T, revision string) error {
	if a == nil || any(next) == nil || !ValidDigest(revision) {
		return errors.New("broker authority generation is invalid")
	}
	if actual, revisioned := valueRevision(next); revisioned && actual != revision {
		return errors.New("broker attestor generation differs from requested rotation")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	a.mu.Lock()
	if a.retiring {
		a.mu.Unlock()
		return errors.New("broker authority generation is already retiring")
	}
	if a.revision == revision {
		a.mu.Unlock()
		return nil
	}
	a.retiring = true
	for _, cancel := range a.active {
		cancel()
	}
	idle := a.idle
	a.mu.Unlock()
	a.close()
	select {
	case <-idle:
	case <-ctx.Done():
		return errors.New("broker authority generation did not drain within its bound")
	}
	a.mu.Lock()
	a.value, a.revision, a.retiring = next, revision, false
	a.mu.Unlock()
	return nil
}

func (a *Authority[T]) Revision() string {
	if a == nil {
		return ""
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.revision
}
