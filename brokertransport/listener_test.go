package brokertransport

import "testing"

func TestBrokerConnectionBound(t *testing.T) {
	server := NewServer()
	if cap(server.limit) != 32 {
		t.Fatalf("connection bound=%d", cap(server.limit))
	}
}
