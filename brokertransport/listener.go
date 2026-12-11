package brokertransport

import (
	"context"
	"errors"
	"net"
	"sync"
	"time"
)

// Server owns the shared connection limit and shutdown for one broker's
// listeners. The product supplies the already configured socket and its handler.
type Server struct {
	limit  chan struct{}
	connMu sync.Mutex
	conns  map[*net.UnixConn]struct{}
	connWG sync.WaitGroup
}

func NewServer() *Server {
	return &Server{limit: make(chan struct{}, 32), conns: make(map[*net.UnixConn]struct{})}
}

// Serve accepts credential-enabled connections for an existing listener.
// The owner stops acceptance before calling WaitConnections.
func (s *Server) Serve(ctx context.Context, listener *net.UnixListener, handle func(context.Context, *net.UnixConn)) error {
	if s == nil || s.limit == nil || listener == nil || handle == nil {
		return errors.New("broker listener is invalid")
	}
	if ctx.Err() != nil {
		return nil
	}
	if err := PrepareListener(listener); err != nil {
		return errors.New("broker listener credential authority is unavailable")
	}
	for {
		if err := listener.SetDeadline(time.Now().Add(time.Second)); err != nil {
			if ctx.Err() != nil {
				return nil
			}
			return err
		}
		connection, err := listener.AcceptUnix()
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			if timeout, ok := err.(net.Error); ok && timeout.Timeout() {
				continue
			}
			return err
		}
		if err := PrepareConnection(connection); err != nil {
			_ = connection.Close()
			continue
		}
		select {
		case s.limit <- struct{}{}:
			s.connMu.Lock()
			s.conns[connection] = struct{}{}
			s.connWG.Add(1)
			s.connMu.Unlock()
			go func() {
				defer func() {
					_ = connection.Close()
					s.connMu.Lock()
					delete(s.conns, connection)
					s.connMu.Unlock()
					s.connWG.Done()
					<-s.limit
				}()
				handle(ctx, connection)
			}()
		default:
			_ = connection.Close()
		}
	}
}

// ShutdownConnections interrupts active framed requests after listeners have
// stopped accepting. WaitConnections can then prove that no handler or audit
// callback survives broker shutdown.
func (s *Server) ShutdownConnections() {
	if s == nil {
		return
	}
	s.connMu.Lock()
	for connection := range s.conns {
		_ = connection.Close()
	}
	s.connMu.Unlock()
}

func (s *Server) WaitConnections() {
	if s != nil {
		s.connWG.Wait()
	}
}
