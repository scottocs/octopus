package conn

import (
	"errors"
	"net"
	"sync"
	"testing"
	"time"
)

type poolTestAddr string

func (a poolTestAddr) Network() string { return "pool-test" }
func (a poolTestAddr) String() string  { return string(a) }

type controlledDialStream struct {
	slowDialStarted chan struct{}
	releaseSlowDial chan struct{}
	closed          chan struct{}
	closeOnce       sync.Once
	peersLock       sync.Mutex
	peers           []net.Conn
}

func newControlledDialStream() *controlledDialStream {
	return &controlledDialStream{
		slowDialStarted: make(chan struct{}),
		releaseSlowDial: make(chan struct{}),
		closed:          make(chan struct{}),
	}
}

func (s *controlledDialStream) Accept() (net.Conn, error) {
	<-s.closed
	return nil, errors.New("closed")
}

func (s *controlledDialStream) Close() error {
	s.closeOnce.Do(func() {
		close(s.closed)
		s.peersLock.Lock()
		defer s.peersLock.Unlock()
		for _, peer := range s.peers {
			_ = peer.Close()
		}
	})
	return nil
}

func (s *controlledDialStream) Addr() net.Addr { return poolTestAddr("local") }

func (s *controlledDialStream) Dial(target string, _ time.Duration) (net.Conn, error) {
	if target == "slow" {
		select {
		case <-s.slowDialStarted:
		default:
			close(s.slowDialStarted)
		}
		<-s.releaseSlowDial
	}
	local, peer := net.Pipe()
	s.peersLock.Lock()
	s.peers = append(s.peers, peer)
	s.peersLock.Unlock()
	return local, nil
}

func TestSlowDialDoesNotBlockPooledConnectionForAnotherTarget(t *testing.T) {
	stream := newControlledDialStream()
	transport := NewNetworkTransportWithConfig(&NetworkTransportConfig{
		MaxPool: 1,
		Stream:  stream,
		Timeout: time.Second,
	})
	defer transport.Close()

	fastConn, err := transport.GetConn("fast")
	if err != nil {
		t.Fatalf("preparing fast pooled connection: %v", err)
	}
	if err := transport.ReturnConn(fastConn); err != nil {
		t.Fatalf("returning fast pooled connection: %v", err)
	}

	slowResult := make(chan error, 1)
	go func() {
		conn, err := transport.GetConn("slow")
		if err == nil {
			_ = conn.Release()
		}
		slowResult <- err
	}()
	<-stream.slowDialStarted

	fastResult := make(chan error, 1)
	go func() {
		conn, err := transport.GetConn("fast")
		if err == nil {
			err = transport.ReturnConn(conn)
		}
		fastResult <- err
	}()

	select {
	case err := <-fastResult:
		if err != nil {
			t.Fatalf("getting pooled fast connection: %v", err)
		}
	case <-time.After(200 * time.Millisecond):
		t.Fatal("pooled fast connection was blocked by an unrelated slow dial")
	}

	close(stream.releaseSlowDial)
	if err := <-slowResult; err != nil {
		t.Fatalf("slow dial failed after release: %v", err)
	}
}

func TestConfiguredActiveConnectionsAreBoundedPerTarget(t *testing.T) {
	stream := newControlledDialStream()
	transport := NewNetworkTransportWithConfig(&NetworkTransportConfig{
		MaxPool: 4,
		Stream:  stream,
		Timeout: time.Second,
	})
	transport.SetMaxActivePerTarget(1)
	defer transport.Close()

	first, err := transport.GetConn("peer")
	if err != nil {
		t.Fatalf("getting first connection: %v", err)
	}

	secondResult := make(chan *NetConn, 1)
	errorResult := make(chan error, 1)
	go func() {
		second, getErr := transport.GetConn("peer")
		if getErr != nil {
			errorResult <- getErr
			return
		}
		secondResult <- second
	}()

	select {
	case second := <-secondResult:
		_ = second.Release()
		t.Fatal("second checkout bypassed the configured per-target bound")
	case getErr := <-errorResult:
		t.Fatalf("second checkout failed while waiting: %v", getErr)
	case <-time.After(100 * time.Millisecond):
	}

	if err := transport.ReturnConn(first); err != nil {
		t.Fatalf("returning first connection: %v", err)
	}

	select {
	case second := <-secondResult:
		if err := transport.ReturnConn(second); err != nil {
			t.Fatalf("returning second connection: %v", err)
		}
	case getErr := <-errorResult:
		t.Fatalf("second checkout failed after a slot was returned: %v", getErr)
	case <-time.After(time.Second):
		t.Fatal("second checkout did not resume after a slot was returned")
	}
}
