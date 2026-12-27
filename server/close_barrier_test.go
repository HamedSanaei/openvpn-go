package server

import (
	"errors"
	"net"
	"sync/atomic"
	"testing"
	"testing/synctest"
)

// Hold the owned listener in Close so a second Close and a competing
// Start run during teardown, regardless of host scheduling.
type closeBarrierListener struct {
	accepting, closing, release chan struct{}
	closes                      atomic.Int32
	err                         error
}

func (l *closeBarrierListener) Addr() net.Addr { return &net.TCPAddr{} }

func (l *closeBarrierListener) Accept() (net.Conn, error) {
	close(l.accepting)
	<-l.release
	return nil, net.ErrClosed
}

func (l *closeBarrierListener) Close() error {
	if l.closes.Add(1) == 1 {
		close(l.closing)
	}
	<-l.release
	return l.err
}

func TestConcurrentStartCloseSharesCleanup(t *testing.T) {
	for _, state := range []string{"idle", "running"} {
		t.Run(state, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				listener := &closeBarrierListener{
					accepting: make(chan struct{}), closing: make(chan struct{}), release: make(chan struct{}),
					err: errors.New("test listener close error"),
				}
				s, err := NewTCP(testServerConfig(t, testPKI(t)), listener)
				if err != nil {
					t.Fatal(err)
				}
				device := &countedTunnel{PacketConn: testkitPacketPipeDevice(t)}
				started := make(chan error, 1)
				if state == "running" {
					go func() { started <- s.Start(t.Context(), device) }()
					<-listener.accepting
				}
				closed := make(chan error, 2)
				go func() { closed <- s.Close() }()
				<-listener.closing
				go func() { closed <- s.Close() }()
				synctest.Wait()
				if len(closed) != 0 || len(started) != 0 {
					t.Error("Start or Close returned before transport cleanup")
				}
				want := ErrClosed
				if state == "running" {
					want = ErrStarted
				}
				if err := s.Start(t.Context(), device); !errors.Is(err, want) {
					t.Errorf("competing Start = %v, want %v", err, want)
				}
				close(listener.release)
				for range 2 {
					if err := <-closed; !errors.Is(err, listener.err) {
						t.Errorf("Close lost transport error: %v", err)
					}
				}
				if state == "running" {
					if err := <-started; !errors.Is(err, ErrClosed) {
						t.Errorf("Start returned %v", err)
					}
				}
				if listener.closes.Load() != 1 || device.closes.Load() != 0 {
					t.Fatalf("close counts listener=%d, tunnel=%d", listener.closes.Load(), device.closes.Load())
				}
			})
		})
	}
}
