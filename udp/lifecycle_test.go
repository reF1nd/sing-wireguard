package udp

import (
	"errors"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"

	"github.com/sagernet/sing/common/control"
	"github.com/sagernet/sing/common/logger"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

type testLifecycleListener struct {
	fullControlCalls atomic.Int32
	baseControlCalls atomic.Int32
	created          atomic.Int32
	cleaned          atomic.Int32
	syscallConns     atomic.Int32
	fdAliveOnCleanup atomic.Int32
	failAt           int32

	access         sync.Mutex
	addMemberFuncs map[string]func(netip.Prefix, control.Func) (func(), error)
	removals       []func()
}

func (l *testLifecycleListener) UDPListenerControl() control.Func {
	return func(string, string, syscall.RawConn) error {
		l.fullControlCalls.Add(1)
		return nil
	}
}

func (l *testLifecycleListener) UDPListenerBaseControl() control.Func {
	reuse := control.ReuseAddr()
	return func(network, address string, conn syscall.RawConn) error {
		l.baseControlCalls.Add(1)
		return reuse(network, address, conn)
	}
}

func (l *testLifecycleListener) OnUDPSocketCreated(conn any) (func(), error) {
	n := l.created.Add(1)
	if l.failAt > 0 && n == l.failAt {
		return nil, errors.New("injected track error")
	}
	sc, hasSyscall := conn.(syscall.Conn)
	if hasSyscall {
		l.syscallConns.Add(1)
	}
	var once sync.Once
	return func() {
		once.Do(func() {
			if hasSyscall {
				rawConn, err := sc.SyscallConn()
				if err == nil {
					var fdAlive bool
					if ctrlErr := rawConn.Control(func(fd uintptr) {
						fdAlive = fd != ^uintptr(0)
					}); ctrlErr == nil && fdAlive {
						l.fdAliveOnCleanup.Add(1)
					}
				}
			}
			l.cleaned.Add(1)
		})
	}, nil
}

func (l *testLifecycleListener) WatchUDPEgress(network string, _ logger.Logger, add func(netip.Prefix, control.Func) (func(), error)) func() {
	l.access.Lock()
	if l.addMemberFuncs == nil {
		l.addMemberFuncs = make(map[string]func(netip.Prefix, control.Func) (func(), error))
	}
	l.addMemberFuncs[network] = add
	l.access.Unlock()
	return func() {
		l.access.Lock()
		removals := l.removals
		l.removals = nil
		l.access.Unlock()
		for _, remove := range removals {
			remove()
		}
	}
}

func TestSocketLifecycleListenPairAndEgressMembers(t *testing.T) {
	listener := &testLifecycleListener{}
	pair, err := ListenPair(t.Context(), listener, logger.NOP(), 0, N.ReadWaitOptions{MTU: 1500}, false)
	if err != nil {
		t.Fatal(err)
	}
	if listener.fullControlCalls.Load() != 0 {
		t.Fatalf("expected UDPListenerBaseControl instead of UDPListenerControl, got %d full calls", listener.fullControlCalls.Load())
	}
	if listener.baseControlCalls.Load() == 0 {
		t.Fatal("expected UDPListenerBaseControl to be called")
	}
	initialCount := listener.created.Load()
	if initialCount == 0 {
		t.Fatal("expected OnUDPSocketCreated for ListenPair sockets")
	}

	// Simulate dynamic egress member addition on loopback prefix.
	listener.access.Lock()
	add4 := listener.addMemberFuncs["udp4"]
	listener.access.Unlock()
	if add4 == nil {
		t.Fatal("expected WatchUDPEgress registration for udp4")
	}
	remove, err := add4(netip.MustParsePrefix("127.0.0.1/32"), control.ReuseAddr())
	if err != nil {
		t.Fatalf("add egress member failed: %v", err)
	}
	if listener.created.Load() != initialCount+1 {
		t.Fatalf("created = %d, want %d", listener.created.Load(), initialCount+1)
	}
	// Remove member explicitly: cleanup must run while member FD is still alive.
	remove()
	if listener.cleaned.Load() != 1 {
		t.Fatalf("member cleanup mismatch: cleaned=%d want 1", listener.cleaned.Load())
	}

	// Close main sockets: every created socket must clean up before FD close.
	for _, s := range pair {
		if s != nil {
			_ = s.Close()
		}
	}
	if listener.cleaned.Load() != listener.created.Load() {
		t.Fatalf("cleaned = %d, want %d", listener.cleaned.Load(), listener.created.Load())
	}
	if listener.fdAliveOnCleanup.Load() != listener.syscallConns.Load() {
		t.Fatalf("fdAliveOnCleanup = %d, want %d (syscallConns)", listener.fdAliveOnCleanup.Load(), listener.syscallConns.Load())
	}
}

func TestSocketLifecycleRollsBackOnTrackError(t *testing.T) {
	// Fail on 1st socket (IPv4): always fails regardless of IPv6 availability.
	listener1 := &testLifecycleListener{failAt: 1}
	_, err := ListenPair(t.Context(), listener1, logger.NOP(), 0, N.ReadWaitOptions{MTU: 1500}, false)
	if err == nil {
		t.Fatal("expected ListenPair to fail when 1st OnUDPSocketCreated fails")
	}
	if listener1.cleaned.Load() != 0 {
		t.Fatalf("expected 0 cleanups when 1st registration fails, got %d", listener1.cleaned.Load())
	}

	// Fail on 2nd socket (IPv6) when IPv6 is available: 1st socket (IPv4) must be cleaned up immediately.
	probe6, probeErr := net.ListenUDP("udp6", &net.UDPAddr{IP: net.IPv6loopback})
	if probeErr != nil {
		return
	}
	_ = probe6.Close()

	listener2 := &testLifecycleListener{failAt: 2}
	_, err = ListenPair(t.Context(), listener2, logger.NOP(), 0, N.ReadWaitOptions{MTU: 1500}, false)
	if err == nil {
		t.Fatal("expected ListenPair to fail when 2nd OnUDPSocketCreated fails")
	}
	if listener2.cleaned.Load() != 1 || listener2.fdAliveOnCleanup.Load() != listener2.syscallConns.Load() {
		t.Fatalf("expected first socket rollback cleanup with alive FD, got cleaned=%d fdAlive=%d syscallConns=%d",
			listener2.cleaned.Load(), listener2.fdAliveOnCleanup.Load(), listener2.syscallConns.Load())
	}
}

func TestSocketLifecycleConnectedMode(t *testing.T) {
	dev := newTestDevice(t)
	listener := &testLifecycleListener{}
	tr := NewTransport(Options{
		Device:    dev,
		Logger:    logger.NOP(),
		Listener:  listener,
		Connected: true,
	})
	t.Cleanup(func() {
		_ = tr.Close()
		_ = dev.Close()
	})
	tr.mode = modeConnected
	if _, err := tr.Bind(t.Context(), 0); err != nil {
		t.Fatal(err)
	}
	b := tr.current.Load()
	if _, err := b.dial(0, M.ParseSocksaddrHostPort("127.0.0.1", 51820)); err != nil {
		t.Fatal(err)
	}
	if listener.fullControlCalls.Load() != 0 || listener.baseControlCalls.Load() == 0 {
		t.Fatalf("connected dial control mismatch: full=%d base=%d", listener.fullControlCalls.Load(), listener.baseControlCalls.Load())
	}
	if listener.created.Load() != 1 {
		t.Fatalf("created = %d, want 1", listener.created.Load())
	}
	tr.Unbind()
	if listener.cleaned.Load() != 1 || listener.fdAliveOnCleanup.Load() != listener.syscallConns.Load() {
		t.Fatalf("connected cleanup mismatch: cleaned=%d fdAlive=%d syscallConns=%d",
			listener.cleaned.Load(), listener.fdAliveOnCleanup.Load(), listener.syscallConns.Load())
	}
}
