package udp

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/sagernet/sing/common/control"
	"github.com/sagernet/sing/common/logger"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

var errInjectedTrack = errors.New("injected track error")

type testLifecycleListener struct {
	openCalls           atomic.Int32
	created             atomic.Int32
	cleaned             atomic.Int32
	syscallConns        atomic.Int32
	cleanedSyscallConns atomic.Int32
	fdAliveOnCleanup    atomic.Int32
	failAt              int32
	failFamily          string
	failFamilyErr       error
	selected            *control.Interface
	openControl         control.Func
	retryOpenOnce       atomic.Bool
	retryExecuted       atomic.Int32

	access         sync.Mutex
	addMemberFuncs map[string]func(int, netip.Prefix, control.Func) (func(), error)
	removals       []func()
	failedConns    []any
}

func (l *testLifecycleListener) OpenUDP(_ context.Context, network string, open func(netip.Addr, control.Func) error) (*control.Interface, error) {
	l.openCalls.Add(1)
	if l.failFamily == network && l.failFamilyErr != nil {
		return nil, l.failFamilyErr
	}
	if l.failFamily == "all" && l.failFamilyErr != nil {
		return nil, l.failFamilyErr
	}
	if l.retryOpenOnce.CompareAndSwap(true, false) {
		l.retryExecuted.Add(1)
		retryControl := control.Append(l.openControl, func(_, _ string, _ syscall.RawConn) error {
			return syscall.ENODEV
		})
		if err := open(netip.Addr{}, retryControl); !errors.Is(err, syscall.ENODEV) {
			return nil, err
		}
	}
	if err := open(netip.Addr{}, l.openControl); err != nil {
		return nil, err
	}
	return l.selected, nil
}

func (l *testLifecycleListener) OnUDPSocketCreated(conn any) (func(), error) {
	n := l.created.Add(1)
	if l.failAt > 0 && n == l.failAt {
		l.access.Lock()
		l.failedConns = append(l.failedConns, conn)
		l.access.Unlock()
		return nil, errInjectedTrack
	}
	sc, hasSyscall := conn.(syscall.Conn)
	if hasSyscall {
		l.syscallConns.Add(1)
	}
	var once sync.Once
	return func() {
		once.Do(func() {
			if hasSyscall {
				l.cleanedSyscallConns.Add(1)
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

func (l *testLifecycleListener) WatchUDPEgress(network string, _ logger.Logger, add func(int, netip.Prefix, control.Func) (func(), error)) func() {
	l.access.Lock()
	if l.addMemberFuncs == nil {
		l.addMemberFuncs = make(map[string]func(int, netip.Prefix, control.Func) (func(), error))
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
	listener := &testLifecycleListener{openControl: control.ReuseAddr()}
	pair, err := ListenPair(t.Context(), listener, nil, logger.NOP(), 0, 0, N.ReadWaitOptions{MTU: 1500}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if listener.openCalls.Load() == 0 {
		t.Fatal("expected OpenUDP to be called")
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
	remove, err := add4(1, netip.MustParsePrefix("127.0.0.1/32"), control.ReuseAddr())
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

	// Failed member registration must invoke OnUDPSocketCreated, return its error,
	// close the rejected socket FD, and not publish the member.
	listener.failAt = listener.created.Load() + 1
	if _, err := add4(2, netip.MustParsePrefix("127.0.0.1/32"), control.ReuseAddr()); !errors.Is(err, errInjectedTrack) {
		t.Fatalf("egress member track error = %v, want %v", err, errInjectedTrack)
	}
	listener.failAt = 0
	if members := pair[0].members.Load(); members != nil && len(*members) != 0 {
		t.Fatalf("failed egress member was published: %d members", len(*members))
	}
	listener.access.Lock()
	failedCount := len(listener.failedConns)
	var failedConn any
	if failedCount > 0 {
		failedConn = listener.failedConns[failedCount-1]
	}
	listener.access.Unlock()
	if failedCount != 1 {
		t.Fatalf("expected 1 failed OnUDPSocketCreated call, got %d", failedCount)
	}
	if sc, ok := failedConn.(syscall.Conn); ok {
		rawConn, rawErr := sc.SyscallConn()
		if rawErr == nil {
			if ctrlErr := rawConn.Control(func(uintptr) {}); ctrlErr == nil {
				t.Fatal("failed egress member socket FD remained open after registration failure")
			}
		}
	}

	// Close main sockets: every successfully created socket must clean up before FD close.
	for _, s := range pair {
		if s != nil {
			_ = s.Close()
		}
	}
	if listener.cleaned.Load() != initialCount+1 {
		t.Fatalf("cleaned = %d, want %d", listener.cleaned.Load(), initialCount+1)
	}
	if listener.fdAliveOnCleanup.Load() != listener.syscallConns.Load() {
		t.Fatalf("fdAliveOnCleanup = %d, want %d (syscallConns)", listener.fdAliveOnCleanup.Load(), listener.syscallConns.Load())
	}

	// Verify OpenUDP retrying open() after ENODEV only tracks the successfully bound socket.
	retryListener := &testLifecycleListener{}
	retryListener.retryOpenOnce.Store(true)
	retryPair, err := ListenPair(t.Context(), retryListener, nil, logger.NOP(), 0, 0, N.ReadWaitOptions{MTU: 1500}, nil)
	if err != nil {
		t.Fatalf("ListenPair with OpenUDP retry failed: %v", err)
	}
	retryActive := int32(0)
	for _, s := range retryPair {
		if s != nil {
			retryActive++
		}
	}
	if retryListener.retryExecuted.Load() != 1 {
		closePair(retryPair)
		t.Fatalf("retryExecuted = %d, want 1", retryListener.retryExecuted.Load())
	}
	if retryPair[0] == nil {
		closePair(retryPair)
		t.Fatal("expected IPv4 socket after OpenUDP ENODEV retry")
	}
	if retryListener.created.Load() != retryActive {
		closePair(retryPair)
		t.Fatalf("retry created = %d, want %d (only bound sockets)", retryListener.created.Load(), retryActive)
	}
	closePair(retryPair)
	if retryListener.cleaned.Load() != retryActive || retryListener.fdAliveOnCleanup.Load() != retryListener.syscallConns.Load() {
		t.Fatalf("retry cleanup mismatch: cleaned=%d active=%d fdAlive=%d syscall=%d",
			retryListener.cleaned.Load(), retryActive, retryListener.fdAliveOnCleanup.Load(), retryListener.syscallConns.Load())
	}
}

func TestSocketLifecyclePartialFamilyAndTrackErrorRollback(t *testing.T) {
	// Ordinary single-family failure (EAFNOSUPPORT) continues to allow partial success in ListenPair.
	partialListener := &testLifecycleListener{
		failFamily:    "udp6",
		failFamilyErr: errFamilyUnsupported,
	}
	pair, err := ListenPair(t.Context(), partialListener, nil, logger.NOP(), 0, 0, N.ReadWaitOptions{MTU: 1500}, nil)
	if err != nil {
		t.Fatalf("expected partial success on EAFNOSUPPORT, got %v", err)
	}
	if pair[0] == nil || pair[1] != nil {
		t.Fatalf("expected only IPv4 socket, got %v", pair)
	}
	closePair(pair)
	if partialListener.cleaned.Load() != 1 || partialListener.fdAliveOnCleanup.Load() != partialListener.syscallConns.Load() {
		t.Fatalf("partial cleanup mismatch: cleaned=%d fdAlive=%d syscall=%d",
			partialListener.cleaned.Load(), partialListener.fdAliveOnCleanup.Load(), partialListener.syscallConns.Load())
	}

	// Fail on 1st socket (IPv4): always fails regardless of IPv6 availability.
	listener1 := &testLifecycleListener{failAt: 1}
	_, err = ListenPair(t.Context(), listener1, nil, logger.NOP(), 0, 0, N.ReadWaitOptions{MTU: 1500}, nil)
	if err == nil {
		t.Fatal("expected ListenPair to fail when 1st OnUDPSocketCreated fails")
	}
	if listener1.cleaned.Load() != 0 {
		t.Fatalf("expected 0 cleanups when 1st registration fails, got %d", listener1.cleaned.Load())
	}

	// Fail on 2nd socket (IPv6) when IPv6 is available: 1st socket (IPv4) must be rolled back with alive FD.
	probe6, probeErr := net.ListenUDP("udp6", &net.UDPAddr{IP: net.IPv6loopback})
	if probeErr != nil {
		return
	}
	_ = probe6.Close()

	listener2 := &testLifecycleListener{failAt: 2}
	_, err = ListenPair(t.Context(), listener2, nil, logger.NOP(), 0, 0, N.ReadWaitOptions{MTU: 1500}, nil)
	if err == nil {
		t.Fatal("expected ListenPair to fail when 2nd OnUDPSocketCreated fails")
	}
	if listener2.cleaned.Load() != 1 || listener2.fdAliveOnCleanup.Load() != listener2.syscallConns.Load() {
		t.Fatalf("expected first socket rollback cleanup with alive FD, got cleaned=%d fdAlive=%d syscallConns=%d",
			listener2.cleaned.Load(), listener2.fdAliveOnCleanup.Load(), listener2.syscallConns.Load())
	}
}

func TestSocketLifecyclePreviousPortFallbackCleansUp(t *testing.T) {
	// Occupy a UDP6 port while leaving the same UDP4 port free so ListenPair's
	// previous-port attempt binds and tracks IPv4, fails IPv6 with EADDRINUSE,
	// cleans up the discarded IPv4 socket, and falls back to an ephemeral port.
	blocker6, err := net.ListenUDP("udp6", &net.UDPAddr{IP: net.IPv6unspecified})
	if err != nil {
		t.Skip("IPv6 unavailable")
	}
	t.Cleanup(func() { _ = blocker6.Close() })
	busyPort := uint16(blocker6.LocalAddr().(*net.UDPAddr).Port)
	probe4, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4zero, Port: int(busyPort)})
	if err != nil {
		t.Skipf("UDP4 port %d also occupied (%v)", busyPort, err)
	}
	_ = probe4.Close()

	listener := &testLifecycleListener{}
	pair, err := ListenPair(t.Context(), listener, nil, logger.NOP(), 0, busyPort, N.ReadWaitOptions{MTU: 1500}, nil)
	if err != nil {
		t.Fatal(err)
	}
	activeCount := int32(0)
	for _, s := range pair {
		if s != nil {
			activeCount++
			if s.LocalPort() == busyPort {
				closePair(pair)
				t.Fatalf("expected fallback off busyPort %d, still got %d", busyPort, s.LocalPort())
			}
		}
	}
	if activeCount == 0 {
		t.Fatal("expected at least one active fallback socket")
	}
	// Before closing the fallback pair, the discarded IPv4 socket from the previous-port attempt
	// must already have been tracked and cleaned up with its FD alive.
	if listener.created.Load() != activeCount+1 {
		closePair(pair)
		t.Fatalf("created = %d, want %d (1 discarded previous-port IPv4 + %d fallback sockets)",
			listener.created.Load(), activeCount+1, activeCount)
	}
	if listener.cleaned.Load() != 1 {
		closePair(pair)
		t.Fatalf("cleaned before closing fallback pair = %d, want 1", listener.cleaned.Load())
	}
	if listener.fdAliveOnCleanup.Load() != listener.cleanedSyscallConns.Load() {
		closePair(pair)
		t.Fatalf("fdAliveOnCleanup before closing fallback pair = %d, want %d (cleanedSyscallConns)",
			listener.fdAliveOnCleanup.Load(), listener.cleanedSyscallConns.Load())
	}

	closePair(pair)
	if listener.cleaned.Load() != listener.created.Load() {
		t.Fatalf("cleaned = %d, want %d (active=%d)", listener.cleaned.Load(), listener.created.Load(), activeCount)
	}
	if listener.fdAliveOnCleanup.Load() != listener.syscallConns.Load() {
		t.Fatalf("fdAliveOnCleanup = %d, want %d", listener.fdAliveOnCleanup.Load(), listener.syscallConns.Load())
	}
}

func TestSocketLifecycleConnectedModeAndErrorCleanup(t *testing.T) {
	dev := newTestDevice(t)
	listener := &testLifecycleListener{}
	tr := NewTransport(Options{
		Device:      dev,
		Logger:      logger.NOP(),
		UDPListener: listener,
		Connected:   true,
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
	if listener.created.Load() != 1 {
		t.Fatalf("created = %d, want 1", listener.created.Load())
	}
	tr.Unbind()
	if listener.cleaned.Load() != 1 || listener.fdAliveOnCleanup.Load() != listener.syscallConns.Load() {
		t.Fatalf("connected cleanup mismatch: cleaned=%d fdAlive=%d syscallConns=%d",
			listener.cleaned.Load(), listener.fdAliveOnCleanup.Load(), listener.syscallConns.Load())
	}

	// Track error on connected dial must fail and not invoke cleanup.
	failListener := &testLifecycleListener{failAt: 1}
	if _, err := dialSocket(t.Context(), failListener, M.ParseSocksaddrHostPort("127.0.0.1", 51820), N.ReadWaitOptions{MTU: 1500}); err == nil {
		t.Fatal("expected dialSocket to fail on track error")
	}
	if failListener.cleaned.Load() != 0 {
		t.Fatalf("cleaned = %d, want 0", failListener.cleaned.Load())
	}
}

func TestSocketLifecycleSelectionProbeDoesNotTrack(t *testing.T) {
	selected := &control.Interface{
		Index: 1,
		Name:  "lo",
		Addresses: []netip.Prefix{
			netip.MustParsePrefix("127.0.0.1/8"),
		},
	}
	listener := &testLifecycleListener{selected: selected}
	onChange := make(chan struct{}, 1)
	pair, err := ListenPair(t.Context(), listener, nil, logger.NOP(), 0, 0, N.ReadWaitOptions{MTU: 1500}, func(context.Context) {
		select {
		case onChange <- struct{}{}:
		default:
		}
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { closePair(pair) })
	if pair[0] == nil || pair[0].selection == nil {
		t.Fatal("expected IPv4 socket with selection metadata")
	}

	createdBefore := listener.created.Load()
	openBefore := listener.openCalls.Load()
	// Make checkSelection eligible immediately.
	pair[0].selection.access.Lock()
	pair[0].selection.checked = time.Now().Add(-selectionCheckInterval - time.Second)
	pair[0].selection.access.Unlock()

	pair[0].checkSelection(M.ParseSocksaddrHostPort("127.0.0.1", 51820), syscall.ENETUNREACH)

	deadline := time.Now().Add(2 * time.Second)
	for listener.openCalls.Load() == openBefore {
		if time.Now().After(deadline) {
			t.Fatal("selection probe did not invoke OpenUDP")
		}
		time.Sleep(10 * time.Millisecond)
	}
	// Wait for the probe goroutine to release selection.access.
	pair[0].selection.access.Lock()
	pair[0].selection.access.Unlock()

	if listener.created.Load() != createdBefore {
		t.Fatalf("selection probe unexpectedly invoked OnUDPSocketCreated: before=%d after=%d",
			createdBefore, listener.created.Load())
	}
}

func TestSocketLifecycleTransportBindSingleFamilyAndRollback(t *testing.T) {
	// Ordinary single-family failure (EADDRNOTAVAIL, not EAFNOSUPPORT) in Transport.Bind
	// must allow the surviving family to succeed and clean up cleanly on Unbind.
	t.Run("ipv6_eaddrnotavail_allows_ipv4", func(t *testing.T) {
		dev := newTestDevice(t)
		listener := &testLifecycleListener{
			failFamily:    "udp6",
			failFamilyErr: syscall.EADDRNOTAVAIL,
		}
		tr := NewTransport(Options{
			Device:      dev,
			Logger:      logger.NOP(),
			UDPListener: listener,
		})
		t.Cleanup(func() {
			_ = tr.Close()
			_ = dev.Close()
		})
		if _, err := tr.Bind(t.Context(), 0); err != nil {
			t.Fatalf("expected Transport.Bind to succeed on IPv4 when IPv6 fails with EADDRNOTAVAIL, got %v", err)
		}
		if listener.created.Load() != 1 {
			t.Fatalf("created = %d, want 1", listener.created.Load())
		}
		tr.Unbind()
		if listener.cleaned.Load() != 1 || listener.fdAliveOnCleanup.Load() != listener.syscallConns.Load() {
			t.Fatalf("cleanup mismatch: cleaned=%d fdAlive=%d syscallConns=%d",
				listener.cleaned.Load(), listener.fdAliveOnCleanup.Load(), listener.syscallConns.Load())
		}
	})

	t.Run("both_families_fail", func(t *testing.T) {
		dev := newTestDevice(t)
		listener := &testLifecycleListener{
			failFamily:    "all",
			failFamilyErr: syscall.EADDRNOTAVAIL,
		}
		tr := NewTransport(Options{
			Device:      dev,
			Logger:      logger.NOP(),
			UDPListener: listener,
		})
		t.Cleanup(func() {
			_ = tr.Close()
			_ = dev.Close()
		})
		if _, err := tr.Bind(t.Context(), 0); err == nil {
			t.Fatal("expected Transport.Bind to fail when both families fail")
		}
		if listener.created.Load() != 0 {
			t.Fatalf("created = %d, want 0", listener.created.Load())
		}
	})

	probe6, probeErr := net.ListenUDP("udp6", &net.UDPAddr{IP: net.IPv6loopback})
	if probeErr != nil {
		return
	}
	_ = probe6.Close()

	t.Run("ipv4_eaddrnotavail_allows_ipv6", func(t *testing.T) {
		dev := newTestDevice(t)
		listener := &testLifecycleListener{
			failFamily:    "udp4",
			failFamilyErr: syscall.EADDRNOTAVAIL,
		}
		tr := NewTransport(Options{
			Device:      dev,
			Logger:      logger.NOP(),
			UDPListener: listener,
		})
		t.Cleanup(func() {
			_ = tr.Close()
			_ = dev.Close()
		})
		if _, err := tr.Bind(t.Context(), 0); err != nil {
			t.Fatalf("expected Transport.Bind to succeed on IPv6 when IPv4 fails with EADDRNOTAVAIL, got %v", err)
		}
		if listener.created.Load() != 1 {
			t.Fatalf("created = %d, want 1", listener.created.Load())
		}
		tr.Unbind()
		if listener.cleaned.Load() != 1 || listener.fdAliveOnCleanup.Load() != listener.syscallConns.Load() {
			t.Fatalf("cleanup mismatch: cleaned=%d fdAlive=%d syscallConns=%d",
				listener.cleaned.Load(), listener.fdAliveOnCleanup.Load(), listener.syscallConns.Load())
		}
	})

	t.Run("second_family_track_error_rolls_back_first", func(t *testing.T) {
		dev := newTestDevice(t)
		listener := &testLifecycleListener{failAt: 2}
		tr := NewTransport(Options{
			Device:      dev,
			Logger:      logger.NOP(),
			UDPListener: listener,
		})
		t.Cleanup(func() {
			_ = tr.Close()
			_ = dev.Close()
		})
		if _, err := tr.Bind(t.Context(), 0); !errors.Is(err, errInjectedTrack) {
			t.Fatalf("Transport.Bind error = %v, want %v", err, errInjectedTrack)
		}
		if listener.cleaned.Load() != 1 || listener.fdAliveOnCleanup.Load() != listener.syscallConns.Load() {
			t.Fatalf("rollback mismatch: cleaned=%d fdAlive=%d syscallConns=%d",
				listener.cleaned.Load(), listener.fdAliveOnCleanup.Load(), listener.syscallConns.Load())
		}
	})
}
