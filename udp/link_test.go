package udp

import (
	"context"
	"crypto/rand"
	"errors"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/sagernet/sing-wireguard"
	"github.com/sagernet/sing/common/buf"
	"github.com/sagernet/sing/common/control"
	"github.com/sagernet/sing/common/logger"
	M "github.com/sagernet/sing/common/metadata"
)

func newTestDevice(t *testing.T) *wireguard.Device[struct{}] {
	t.Helper()
	var privateKey [32]byte
	_, err := rand.Read(privateKey[:])
	if err != nil {
		t.Fatal(err)
	}
	dev, err := wireguard.NewDevice(wireguard.Options[struct{}]{
		Logger:     logger.NOP(),
		PrivateKey: privateKey,
		MTU:        1420,
		WriteInbound: func(_ *wireguard.Peer[struct{}], packets []*buf.Buffer) error {
			buf.ReleaseMulti(packets)
			return nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	return dev
}

type failOnceListener struct {
	fail      atomic.Bool
	openCalls atomic.Int32
}

func (l *failOnceListener) OpenUDP(_ context.Context, _ string, open func(netip.Addr, control.Func) error) (*control.Interface, error) {
	l.openCalls.Add(1)
	return nil, open(netip.Addr{}, func(network, address string, conn syscall.RawConn) error {
		if l.fail.Load() {
			return errors.New("injected bind failure")
		}
		return nil
	})
}

func (l *failOnceListener) WatchUDPEgress(string, logger.Logger, func(int, netip.Prefix, control.Func) (func(), error)) func() {
	return nil
}

func TestLinkIdempotentClose(t *testing.T) {
	dev := newTestDevice(t)
	link := NewLink(t.Context(), dev, Options{Logger: logger.NOP()}, 0)
	if err := link.Start(); err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	for range 4 {
		wg.Go(func() {
			if err := link.Close(); err != nil {
				t.Errorf("Link.Close returned error: %v", err)
			}
		})
	}
	wg.Wait()
	if err := dev.Close(); err != nil {
		t.Fatalf("Device.Close after Link.Close returned error: %v", err)
	}
	if link.Running() {
		t.Fatal("expected Running() == false after Close")
	}
	if err := link.Start(); !errors.Is(err, net.ErrClosed) {
		t.Fatalf("Start after Close = %v, want net.ErrClosed", err)
	}
}

func TestLinkRebindFailureResetsRunningAndRecovers(t *testing.T) {
	dev := newTestDevice(t)
	listener := &failOnceListener{}
	link := NewLink(t.Context(), dev, Options{
		Logger:      logger.NOP(),
		UDPListener: listener,
	}, 0)
	t.Cleanup(func() { _ = link.Close() })

	if err := link.Start(); err != nil {
		t.Fatal(err)
	}
	if !link.Running() {
		t.Fatal("expected Running() == true after Start")
	}

	listener.fail.Store(true)
	if err := link.Rebind(); err == nil {
		t.Fatal("expected Rebind to fail")
	}
	if link.Running() {
		t.Fatal("expected Running() == false after failed Rebind")
	}

	listener.fail.Store(false)
	if err := link.Start(); err != nil {
		t.Fatalf("Start recovery after failed Rebind failed: %v", err)
	}
	if !link.Running() {
		t.Fatal("expected Running() == true after recovery Start")
	}
}

func TestLinkRebindFailureRecoversViaRebind(t *testing.T) {
	dev := newTestDevice(t)
	listener := &failOnceListener{}
	link := NewLink(t.Context(), dev, Options{
		Logger:      logger.NOP(),
		UDPListener: listener,
	}, 0)
	t.Cleanup(func() { _ = link.Close() })

	if err := link.Start(); err != nil {
		t.Fatal(err)
	}
	listener.fail.Store(true)
	if err := link.Rebind(); err == nil {
		t.Fatal("expected Rebind to fail")
	}
	if link.Running() {
		t.Fatal("expected Running() == false after failed Rebind")
	}

	listener.fail.Store(false)
	if err := link.Rebind(); err != nil {
		t.Fatalf("Rebind recovery from linkPending failed: %v", err)
	}
	if !link.Running() {
		t.Fatal("expected Running() == true after recovery Rebind")
	}
}

func TestLinkPendingSuspendDoesNotAutoStartOnRebind(t *testing.T) {
	dev := newTestDevice(t)
	listener := &failOnceListener{}
	listener.fail.Store(true)
	link := NewLink(t.Context(), dev, Options{
		Logger:      logger.NOP(),
		UDPListener: listener,
	}, 0)
	t.Cleanup(func() { _ = link.Close() })

	if err := link.Start(); err == nil {
		t.Fatal("expected initial Start to fail")
	}
	if link.Running() {
		t.Fatal("expected Running() == false after failed initial Start")
	}

	link.Suspend()
	listener.fail.Store(false)
	callsBefore := listener.openCalls.Load()
	if err := link.Rebind(); err != nil {
		t.Fatalf("Rebind after Suspend = %v, want nil", err)
	}
	if listener.openCalls.Load() != callsBefore {
		t.Fatal("Rebind unexpectedly attempted to bind while link is stopped")
	}
	if link.Running() {
		t.Fatal("expected Running() == false while link is stopped")
	}
}

func TestLinkListenerErrorAndSelectionChangeRebindFailure(t *testing.T) {
	dev := newTestDevice(t)
	listener := &failOnceListener{}
	link := NewLink(t.Context(), dev, Options{
		Logger:      logger.NOP(),
		UDPListener: listener,
	}, 0)
	t.Cleanup(func() { _ = link.Close() })

	if err := link.Start(); err != nil {
		t.Fatal(err)
	}
	// Stale canceled binding context must be ignored by OnSelectionChange callback.
	canceledCtx, cancel := context.WithCancel(t.Context())
	cancel()
	callsBefore := listener.openCalls.Load()
	link.rebind(canceledCtx)
	if listener.openCalls.Load() != callsBefore {
		t.Fatal("stale canceled binding triggered rebind")
	}
	if !link.Running() {
		t.Fatal("expected Running() == true after stale rebind callback")
	}

	// Active selection change rebind failure transitions linkRunning -> linkPending.
	listener.fail.Store(true)
	link.rebind(t.Context())
	if link.Running() {
		t.Fatal("expected Running() == false after selection-change rebind failure")
	}

	listener.fail.Store(false)
	if err := link.Start(); err != nil {
		t.Fatalf("Start recovery after selection-change failure failed: %v", err)
	}
	if !link.Running() {
		t.Fatal("expected Running() == true after Start recovery")
	}

	// Async listenerError rebind failure also transitions to linkPending and recovers.
	listener.fail.Store(true)
	link.listenerError(t.Context(), errors.New("simulated receive error"))

	deadline := time.Now().Add(5 * time.Second)
	for !link.Pending() {
		if time.Now().After(deadline) {
			t.Fatal("expected Pending() to transition to true after async listenerError rebind failure")
		}
		time.Sleep(10 * time.Millisecond)
	}
	// Serialize on link.access so the async rebind goroutine has finished failing
	// before clearing listener.fail.
	link.access.Lock()
	link.access.Unlock()
	if link.Running() || !link.Pending() {
		t.Fatalf("after async listenerError failure: Running=%v Pending=%v, want false/true", link.Running(), link.Pending())
	}

	listener.fail.Store(false)
	if err := link.Start(); err != nil {
		t.Fatalf("Start recovery after async listenerError failed: %v", err)
	}
	if !link.Running() {
		t.Fatal("expected Running() == true after recovery")
	}
}

func TestLinkRebindFailureSuspendsDevice(t *testing.T) {
	var privateKey, peerKey1, peerKey2 [32]byte
	if _, err := rand.Read(privateKey[:]); err != nil {
		t.Fatal(err)
	}
	if _, err := rand.Read(peerKey1[:]); err != nil {
		t.Fatal(err)
	}
	if _, err := rand.Read(peerKey2[:]); err != nil {
		t.Fatal(err)
	}

	var prepared atomic.Int32
	dev, err := wireguard.NewDevice(wireguard.Options[struct{}]{
		Logger:     logger.NOP(),
		PrivateKey: privateKey,
		MTU:        1420,
		PrepareOutbound: func(_ *wireguard.Peer[struct{}], _ *buf.Buffer, _ bool) wireguard.Verdict {
			prepared.Add(1)
			return wireguard.Drop
		},
		WriteInbound: func(_ *wireguard.Peer[struct{}], packets []*buf.Buffer) error {
			buf.ReleaseMulti(packets)
			return nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}

	listener := &failOnceListener{}
	link := NewLink(t.Context(), dev, Options{
		Logger:      logger.NOP(),
		UDPListener: listener,
	}, 0)
	t.Cleanup(func() { _ = link.Close() })

	// Two peers ensure modeListen on darwin as well as linux (1 IP peer uses modeConnected on darwin).
	peerEndpoint1 := link.Endpoint(M.ParseSocksaddrHostPort("127.0.0.1", 51820), [3]byte{})
	peerEndpoint2 := link.Endpoint(M.ParseSocksaddrHostPort("127.0.0.1", 51821), [3]byte{})
	if err := dev.SetPeers([]wireguard.PeerOptions{{
		PublicKey:  peerKey1,
		Endpoint:   peerEndpoint1,
		AllowedIPs: []netip.Prefix{netip.MustParsePrefix("10.0.0.0/24")},
	}, {
		PublicKey:  peerKey2,
		Endpoint:   peerEndpoint2,
		AllowedIPs: []netip.Prefix{netip.MustParsePrefix("10.0.1.0/24")},
	}}, nil); err != nil {
		t.Fatal(err)
	}

	sendProbe := func() {
		// Minimal valid IPv4 header targeting 10.0.0.2 (matched by peer AllowedIPs 10.0.0.0/24).
		pkt := buf.NewSize(20)
		b := pkt.Extend(20)
		b[0] = 0x45
		b[3] = 20
		copy(b[12:16], []byte{10, 0, 0, 1})
		copy(b[16:20], []byte{10, 0, 0, 2})
		unmatched := dev.WriteBuffers([]*buf.Buffer{pkt})
		buf.ReleaseMulti(unmatched)
	}

	if err := link.Start(); err != nil {
		t.Fatal(err)
	}
	sendProbe()
	if got := prepared.Load(); got != 1 {
		t.Fatalf("PrepareOutbound before rebind failure = %d, want 1", got)
	}

	// 1. Sync Rebind failure must suspend Device so outbound packets are no longer processed.
	listener.fail.Store(true)
	if err := link.Rebind(); err == nil {
		t.Fatal("expected Rebind to fail")
	}
	if link.Running() {
		t.Fatal("expected Running() == false after sync Rebind failure")
	}
	sendProbe()
	if got := prepared.Load(); got != 1 {
		t.Fatalf("PrepareOutbound while suspended after sync Rebind failure = %d, want 1", got)
	}

	// Recovery via Start re-enables Device.
	listener.fail.Store(false)
	if err := link.Start(); err != nil {
		t.Fatalf("Start recovery failed: %v", err)
	}
	sendProbe()
	if got := prepared.Load(); got != 2 {
		t.Fatalf("PrepareOutbound after Start recovery = %d, want 2", got)
	}

	// 2. Selection-change rebind failure must also suspend Device.
	listener.fail.Store(true)
	link.rebind(t.Context())
	if link.Running() {
		t.Fatal("expected Running() == false after selection-change rebind failure")
	}
	sendProbe()
	if got := prepared.Load(); got != 2 {
		t.Fatalf("PrepareOutbound while suspended after selection-change failure = %d, want 2", got)
	}

	// Recovery via Rebind re-enables Device.
	listener.fail.Store(false)
	if err := link.Rebind(); err != nil {
		t.Fatalf("Rebind recovery failed: %v", err)
	}
	sendProbe()
	if got := prepared.Load(); got != 3 {
		t.Fatalf("PrepareOutbound after Rebind recovery = %d, want 3", got)
	}

	// 3. Async listenerError rebind failure must also suspend Device.
	listener.fail.Store(true)
	link.listenerError(t.Context(), errors.New("simulated receive error"))
	deadline := time.Now().Add(5 * time.Second)
	for !link.Pending() {
		if time.Now().After(deadline) {
			t.Fatal("timed out waiting for async listenerError rebind to enter pending")
		}
		time.Sleep(10 * time.Millisecond)
	}
	// Pending() is lock-free and published before Transport.Bind/Device.Suspend;
	// serialize with link.access so bindLocked finishes suspending Device first.
	link.access.Lock()
	link.access.Unlock()
	if link.Running() || !link.Pending() {
		t.Fatalf("after async listenerError failure: Running=%v Pending=%v, want false/true", link.Running(), link.Pending())
	}
	sendProbe()
	if got := prepared.Load(); got != 3 {
		t.Fatalf("PrepareOutbound while suspended after async listenerError failure = %d, want 3", got)
	}
}

type blockingDetourDialer struct {
	respectCtx bool
	calls      atomic.Int32
	started    chan struct{}
	startOnce  sync.Once
	release    chan struct{}
	closed     chan struct{}
}

func (d *blockingDetourDialer) DialContext(context.Context, string, M.Socksaddr) (net.Conn, error) {
	return nil, errors.New("unsupported")
}

func (d *blockingDetourDialer) ListenPacket(ctx context.Context, _ M.Socksaddr) (net.PacketConn, error) {
	d.calls.Add(1)
	d.startOnce.Do(func() { close(d.started) })
	if d.respectCtx {
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-d.release:
		}
	} else {
		<-d.release
	}
	conn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		return nil, err
	}
	return &closeTrackPacketConn{PacketConn: conn, closed: d.closed}, nil
}

type closeTrackPacketConn struct {
	net.PacketConn
	once   sync.Once
	closed chan struct{}
}

func (c *closeTrackPacketConn) Close() error {
	c.once.Do(func() { close(c.closed) })
	return c.PacketConn.Close()
}

func TestDetourUnbindDoesNotBlockOnStuckDial(t *testing.T) {
	dev := newTestDevice(t)
	dialer := &blockingDetourDialer{
		started: make(chan struct{}),
		release: make(chan struct{}),
		closed:  make(chan struct{}),
	}
	link := NewLink(t.Context(), dev, Options{Logger: logger.NOP(), UDPDetour: dialer}, 0)
	t.Cleanup(func() { _ = link.Close() })
	if err := link.Start(); err != nil {
		t.Fatal(err)
	}
	b := link.transport.current.Load()
	if b == nil {
		t.Fatal("expected active binding")
	}

	dialDone := make(chan error, 1)
	go func() {
		_, err := b.dial(0, M.ParseSocksaddrHostPort("127.0.0.1", 51820))
		dialDone <- err
	}()
	<-dialer.started

	unbindDone := make(chan struct{})
	go func() {
		link.Suspend()
		close(unbindDone)
	}()
	select {
	case <-unbindDone:
	case <-time.After(2 * time.Second):
		close(dialer.release)
		t.Fatal("Suspend/Unbind blocked on in-flight detour ListenPacket")
	}

	select {
	case err := <-dialDone:
		if !errors.Is(err, net.ErrClosed) {
			t.Fatalf("stale dial err = %v, want net.ErrClosed", err)
		}
	case <-time.After(2 * time.Second):
		close(dialer.release)
		t.Fatal("dial caller did not exit immediately on Unbind")
	}

	close(dialer.release)
	select {
	case <-dialer.closed:
	case <-time.After(2 * time.Second):
		t.Fatal("orphaned detour socket was not closed")
	}
}

func TestDetourCoalescesConcurrentDials(t *testing.T) {
	dev := newTestDevice(t)
	dialer := &blockingDetourDialer{
		started: make(chan struct{}),
		release: make(chan struct{}),
		closed:  make(chan struct{}),
	}
	link := NewLink(t.Context(), dev, Options{Logger: logger.NOP(), UDPDetour: dialer}, 0)
	t.Cleanup(func() { _ = link.Close() })
	if err := link.Start(); err != nil {
		t.Fatal(err)
	}
	b := link.transport.current.Load()

	const callers = 4
	results := make(chan *Socket, callers)
	errs := make(chan error, callers)
	dest := M.ParseSocksaddrHostPort("127.0.0.1", 51820)
	for range callers {
		go func() {
			s, err := b.dial(0, dest)
			results <- s
			errs <- err
		}()
	}
	<-dialer.started
	// Give sibling goroutines time to join the in-flight dial before releasing.
	time.Sleep(30 * time.Millisecond)
	close(dialer.release)

	var first *Socket
	for range callers {
		if err := <-errs; err != nil {
			t.Fatalf("coalesced dial failed: %v", err)
		}
		s := <-results
		if s == nil {
			t.Fatal("expected non-nil socket")
		}
		if first == nil {
			first = s
		} else if s != first {
			t.Fatal("expected all coalesced callers to share the same Socket")
		}
	}
	if got := dialer.calls.Load(); got != 1 {
		t.Fatalf("ListenPacket calls = %d, want 1", got)
	}
}

func TestLinkSuspendAndCloseWithRealPeerBlockedDetour(t *testing.T) {
	for _, respectCtx := range []bool{true, false} {
		name := "ctx_ignoring"
		if respectCtx {
			name = "ctx_aware"
		}
		t.Run(name, func(t *testing.T) {
			dev := newTestDevice(t)
			dialer := &blockingDetourDialer{
				respectCtx: respectCtx,
				started:    make(chan struct{}),
				release:    make(chan struct{}),
				closed:     make(chan struct{}),
			}
			link := NewLink(t.Context(), dev, Options{Logger: logger.NOP(), UDPDetour: dialer}, 0)
			var peerKey [32]byte
			if _, err := rand.Read(peerKey[:]); err != nil {
				t.Fatal(err)
			}
			peerEndpoint := link.Endpoint(M.ParseSocksaddrHostPort("127.0.0.1", 51820), [3]byte{})
			if err := dev.SetPeers([]wireguard.PeerOptions{{
				PublicKey:           peerKey,
				Endpoint:            peerEndpoint,
				AllowedIPs:          []netip.Prefix{netip.MustParsePrefix("10.0.0.0/24")},
				PersistentKeepalive: time.Second,
			}}, nil); err != nil {
				t.Fatal(err)
			}
			if err := link.Start(); err != nil {
				t.Fatal(err)
			}
			// Wait until Peer.tick() enters SendInitiation -> binding.dial -> ListenPacket while holding p.writers.
			select {
			case <-dialer.started:
			case <-time.After(3 * time.Second):
				close(dialer.release)
				t.Fatal("peer handshake did not invoke detour ListenPacket")
			}

			// Suspend must unbind before waiting on Peer.stop(false) -> p.writers.Wait().
			suspendDone := make(chan struct{})
			go func() {
				link.Suspend()
				close(suspendDone)
			}()
			select {
			case <-suspendDone:
			case <-time.After(2 * time.Second):
				close(dialer.release)
				t.Fatal("Link.Suspend deadlocked waiting on real peer writers")
			}

			// Concurrent Close must also complete promptly.
			closeDone := make(chan error, 1)
			go func() {
				closeDone <- link.Close()
			}()
			select {
			case err := <-closeDone:
				if err != nil {
					t.Fatalf("Link.Close failed: %v", err)
				}
			case <-time.After(2 * time.Second):
				close(dialer.release)
				t.Fatal("Link.Close deadlocked waiting on real peer writers")
			}

			close(dialer.release)
			if !respectCtx {
				select {
				case <-dialer.closed:
				case <-time.After(2 * time.Second):
					t.Fatal("orphaned detour socket was not closed after late dial return")
				}
			}
		})
	}
}

type blockingOpenListener struct {
	block   atomic.Bool
	fail    atomic.Bool
	entered chan struct{}
	release chan struct{}
	enter   func()
	unblock func()
}

func newBlockingOpenListener(blockInitially bool) *blockingOpenListener {
	l := &blockingOpenListener{
		entered: make(chan struct{}),
		release: make(chan struct{}),
	}
	l.block.Store(blockInitially)
	l.enter = sync.OnceFunc(func() { close(l.entered) })
	l.unblock = sync.OnceFunc(func() { close(l.release) })
	return l
}

func (l *blockingOpenListener) OpenUDP(_ context.Context, _ string, open func(netip.Addr, control.Func) error) (*control.Interface, error) {
	if l.block.Load() {
		l.enter()
		<-l.release
	}
	return nil, open(netip.Addr{}, func(network, address string, conn syscall.RawConn) error {
		if l.fail.Load() {
			return errors.New("injected bind failure")
		}
		return nil
	})
}

func (l *blockingOpenListener) WatchUDPEgress(string, logger.Logger, func(int, netip.Prefix, control.Func) (func(), error)) func() {
	return nil
}

func TestLinkStateQueriesDoNotWaitForStart(t *testing.T) {
	dev := newTestDevice(t)
	listener := newBlockingOpenListener(true)
	link := NewLink(t.Context(), dev, Options{
		Logger:      logger.NOP(),
		UDPListener: listener,
	}, 0)
	// t.Cleanup runs LIFO: unblock OpenUDP before closing link so failure
	// cleanup cannot deadlock waiting for Start to release link.access.
	t.Cleanup(func() { _ = link.Close() })
	t.Cleanup(listener.unblock)

	if link.Running() || link.Pending() {
		t.Fatalf("initial state: Running=%v Pending=%v, want false/false", link.Running(), link.Pending())
	}

	result := make(chan error, 1)
	go func() {
		result <- link.Start()
	}()
	select {
	case <-listener.entered:
	case <-time.After(3 * time.Second):
		t.Fatal("Start did not enter OpenUDP")
	}

	type snapshot struct {
		running bool
		pending bool
	}
	queried := make(chan snapshot, 1)
	go func() {
		queried <- snapshot{running: link.Running(), pending: link.Pending()}
	}()
	select {
	case got := <-queried:
		if got.running || !got.pending {
			t.Fatalf("during blocked Start: Running=%v Pending=%v, want false/true", got.running, got.pending)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("Running()/Pending() blocked on in-flight Start")
	}

	listener.unblock()
	select {
	case err := <-result:
		if err != nil {
			t.Fatalf("Start failed after release: %v", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("Start did not finish after release")
	}
	if !link.Running() || link.Pending() {
		t.Fatalf("after Start: Running=%v Pending=%v, want true/false", link.Running(), link.Pending())
	}
}

func TestLinkStateQueriesDoNotWaitForRebind(t *testing.T) {
	dev := newTestDevice(t)
	listener := newBlockingOpenListener(false)
	link := NewLink(t.Context(), dev, Options{
		Logger:      logger.NOP(),
		UDPListener: listener,
	}, 0)
	// t.Cleanup runs LIFO: unblock OpenUDP before closing link.
	t.Cleanup(func() { _ = link.Close() })
	t.Cleanup(listener.unblock)

	if err := link.Start(); err != nil {
		t.Fatal(err)
	}
	if !link.Running() || link.Pending() {
		t.Fatalf("after Start: Running=%v Pending=%v, want true/false", link.Running(), link.Pending())
	}

	listener.block.Store(true)
	result := make(chan error, 1)
	go func() {
		result <- link.Rebind()
	}()
	select {
	case <-listener.entered:
	case <-time.After(3 * time.Second):
		t.Fatal("Rebind did not enter OpenUDP")
	}

	type snapshot struct {
		running bool
		pending bool
	}
	queried := make(chan snapshot, 1)
	go func() {
		queried <- snapshot{running: link.Running(), pending: link.Pending()}
	}()
	select {
	case got := <-queried:
		if got.running || !got.pending {
			t.Fatalf("during blocked Rebind: Running=%v Pending=%v, want false/true", got.running, got.pending)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("Running()/Pending() blocked on in-flight Rebind")
	}

	listener.unblock()
	select {
	case err := <-result:
		if err != nil {
			t.Fatalf("Rebind failed after release: %v", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("Rebind did not finish after release")
	}
	if !link.Running() || link.Pending() {
		t.Fatalf("after Rebind: Running=%v Pending=%v, want true/false", link.Running(), link.Pending())
	}
}

func TestLinkPendingAfterAsyncListenerFailure(t *testing.T) {
	dev := newTestDevice(t)
	listener := &failOnceListener{}
	link := NewLink(t.Context(), dev, Options{
		Logger:      logger.NOP(),
		UDPListener: listener,
	}, 0)
	t.Cleanup(func() { _ = link.Close() })

	if err := link.Start(); err != nil {
		t.Fatal(err)
	}
	listener.fail.Store(true)
	link.listenerError(t.Context(), errors.New("simulated async socket error"))

	deadline := time.Now().Add(5 * time.Second)
	for !link.Pending() {
		if time.Now().After(deadline) {
			t.Fatal("Pending() did not become true after async listenerError")
		}
		time.Sleep(10 * time.Millisecond)
	}
	link.access.Lock()
	link.access.Unlock()
	if link.Running() || !link.Pending() {
		t.Fatalf("after async listenerError failure: Running=%v Pending=%v, want false/true", link.Running(), link.Pending())
	}

	listener.fail.Store(false)
	if err := link.Start(); err != nil {
		t.Fatalf("recovery Start failed: %v", err)
	}
	if !link.Running() || link.Pending() {
		t.Fatalf("after recovery Start: Running=%v Pending=%v, want true/false", link.Running(), link.Pending())
	}
}

func TestLinkPendingAfterSelectionChangeFailure(t *testing.T) {
	dev := newTestDevice(t)
	listener := &failOnceListener{}
	link := NewLink(t.Context(), dev, Options{
		Logger:      logger.NOP(),
		UDPListener: listener,
	}, 0)
	t.Cleanup(func() { _ = link.Close() })

	if err := link.Start(); err != nil {
		t.Fatal(err)
	}
	if link.transport.options.OnSelectionChange == nil {
		t.Fatal("expected Transport to wire OnSelectionChange callback")
	}

	listener.fail.Store(true)
	link.transport.options.OnSelectionChange(t.Context())
	if link.Running() || !link.Pending() {
		t.Fatalf("after OnSelectionChange failure: Running=%v Pending=%v, want false/true", link.Running(), link.Pending())
	}

	listener.fail.Store(false)
	if err := link.Start(); err != nil {
		t.Fatalf("recovery Start after selection change failed: %v", err)
	}
	if !link.Running() || link.Pending() {
		t.Fatalf("after recovery Start: Running=%v Pending=%v, want true/false", link.Running(), link.Pending())
	}
}

func TestLinkStoppedIsNotPending(t *testing.T) {
	dev := newTestDevice(t)
	listener := &failOnceListener{}
	link := NewLink(t.Context(), dev, Options{
		Logger:      logger.NOP(),
		UDPListener: listener,
	}, 0)
	t.Cleanup(func() { _ = link.Close() })

	if err := link.Start(); err != nil {
		t.Fatal(err)
	}
	link.Suspend()
	if link.Running() || link.Pending() {
		t.Fatalf("after Suspend: Running=%v Pending=%v, want false/false", link.Running(), link.Pending())
	}
	callsBefore := listener.openCalls.Load()
	if err := link.Rebind(); err != nil {
		t.Fatalf("Rebind while stopped = %v, want nil", err)
	}
	if listener.openCalls.Load() != callsBefore {
		t.Fatal("Rebind attempted to bind while stopped")
	}
	if link.Running() || link.Pending() {
		t.Fatalf("after no-op Rebind while stopped: Running=%v Pending=%v, want false/false", link.Running(), link.Pending())
	}
}

func TestLinkClosedIsNotPending(t *testing.T) {
	dev := newTestDevice(t)
	listener := &failOnceListener{}
	listener.fail.Store(true)
	link := NewLink(t.Context(), dev, Options{
		Logger:      logger.NOP(),
		UDPListener: listener,
	}, 0)
	if err := link.Start(); err == nil {
		t.Fatal("expected initial Start to fail")
	}
	if !link.Pending() {
		t.Fatal("expected Pending() == true after failed Start")
	}
	var wg sync.WaitGroup
	for range 4 {
		wg.Go(func() {
			if err := link.Close(); err != nil {
				t.Errorf("Close failed: %v", err)
			}
		})
	}
	wg.Wait()
	if link.Running() || link.Pending() {
		t.Fatalf("after Close: Running=%v Pending=%v, want false/false", link.Running(), link.Pending())
	}
	link.Suspend()
	if err := link.Rebind(); err != nil {
		t.Fatalf("Rebind after Close = %v, want nil", err)
	}
	if err := link.Start(); !errors.Is(err, net.ErrClosed) {
		t.Fatalf("Start after Close = %v, want net.ErrClosed", err)
	}
	if link.Running() || link.Pending() {
		t.Fatalf("after operations post-Close: Running=%v Pending=%v, want false/false", link.Running(), link.Pending())
	}
}

func TestLinkConcurrentStateQueries(t *testing.T) {
	dev := newTestDevice(t)
	listener := &failOnceListener{}
	link := NewLink(t.Context(), dev, Options{
		Logger:      logger.NOP(),
		UDPListener: listener,
	}, 0)

	stop := make(chan struct{})
	var readers sync.WaitGroup
	for range 4 {
		readers.Go(func() {
			for {
				select {
				case <-stop:
					return
				default:
					_ = link.Running()
					_ = link.Pending()
				}
			}
		})
	}

	for i := range 8 {
		listener.fail.Store(i%2 == 1)
		_ = link.Start()
		_ = link.Rebind()
		if i%3 == 0 {
			link.Suspend()
		}
	}
	if err := link.Close(); err != nil {
		t.Fatalf("Close failed: %v", err)
	}
	close(stop)
	readers.Wait()
	if link.Running() || link.Pending() {
		t.Fatalf("after Close: Running=%v Pending=%v, want false/false", link.Running(), link.Pending())
	}
}

func TestLinkConcurrentSuspendAndCloseDuringBlockedRebind(t *testing.T) {
	dev := newTestDevice(t)
	listener := newBlockingOpenListener(false)
	link := NewLink(t.Context(), dev, Options{
		Logger:      logger.NOP(),
		UDPListener: listener,
	}, 0)
	t.Cleanup(func() { _ = link.Close() })
	t.Cleanup(listener.unblock)

	if err := link.Start(); err != nil {
		t.Fatal(err)
	}
	listener.block.Store(true)

	rebindDone := make(chan error, 1)
	go func() {
		rebindDone <- link.Rebind()
	}()
	select {
	case <-listener.entered:
	case <-time.After(3 * time.Second):
		t.Fatal("Rebind did not enter blocking OpenUDP")
	}
	if link.Running() || !link.Pending() {
		t.Fatalf("during blocked Rebind: Running=%v Pending=%v, want false/true", link.Running(), link.Pending())
	}

	var wg sync.WaitGroup
	wg.Go(func() {
		link.Suspend()
	})
	wg.Go(func() {
		if err := link.Close(); err != nil {
			t.Errorf("concurrent Close failed: %v", err)
		}
	})

	listener.unblock()
	select {
	case <-rebindDone:
	case <-time.After(3 * time.Second):
		t.Fatal("Rebind did not return after unblock")
	}
	wg.Wait()
	if link.Running() || link.Pending() {
		t.Fatalf("after concurrent Suspend/Close during Rebind: Running=%v Pending=%v, want false/false", link.Running(), link.Pending())
	}
	if err := link.Start(); !errors.Is(err, net.ErrClosed) {
		t.Fatalf("Start after Close = %v, want net.ErrClosed", err)
	}
}
