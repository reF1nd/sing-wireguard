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
	fail atomic.Bool
}

func (l *failOnceListener) UDPListenerControl() control.Func {
	return func(network, address string, conn syscall.RawConn) error {
		if l.fail.Load() {
			return errors.New("injected bind failure")
		}
		return nil
	}
}

func (l *failOnceListener) WatchUDPEgress(string, logger.Logger, func(netip.Prefix, control.Func) (func(), error)) func() {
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
		Logger:   logger.NOP(),
		Listener: listener,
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

func TestLinkListenerErrorFailureResetsRunningAndRecovers(t *testing.T) {
	dev := newTestDevice(t)
	listener := &failOnceListener{}
	link := NewLink(t.Context(), dev, Options{
		Logger:   logger.NOP(),
		Listener: listener,
	}, 0)
	t.Cleanup(func() { _ = link.Close() })

	if err := link.Start(); err != nil {
		t.Fatal(err)
	}
	listener.fail.Store(true)
	link.listenerError(t.Context(), errors.New("simulated receive error"))

	deadline := time.Now().Add(5 * time.Second)
	for link.Running() {
		if time.Now().After(deadline) {
			t.Fatal("expected Running() to transition to false after async listenerError rebind failure")
		}
		time.Sleep(10 * time.Millisecond)
	}

	listener.fail.Store(false)
	if err := link.Start(); err != nil {
		t.Fatalf("Start recovery after async listenerError failed: %v", err)
	}
	if !link.Running() {
		t.Fatal("expected Running() == true after recovery")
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
	link := NewDetourLink(t.Context(), dev, Options{Logger: logger.NOP()}, dialer)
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
	link := NewDetourLink(t.Context(), dev, Options{Logger: logger.NOP()}, dialer)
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
			link := NewDetourLink(t.Context(), dev, Options{Logger: logger.NOP()}, dialer)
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
