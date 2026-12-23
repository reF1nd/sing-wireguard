//go:build linux

package udp

import (
	"bytes"
	"context"
	"errors"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sagernet/sing/common/buf"
	"github.com/sagernet/sing/common/bufio"
	"github.com/sagernet/sing/common/control"
	"github.com/sagernet/sing/common/logger"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"

	"golang.org/x/sys/unix"
)

type gsoTestListener struct {
	disableGSO bool
	access     sync.Mutex
	addMember  map[string]func(int, netip.Prefix, control.Func) (func(), error)
}

func (l *gsoTestListener) DisableGSO() bool { return l.disableGSO }

func (l *gsoTestListener) OpenUDP(_ context.Context, _ string, open func(netip.Addr, control.Func) error) (*control.Interface, error) {
	return nil, open(netip.Addr{}, control.ReuseAddr())
}

func (l *gsoTestListener) WatchUDPEgress(network string, _ logger.Logger, add func(int, netip.Prefix, control.Func) (func(), error)) func() {
	l.access.Lock()
	if l.addMember == nil {
		l.addMember = make(map[string]func(int, netip.Prefix, control.Func) (func(), error))
	}
	l.addMember[network] = add
	l.access.Unlock()
	return func() {}
}

type dummyDetourPacketConn struct {
	local net.Addr
}

func (c dummyDetourPacketConn) ReadFrom([]byte) (int, net.Addr, error) { return 0, nil, net.ErrClosed }
func (c dummyDetourPacketConn) WriteTo([]byte, net.Addr) (int, error)  { return 0, net.ErrClosed }
func (c dummyDetourPacketConn) Close() error                           { return nil }
func (c dummyDetourPacketConn) LocalAddr() net.Addr                    { return c.local }
func (c dummyDetourPacketConn) SetDeadline(time.Time) error            { return nil }
func (c dummyDetourPacketConn) SetReadDeadline(time.Time) error        { return nil }
func (c dummyDetourPacketConn) SetWriteDeadline(time.Time) error       { return nil }

type gsoDetourDialer struct {
	disableGSO   bool
	fallbackIPv6 bool
}

func (d *gsoDetourDialer) DisableGSO() bool { return d.disableGSO }

func (d *gsoDetourDialer) DialContext(context.Context, string, M.Socksaddr) (net.Conn, error) {
	return nil, errors.New("unsupported")
}

func (d *gsoDetourDialer) ListenPacket(_ context.Context, destination M.Socksaddr) (net.PacketConn, error) {
	if destination.IsIPv6() {
		if d.fallbackIPv6 {
			return dummyDetourPacketConn{local: &net.UDPAddr{IP: net.IPv6loopback}}, nil
		}
		return net.ListenUDP("udp6", &net.UDPAddr{IP: net.IPv6loopback})
	}
	return net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
}

func assertNoUDPSegmentControl(t *testing.T, batch *udpBatchConn, packetCount int) {
	t.Helper()
	if !batch.segmentOff {
		t.Fatal("expected segmentOff == true when GSO is disabled")
	}
	packets := make([]*buf.Buffer, packetCount)
	for i := range packets {
		b := buf.NewSize(1200)
		_, _ = b.Write(bytes.Repeat([]byte{byte('a' + i)}, 1200))
		packets[i] = b
	}
	defer buf.ReleaseMulti(packets)

	batch.writeAccess.Lock()
	batch.pending = packets
	batch.prepare(0, !batch.segmentOff)
	msgCount := len(batch.writeMessages)
	for i, msg := range batch.writeMessages {
		if msg.header.Iovlen != 1 {
			batch.writeAccess.Unlock()
			t.Fatalf("message %d has Iovlen=%d, want 1 (unsegmented)", i, msg.header.Iovlen)
		}
		if msg.header.Controllen != 0 {
			controlBytes := batch.writeControls[i][:msg.header.Controllen]
			for len(controlBytes) >= unix.SizeofCmsghdr {
				hdr, _, rem, err := unix.ParseOneSocketControlMessage(controlBytes)
				if err != nil {
					break
				}
				if hdr.Level == unix.IPPROTO_UDP && hdr.Type == unix.UDP_SEGMENT {
					batch.writeAccess.Unlock()
					t.Fatalf("message %d unexpectedly attached UDP_SEGMENT control message", i)
				}
				controlBytes = rem
			}
		}
	}
	batch.pending = nil
	batch.writeAccess.Unlock()
	if msgCount != packetCount {
		t.Fatalf("prepared %d unsegmented messages, want %d", msgCount, packetCount)
	}
}

func TestListenPairAndEgressDisableGSO(t *testing.T) {
	listener := &gsoTestListener{disableGSO: true}
	pair, err := ListenPair(t.Context(), listener, nil, logger.NOP(), 0, 0, N.ReadWaitOptions{MTU: 1500}, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		for _, s := range pair {
			if s != nil {
				_ = s.Close()
			}
		}
	})
	if pair[0] == nil || pair[0].native == nil {
		t.Fatal("expected Linux native udpBatchConn for IPv4 socket")
	}
	assertNoUDPSegmentControl(t, pair[0].native.(*udpBatchConn), 4)
	if pair[1] != nil && pair[1].native != nil {
		assertNoUDPSegmentControl(t, pair[1].native.(*udpBatchConn), 4)
	}

	// Verify real loopback batch send/receive preserves all datagram boundaries with GSO disabled.
	receiver, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = receiver.Close() })
	dest := M.SocksaddrFromNet(receiver.LocalAddr()).Unwrap()

	sendBufs := make([]*buf.Buffer, 3)
	for i := range sendBufs {
		b := buf.NewSize(512)
		_, _ = b.Write(bytes.Repeat([]byte{byte('A' + i)}, 512))
		sendBufs[i] = b
	}
	if err := pair[0].WritePackets(sendBufs, dest); err != nil {
		t.Fatalf("WritePackets failed: %v", err)
	}
	_ = receiver.SetReadDeadline(time.Now().Add(5 * time.Second))
	recvBuf := make([]byte, 2048)
	for i := range 3 {
		n, _, err := receiver.ReadFromUDP(recvBuf)
		if err != nil {
			t.Fatalf("ReadFromUDP packet %d failed: %v", i, err)
		}
		if n != 512 || !bytes.Equal(recvBuf[:n], bytes.Repeat([]byte{byte('A' + i)}, 512)) {
			t.Fatalf("packet %d mismatch: len=%d", i, n)
		}
	}

	// Verify dynamic watchEgress member also inherits DisableGSO.
	listener.access.Lock()
	add4 := listener.addMember["udp4"]
	listener.access.Unlock()
	if add4 == nil {
		t.Fatal("expected watchEgress udp4 registration")
	}
	remove, err := add4(1, netip.MustParsePrefix("127.0.0.1/32"), control.ReuseAddr())
	if err != nil {
		t.Fatalf("add egress member failed: %v", err)
	}
	t.Cleanup(remove)
	members := pair[0].members.Load()
	if members == nil || len(*members) != 1 {
		t.Fatalf("expected 1 egress member, got %v", members)
	}
	memberBatch, ok := (*members)[0].native.(*udpBatchConn)
	if !ok {
		t.Fatal("expected native udpBatchConn on egress member")
	}
	assertNoUDPSegmentControl(t, memberBatch, 4)
}

func TestListenPairDetourDisableGSO(t *testing.T) {
	ipv6Available := true
	if probe6, probeErr := net.ListenUDP("udp6", &net.UDPAddr{IP: net.IPv6loopback}); probeErr != nil {
		ipv6Available = false
	} else {
		_ = probe6.Close()
	}

	pair, err := ListenPair(t.Context(), nil, &gsoDetourDialer{
		disableGSO:   true,
		fallbackIPv6: !ipv6Available,
	}, logger.NOP(), 0, 0, N.ReadWaitOptions{MTU: 1500}, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { closePair(pair) })
	if pair[0] == nil || pair[0].native == nil {
		t.Fatal("expected Linux native udpBatchConn for IPv4 detour ListenPair socket")
	}
	assertNoUDPSegmentControl(t, pair[0].native.(*udpBatchConn), 4)
	if ipv6Available {
		if pair[1] == nil || pair[1].native == nil {
			t.Fatal("expected Linux native udpBatchConn for IPv6 detour ListenPair socket")
		}
		assertNoUDPSegmentControl(t, pair[1].native.(*udpBatchConn), 4)
	}
}

func TestConnectedAndDetourDisableGSO(t *testing.T) {
	receiver, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = receiver.Close() })
	dest := M.SocksaddrFromNet(receiver.LocalAddr()).Unwrap()

	// Connected mode
	dev1 := newTestDevice(t)
	tr1 := NewTransport(Options{
		Device:      dev1,
		Logger:      logger.NOP(),
		UDPListener: &gsoTestListener{disableGSO: true},
		Connected:   true,
	})
	t.Cleanup(func() {
		_ = tr1.Close()
		_ = dev1.Close()
	})
	tr1.mode = modeConnected
	if _, err := tr1.Bind(t.Context(), 0); err != nil {
		t.Fatal(err)
	}
	sock1, err := tr1.current.Load().dial(0, dest)
	if err != nil {
		t.Fatal(err)
	}
	if sock1.native == nil {
		t.Fatal("expected native udpBatchConn for connected socket")
	}
	assertNoUDPSegmentControl(t, sock1.native.(*udpBatchConn), 4)

	// Detour mode with raw *net.UDPConn returned by GSO-disabled dialer
	dev2 := newTestDevice(t)
	tr2 := NewTransport(Options{
		Device:    dev2,
		Logger:    logger.NOP(),
		UDPDetour: &gsoDetourDialer{disableGSO: true},
	})
	t.Cleanup(func() {
		_ = tr2.Close()
		_ = dev2.Close()
	})
	if _, err := tr2.Bind(t.Context(), 0); err != nil {
		t.Fatal(err)
	}
	sock2, err := tr2.current.Load().dial(0, dest)
	if err != nil {
		t.Fatal(err)
	}
	if sock2.native == nil {
		t.Fatal("expected native udpBatchConn for raw detour *net.UDPConn")
	}
	assertNoUDPSegmentControl(t, sock2.native.(*udpBatchConn), 4)
}

type wrappedDetourPacketConn struct {
	N.PacketConn
	replaceable bool
	writeCalls  atomic.Int32
}

func (c *wrappedDetourPacketConn) Upstream() any { return c.PacketConn }

func (c *wrappedDetourPacketConn) ReaderReplaceable() bool { return true }

func (c *wrappedDetourPacketConn) WriterReplaceable() bool { return c.replaceable }

func (c *wrappedDetourPacketConn) WritePacket(buffer *buf.Buffer, destination M.Socksaddr) error {
	c.writeCalls.Add(1)
	return c.PacketConn.WritePacket(buffer, destination)
}

func (c *wrappedDetourPacketConn) ReadFrom(p []byte) (int, net.Addr, error) {
	buffer := buf.With(p)
	dest, err := c.PacketConn.ReadPacket(buffer)
	if err != nil {
		return 0, nil, err
	}
	return buffer.Len(), dest.UDPAddr(), nil
}

func (c *wrappedDetourPacketConn) WriteTo(p []byte, addr net.Addr) (int, error) {
	b := buf.NewSize(len(p))
	_, _ = b.Write(p)
	err := c.WritePacket(b, M.SocksaddrFromNet(addr).Unwrap())
	if err != nil {
		return 0, err
	}
	return len(p), nil
}

type customBatchWriter struct {
	disableGSO bool
	calls      *atomic.Int32
	inner      N.PacketConn
}

func (w *customBatchWriter) DisableGSO() bool { return w.disableGSO }

func (w *customBatchWriter) WritePacketBatch(buffers []*buf.Buffer, destinations []M.Socksaddr) error {
	w.calls.Add(1)
	for i, b := range buffers {
		if err := w.inner.WritePacket(b, destinations[i]); err != nil {
			buf.ReleaseMulti(buffers[i+1:])
			return err
		}
	}
	return nil
}

type customBatchCreatorConn struct {
	*wrappedDetourPacketConn
	batchDisableGSO bool
	batchCalls      atomic.Int32
}

func (c *customBatchCreatorConn) CreatePacketBatchWriter() (N.PacketBatchWriter, bool) {
	return &customBatchWriter{
		disableGSO: c.batchDisableGSO,
		calls:      &c.batchCalls,
		inner:      c.PacketConn,
	}, true
}

type splitUpstreamWriterConn struct {
	upstream       any
	upstreamWriter any
}

func (c splitUpstreamWriterConn) Upstream() any       { return c.upstream }
func (c splitUpstreamWriterConn) UpstreamWriter() any { return c.upstreamWriter }

type gsoPolicyBool bool

func (p gsoPolicyBool) DisableGSO() bool { return bool(p) }

func TestIsGSODisabledPrefersUpstreamWriter(t *testing.T) {
	split := splitUpstreamWriterConn{
		upstream:       gsoPolicyBool(false),
		upstreamWriter: gsoPolicyBool(true),
	}
	if !isGSODisabled(split) {
		t.Fatal("expected isGSODisabled to follow UpstreamWriter before generic Upstream")
	}
	splitEnabled := splitUpstreamWriterConn{
		upstream:       gsoPolicyBool(true),
		upstreamWriter: gsoPolicyBool(false),
	}
	if isGSODisabled(splitEnabled) {
		t.Fatal("expected UpstreamWriter DisableGSO()==false to take precedence over Upstream")
	}
}

func TestWrappedDetourDisableGSO(t *testing.T) {
	receiver, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = receiver.Close() })
	dest := M.SocksaddrFromNet(receiver.LocalAddr()).Unwrap()

	t.Run("replaceable_tracker_preserves_batch_writer_with_gso_disabled", func(t *testing.T) {
		raw, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
		if err != nil {
			t.Fatal(err)
		}
		wrapped := &wrappedDetourPacketConn{
			PacketConn:  bufio.NewPacketConn(raw),
			replaceable: true,
		}
		sock := newDetourSocket(wrapped, N.ReadWaitOptions{MTU: 1500}, true)
		t.Cleanup(func() { _ = sock.Close() })

		if sock.native != nil {
			t.Fatal("expected non-native path for wrapped detour packet conn")
		}
		if !isGSODisabled(sock.writer) {
			t.Fatalf("expected syscall batch writer to carry DisableGSO()==true, writer=%T", sock.writer)
		}
		// Send 2 datagrams via batch writer and verify delivery without fallback to wrapped.WritePacket.
		b1, b2 := buf.NewSize(64), buf.NewSize(64)
		_, _ = b1.Write([]byte("pkt1"))
		_, _ = b2.Write([]byte("pkt2"))
		if err := sock.WritePackets([]*buf.Buffer{b1, b2}, dest); err != nil {
			t.Fatalf("WritePackets failed: %v", err)
		}
		if wrapped.writeCalls.Load() != 0 {
			t.Fatalf("expected syscall batch writer (not fallback), got %d WritePacket calls", wrapped.writeCalls.Load())
		}
		_ = receiver.SetReadDeadline(time.Now().Add(2 * time.Second))
		recv := make([]byte, 64)
		for _, want := range []string{"pkt1", "pkt2"} {
			n, _, err := receiver.ReadFromUDP(recv)
			if err != nil || string(recv[:n]) != want {
				t.Fatalf("got (%q, %v), want %q", string(recv[:n]), err, want)
			}
		}
	})

	t.Run("non_replaceable_wrapper_preserves_write_accounting", func(t *testing.T) {
		raw, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
		if err != nil {
			t.Fatal(err)
		}
		wrapped := &wrappedDetourPacketConn{
			PacketConn:  bufio.NewPacketConn(raw),
			replaceable: false,
		}
		sock := newDetourSocket(wrapped, N.ReadWaitOptions{MTU: 1500}, true)
		t.Cleanup(func() { _ = sock.Close() })

		b1, b2 := buf.NewSize(64), buf.NewSize(64)
		_, _ = b1.Write([]byte("acc1"))
		_, _ = b2.Write([]byte("acc2"))
		if err := sock.WritePackets([]*buf.Buffer{b1, b2}, dest); err != nil {
			t.Fatalf("WritePackets failed: %v", err)
		}
		if wrapped.writeCalls.Load() != 2 {
			t.Fatalf("expected 2 WritePacket calls through non-replaceable wrapper, got %d", wrapped.writeCalls.Load())
		}
		_ = receiver.SetReadDeadline(time.Now().Add(2 * time.Second))
		recv := make([]byte, 64)
		for _, want := range []string{"acc1", "acc2"} {
			n, _, err := receiver.ReadFromUDP(recv)
			if err != nil || string(recv[:n]) != want {
				t.Fatalf("got (%q, %v), want %q", string(recv[:n]), err, want)
			}
		}
	})

	t.Run("custom_batch_creator_without_gso_disable_falls_back", func(t *testing.T) {
		raw, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
		if err != nil {
			t.Fatal(err)
		}
		creator := &customBatchCreatorConn{
			wrappedDetourPacketConn: &wrappedDetourPacketConn{
				PacketConn:  bufio.NewPacketConn(raw),
				replaceable: false,
			},
			batchDisableGSO: false,
		}
		sock := newDetourSocket(creator, N.ReadWaitOptions{MTU: 1500}, true)
		t.Cleanup(func() { _ = sock.Close() })

		b1, b2 := buf.NewSize(64), buf.NewSize(64)
		_, _ = b1.Write([]byte("fb1"))
		_, _ = b2.Write([]byte("fb2"))
		if err := sock.WritePackets([]*buf.Buffer{b1, b2}, dest); err != nil {
			t.Fatalf("WritePackets failed: %v", err)
		}
		if creator.batchCalls.Load() != 0 {
			t.Fatalf("expected GSO-capable custom batch writer to be rejected, got %d calls", creator.batchCalls.Load())
		}
		if creator.writeCalls.Load() != 2 {
			t.Fatalf("expected 2 fallback WritePacket calls, got %d", creator.writeCalls.Load())
		}
		_ = receiver.SetReadDeadline(time.Now().Add(2 * time.Second))
		recv := make([]byte, 64)
		for _, want := range []string{"fb1", "fb2"} {
			n, _, err := receiver.ReadFromUDP(recv)
			if err != nil || string(recv[:n]) != want {
				t.Fatalf("got (%q, %v), want %q", string(recv[:n]), err, want)
			}
		}
	})

	t.Run("custom_batch_creator_with_gso_disabled_preserved", func(t *testing.T) {
		raw, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
		if err != nil {
			t.Fatal(err)
		}
		creator := &customBatchCreatorConn{
			wrappedDetourPacketConn: &wrappedDetourPacketConn{
				PacketConn:  bufio.NewPacketConn(raw),
				replaceable: false,
			},
			batchDisableGSO: true,
		}
		sock := newDetourSocket(creator, N.ReadWaitOptions{MTU: 1500}, true)
		t.Cleanup(func() { _ = sock.Close() })

		b1, b2 := buf.NewSize(64), buf.NewSize(64)
		_, _ = b1.Write([]byte("ok1"))
		_, _ = b2.Write([]byte("ok2"))
		if err := sock.WritePackets([]*buf.Buffer{b1, b2}, dest); err != nil {
			t.Fatalf("WritePackets failed: %v", err)
		}
		if creator.batchCalls.Load() != 1 {
			t.Fatalf("expected GSO-disabled custom batch writer to be preserved, got %d calls", creator.batchCalls.Load())
		}
		_ = receiver.SetReadDeadline(time.Now().Add(2 * time.Second))
		recv := make([]byte, 64)
		for _, want := range []string{"ok1", "ok2"} {
			n, _, err := receiver.ReadFromUDP(recv)
			if err != nil || string(recv[:n]) != want {
				t.Fatalf("got (%q, %v), want %q", string(recv[:n]), err, want)
			}
		}
	})
}
