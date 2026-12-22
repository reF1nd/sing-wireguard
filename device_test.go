package wireguard_test

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"encoding/binary"
	"net/netip"
	"testing"
	"time"

	"github.com/sagernet/sing-wireguard"
	"github.com/sagernet/sing-wireguard/udp"
	"github.com/sagernet/sing/common/buf"
	"github.com/sagernet/sing/common/logger"
	M "github.com/sagernet/sing/common/metadata"
)

type node struct {
	*wireguard.Device[struct{}]
	public    [32]byte
	transport *udp.Transport
	port      uint16
	packets   chan []byte
}

func newNode(t *testing.T, workers int) *node {
	t.Helper()
	private, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	n := &node{
		public:  [32]byte(private.PublicKey().Bytes()),
		packets: make(chan []byte, 64),
	}
	n.Device, err = wireguard.NewDevice(wireguard.Options[struct{}]{
		Logger: logger.NOP(), PrivateKey: [32]byte(private.Bytes()),
		MTU: 1280, Workers: workers,
		WriteInbound: func(_ *wireguard.Peer[struct{}], packets []*buf.Buffer) error {
			defer buf.ReleaseMulti(packets)
			for _, packet := range packets {
				n.packets <- bytes.Clone(packet.Bytes())
			}
			return nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	n.transport = udp.NewTransport(udp.Options{
		Device: n.Device,
		Logger: logger.NOP(),
		OnListenerError: func(_ context.Context, err error) {
			t.Error(err)
		},
	})
	t.Cleanup(func() {
		n.transport.Close()
		n.Device.Close()
	})
	n.port, err = n.transport.Bind(t.Context(), 0)
	if err != nil {
		t.Fatal(err)
	}
	return n
}

func TestPacketExchange(t *testing.T) {
	t.Parallel()
	for name, hybrid := range map[string]bool{"standard": false, "hybrid": true} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			client := newNode(t, 2)
			server := newNode(t, 0)
			var psk [32]byte
			rand.Read(psk[:])
			clientIP := netip.MustParsePrefix("fd00::1/128")
			serverIP := netip.MustParsePrefix("fd00::2/128")
			for _, side := range []struct {
				local, remote *node
				allowed       netip.Prefix
			}{{server, client, clientIP}, {client, server, serverIP}} {
				options := wireguard.PeerOptions{
					PublicKey: side.remote.public, PreSharedKey: psk, Hybrid: hybrid,
					AllowedIPs: []netip.Prefix{side.allowed},
				}
				var address M.Socksaddr
				if side.local == client {
					address = M.ParseSocksaddrHostPort("127.0.0.1", server.port)
				}
				options.Endpoint = side.local.transport.Endpoint(address, [3]byte{})
				if err := side.local.SetPeers([]wireguard.PeerOptions{options}, nil); err != nil {
					t.Fatal(err)
				}
				side.local.Start()
			}
			exchange(t, client, server, clientIP.Addr(), serverIP.Addr())
			client.Suspend()
			client.Start()
			exchange(t, server, client, serverIP.Addr(), clientIP.Addr())
		})
	}
}

func exchange(t *testing.T, sender, receiver *node, source, destination netip.Addr) {
	t.Helper()
	var packets [][]byte
	var buffers []*buf.Buffer
	for i := range 16 {
		packet := make([]byte, 40+16+i)
		packet[0], packet[6], packet[7] = 0x60, 253, 64
		binary.BigEndian.PutUint16(packet[4:], uint16(len(packet)-40))
		copy(packet[8:], source.AsSlice())
		copy(packet[24:], destination.AsSlice())
		rand.Read(packet[40:])
		packets = append(packets, packet)
		buffer := sender.NewPacket(len(packet))
		buffer.Write(packet)
		buffers = append(buffers, buffer)
	}
	if unmatched := sender.WriteBuffers(buffers); len(unmatched) != 0 {
		buf.ReleaseMulti(unmatched)
		t.Fatal("no route to peer")
	}
	timeout := time.NewTimer(5 * time.Second)
	defer timeout.Stop()
	for i, expected := range packets {
		select {
		case actual := <-receiver.packets:
			if !bytes.Equal(expected, actual) {
				t.Fatalf("packet %d changed in transit", i)
			}
		case <-timeout.C:
			t.Fatalf("missing packet %d", i)
		}
	}
}
