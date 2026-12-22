package test

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"net/netip"
	"os"
	"testing"
	"time"

	"github.com/sagernet/sing-wireguard"
	"github.com/sagernet/sing-wireguard/udp"
	"github.com/sagernet/sing/common/buf"
	"github.com/sagernet/sing/common/logger"
	M "github.com/sagernet/sing/common/metadata"
	"github.com/sagernet/wireguard-go/conn"
	"github.com/sagernet/wireguard-go/device"
	"github.com/sagernet/wireguard-go/tun"
)

func TestInteroperability(t *testing.T) {
	t.Parallel()
	for _, test := range []struct {
		name                   string
		hybrid, referenceFirst bool
	}{
		{"standard/sing-wireguard", false, false},
		{"standard/wireguard-go", false, true},
		{"hybrid/sing-wireguard", true, false},
		{"hybrid/wireguard-go", true, true},
	} {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()
			exchange(t, test.hybrid, test.referenceFirst)
		})
	}
}

func exchange(t *testing.T, hybrid, referenceFirst bool) {
	localKey, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	remoteKey, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	var psk [32]byte
	rand.Read(psk[:])
	localIP := netip.MustParsePrefix("fd00::1/128")
	remoteIP := netip.MustParsePrefix("fd00::2/128")
	loopback := netip.MustParseAddr("127.0.0.1")

	network := &referenceBind{Bind: conn.NewStdNetBind(nil)}
	link := &referenceTUN{events: make(chan tun.Event), received: make(chan []byte, 1)}
	reference := device.NewDevice(t.Context(), link, network, device.NewLogger(device.LogLevelError, ""), 1)
	t.Cleanup(reference.Close)
	err = reference.SetPrivateKey([32]byte(remoteKey.Bytes()))
	if err != nil {
		t.Fatal(err)
	}
	peer, err := reference.NewPeer([32]byte(localKey.PublicKey().Bytes()))
	if err != nil {
		t.Fatal(err)
	}
	peer.SetAllowedIPs([]netip.Prefix{localIP})
	peer.SetPresharedKey(psk)
	peer.SetHybridHandshake(hybrid)
	err = reference.Up()
	if err != nil {
		t.Fatal(err)
	}

	received := make(chan []byte, 1)
	local, err := wireguard.NewDevice(wireguard.Options[struct{}]{
		PrivateKey: [32]byte(localKey.Bytes()),
		MTU:        1280,
		Logger:     logger.NOP(),
		WriteInbound: func(_ *wireguard.Peer[struct{}], packets []*buf.Buffer) error {
			defer buf.ReleaseMulti(packets)
			for _, packet := range packets {
				received <- bytes.Clone(packet.Bytes())
			}
			return nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	transport := udp.NewTransport(udp.Options{
		Device:          local,
		Logger:          logger.NOP(),
		OnListenerError: func(_ context.Context, err error) { t.Error(err) },
	})
	t.Cleanup(func() {
		transport.Close()
		local.Close()
	})
	port, err := transport.Bind(t.Context(), 0)
	if err != nil {
		t.Fatal(err)
	}
	options := wireguard.PeerOptions{
		PublicKey:    [32]byte(remoteKey.PublicKey().Bytes()),
		PreSharedKey: psk,
		Hybrid:       hybrid,
		AllowedIPs:   []netip.Prefix{remoteIP},
	}
	var address M.Socksaddr
	if referenceFirst {
		peer.SetEndpointFromPacket(&conn.StdNetEndpoint{AddrPort: netip.AddrPortFrom(loopback, port)})
	} else {
		address = M.SocksaddrFrom(loopback, network.port)
	}
	options.Endpoint = transport.Endpoint(address, [3]byte{})
	err = local.SetPeers([]wireguard.PeerOptions{options}, nil)
	if err != nil {
		t.Fatal(err)
	}
	local.Start()

	for _, fromReference := range []bool{referenceFirst, !referenceFirst} {
		source, destination, output := localIP, remoteIP, link.received
		if fromReference {
			source, destination, output = remoteIP, localIP, received
		}
		packet := make([]byte, 40+17)
		packet[0], packet[5], packet[6], packet[7] = 0x60, 17, 253, 64
		copy(packet[8:24], source.Addr().AsSlice())
		copy(packet[24:40], destination.Addr().AsSlice())
		rand.Read(packet[40:])
		if fromReference {
			peer.WritePackets([][]byte{packet})
		} else {
			buffer := local.NewPacket(len(packet))
			buffer.Write(packet)
			buf.ReleaseMulti(local.WriteBuffers([]*buf.Buffer{buffer}))
		}
		select {
		case actual := <-output:
			if !bytes.Equal(packet, actual) {
				t.Fatal("received different IP payload")
			}
		case <-time.After(5 * time.Second):
			t.Fatalf("no packet from %s", source.Addr())
		}
	}
}

type referenceBind struct {
	conn.Bind
	port uint16
}

func (b *referenceBind) Open(port uint16) ([]conn.ReceiveFunc, uint16, error) {
	receivers, bound, err := b.Bind.Open(port)
	b.port = bound
	return receivers, bound, err
}

type referenceTUN struct {
	events   chan tun.Event
	received chan []byte
}

func (d *referenceTUN) File() *os.File           { return nil }
func (d *referenceTUN) Name() (string, error)    { return "reference", nil }
func (d *referenceTUN) MTU() (int, error)        { return 1280, nil }
func (d *referenceTUN) BatchSize() int           { return 1 }
func (d *referenceTUN) Events() <-chan tun.Event { return d.events }

func (d *referenceTUN) Read([]byte, []tun.ReadPacket) (int, error) {
	<-d.events
	return 0, os.ErrClosed
}

func (d *referenceTUN) Write(packets [][]byte, offset int) (int, error) {
	for _, packet := range packets {
		d.received <- bytes.Clone(packet[offset:])
	}
	return len(packets), nil
}

func (d *referenceTUN) Close() error {
	close(d.events)
	return nil
}
