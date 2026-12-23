package udp

import (
	"cmp"
	"context"
	"net"
	"net/netip"
	"runtime"
	"sync"
	"sync/atomic"

	"github.com/sagernet/sing-wireguard"
	"github.com/sagernet/sing/common/buf"
	"github.com/sagernet/sing/common/bufio"
	E "github.com/sagernet/sing/common/exceptions"
	"github.com/sagernet/sing/common/logger"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

type Device interface {
	MTU() int
	Receive([]wireguard.Datagram)
}

type Options struct {
	Device          Device
	Logger          logger.Logger
	FrontHeadroom   int
	Listener        Listener
	Connected       bool
	OnListenerError func(context.Context, error)
	Lookup          func(context.Context, string) ([]netip.Addr, error)
	OnActivity      func(inbound bool, firstSize int, total int64)
}

type socketMode uint8

const (
	modeListen socketMode = iota
	modeConnected
	modeDetour
)

type Transport struct {
	options     Options
	readOptions N.ReadWaitOptions
	mode        socketMode
	dialer      N.Dialer
	peers       int
	hasReserved atomic.Bool
	current     atomic.Pointer[binding]
	generation  uint64
	readers     sync.WaitGroup
}

type pendingDial struct {
	done        chan struct{}
	destination M.Socksaddr
	socket      *Socket
	err         error
}

type binding struct {
	*Transport
	ctx        context.Context
	cancel     context.CancelFunc
	mode       socketMode
	generation uint64
	sockets    [2]*Socket
	dialing    [2]*pendingDial
	dialAccess sync.Mutex
}

func NewTransport(options Options) *Transport {
	return &Transport{
		options: options,
		readOptions: N.ReadWaitOptions{
			MTU:           max(1500, options.Device.MTU()) + wireguard.HeaderSize + wireguard.Tailroom,
			FrontHeadroom: max(0, options.FrontHeadroom-wireguard.HeaderSize),
		},
	}
}

func NewDetourTransport(options Options, dialer N.Dialer) *Transport {
	t := NewTransport(options)
	t.mode = modeDetour
	t.dialer = dialer
	return t
}

func (t *Transport) Endpoint(address M.Socksaddr, reserved [3]byte) wireguard.Endpoint {
	if reserved != [3]byte{} {
		t.hasReserved.Store(true)
	}
	canConnect := runtime.GOOS == "darwin" || (runtime.GOOS == "linux" || runtime.GOOS == "android") && t.options.Connected
	if canConnect && t.mode != modeDetour {
		t.peers++
		if t.peers == 1 && address.IsIP() {
			t.mode = modeConnected
		} else {
			t.mode = modeListen
		}
	}
	return &endpoint{transport: t, address: address, reserved: reserved}
}

func (t *Transport) Bound() bool {
	return t.current.Load() != nil
}

func (t *Transport) Bind(ctx context.Context, port uint16) (uint16, error) {
	t.Unbind()
	ctx, cancel := context.WithCancel(ctx)
	t.generation++
	b := &binding{Transport: t, ctx: ctx, cancel: cancel, mode: t.mode, generation: t.generation}
	if b.mode == modeConnected && port != 0 {
		b.mode = modeListen
	}
	if b.mode != modeListen {
		t.current.Store(b)
		if b.mode == modeDetour {
			t.options.Logger.Debug("using UDP detour")
		} else {
			t.options.Logger.Debug("using connected UDP transport")
		}
		return 0, nil
	}
	sockets, err := ListenPair(ctx, t.options.Listener, t.options.Logger, port, t.readOptions, false)
	if err != nil {
		cancel()
		return 0, err
	}
	for index, socket := range sockets {
		if socket == nil || socket.native == nil {
			continue
		}
		err = socket.native.enableSticky(index == 1)
		if err != nil {
			cancel()
			for _, socket := range sockets {
				if socket != nil {
					socket.Close()
				}
			}
			return 0, err
		}
	}
	b.sockets = sockets
	t.current.Store(b)
	for index, socket := range b.sockets {
		if socket != nil {
			socket.StartReaders(&t.readers, func(socket *Socket) { b.receive(index, socket) })
		}
	}
	port = cmp.Or(sockets[0].LocalPort(), sockets[1].LocalPort())
	t.options.Logger.Debug("listening on UDP port ", port)
	return port, nil
}

func (t *Transport) Unbind() {
	b := t.current.Swap(nil)
	if b == nil {
		return
	}
	b.cancel()
	b.dialAccess.Lock()
	for _, socket := range b.sockets {
		if socket != nil {
			socket.Close()
		}
	}
	b.dialAccess.Unlock()
}

func (t *Transport) Close() error {
	t.Unbind()
	t.readers.Wait()
	return nil
}

func (b *binding) dial(index int, destination M.Socksaddr) (*Socket, error) {
	for {
		b.dialAccess.Lock()
		if b.ctx.Err() != nil {
			b.dialAccess.Unlock()
			return nil, net.ErrClosed
		}
		if socket := b.sockets[index]; socket != nil {
			if b.mode == modeDetour || socket.remote == destination {
				b.dialAccess.Unlock()
				return socket, nil
			}
		}
		pending := b.dialing[index]
		if pending != nil {
			sameTarget := b.mode == modeDetour || pending.destination == destination
			b.dialAccess.Unlock()
			select {
			case <-pending.done:
				if !sameTarget {
					continue
				}
				if pending.err != nil {
					return nil, pending.err
				}
				if b.ctx.Err() != nil {
					return nil, net.ErrClosed
				}
				return pending.socket, nil
			case <-b.ctx.Done():
				return nil, net.ErrClosed
			}
		}
		pending = &pendingDial{
			done:        make(chan struct{}),
			destination: destination,
		}
		b.dialing[index] = pending
		b.dialAccess.Unlock()

		go b.runDial(index, destination, pending)

		select {
		case <-pending.done:
			if pending.err != nil {
				return nil, pending.err
			}
			if b.ctx.Err() != nil {
				return nil, net.ErrClosed
			}
			return pending.socket, nil
		case <-b.ctx.Done():
			return nil, net.ErrClosed
		}
	}
}

func (b *binding) runDial(index int, destination M.Socksaddr, pending *pendingDial) {
	var (
		socket *Socket
		err    error
	)
	if b.mode == modeConnected {
		listenerControl, lifecycle := listenerControlFor(b.options.Listener)
		disableGSO := isGSODisabled(b.options.Listener)
		socket, err = dialSocket(b.ctx, destination, listenerControl, b.readOptions, disableGSO)
		if err == nil {
			if trackErr := socket.attachLifecycle(lifecycle); trackErr != nil {
				socket.Close()
				socket = nil
				err = trackErr
			}
		}
	} else {
		conn, listenErr := b.dialer.ListenPacket(b.ctx, destination)
		if listenErr != nil {
			err = listenErr
		} else {
			socket = newDetourSocket(conn, b.readOptions, isGSODisabled(b.dialer))
		}
	}

	b.dialAccess.Lock()
	if b.dialing[index] == pending {
		b.dialing[index] = nil
	}
	if err != nil {
		pending.err = err
		b.dialAccess.Unlock()
		close(pending.done)
		return
	}
	if b.ctx.Err() != nil {
		pending.err = net.ErrClosed
		b.dialAccess.Unlock()
		socket.Close()
		close(pending.done)
		return
	}
	if existing := b.sockets[index]; existing != nil {
		if b.mode == modeDetour || existing.remote == destination {
			pending.socket = existing
			b.dialAccess.Unlock()
			socket.Close()
			close(pending.done)
			return
		}
		b.sockets[index] = nil
		existing.Close()
	}
	b.sockets[index] = socket
	b.options.Logger.Trace("opened UDP socket for ", destination)
	b.readers.Go(func() { b.receive(index, socket) })
	pending.socket = socket
	b.dialAccess.Unlock()
	close(pending.done)
}

func (b *binding) discard(index int, socket *Socket) {
	b.dialAccess.Lock()
	defer b.dialAccess.Unlock()
	if b.ctx.Err() == nil && b.sockets[index] == socket {
		b.sockets[index] = nil
		socket.Close()
	}
}

func (b *binding) send(batch *packetBatch, packets []*buf.Buffer, destination M.Socksaddr, local packetInfo) error {
	index := 0
	if destination.IsIPv6() {
		index = 1
	}
	var socket *Socket
	if b.mode == modeListen {
		socket = b.sockets[index]
		if socket == nil {
			buf.ReleaseMulti(packets)
			return E.New("no UDP socket for ", destination)
		}
	} else {
		var err error
		socket, err = b.dial(index, destination)
		if err != nil {
			buf.ReleaseMulti(packets)
			return err
		}
	}
	var firstSize, total int
	if b.options.OnActivity != nil {
		firstSize, total = packets[0].Len(), buf.LenMulti(packets)
	}
	err := batch.write(socket, packets, destination, local)
	if err != nil {
		if b.mode != modeListen {
			b.discard(index, socket)
		}
		return err
	}
	if b.options.OnActivity != nil {
		b.options.OnActivity(false, firstSize, int64(total))
	}
	return nil
}

func (b *binding) receive(index int, socket *Socket) {
	var batch [bufio.DefaultPacketReadBatchSize]wireguard.Datagram
	var remote *source
	replySocket := socket
	if b.mode == modeListen {
		replySocket = b.sockets[index]
	}
	for {
		packets, addresses, locals, err := socket.readPackets()
		if err != nil {
			if b.ctx.Err() != nil || socket.Closed() {
				return
			}
			if b.mode == modeListen {
				b.options.OnListenerError(b.ctx, err)
			} else {
				if !E.IsClosedOrCanceled(err) {
					b.options.Logger.Debug(E.Cause(err, "receive WireGuard packets"))
				}
				b.discard(index, socket)
			}
			return
		}
		hasReserved := b.hasReserved.Load()
		for i, packet := range packets {
			address := addresses[i].Unwrap()
			var local packetInfo
			if locals != nil {
				local = locals[i]
			}
			var reserved [3]byte
			if hasReserved && packet.Len() >= 4 {
				reserved = [3]byte(packet.Bytes()[1:4])
				clear(packet.Bytes()[1:4])
			}
			if remote == nil || remote.address != address || remote.local != local || remote.reserved != reserved {
				remote = &source{binding: b, socket: replySocket, address: address, local: local, reserved: reserved}
			}
			batch[i] = wireguard.Datagram{Source: remote, Buffer: packet}
		}
		if b.options.OnActivity != nil {
			b.options.OnActivity(true, packets[0].Len(), int64(buf.LenMulti(packets)))
		}
		b.options.Device.Receive(batch[:len(packets)])
		clear(batch[:len(packets)])
	}
}
