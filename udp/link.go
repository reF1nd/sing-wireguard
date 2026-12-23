package udp

import (
	"context"
	"net"
	"sync"

	"github.com/sagernet/sing-wireguard"
	E "github.com/sagernet/sing/common/exceptions"
	"github.com/sagernet/sing/common/logger"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

type Link[T any] struct {
	ctx       context.Context
	device    *wireguard.Device[T]
	transport *Transport
	logger    logger.Logger
	port      uint16
	access    sync.Mutex
	running   bool
	closed    bool
	closeOnce sync.Once
	closeErr  error
}

func NewLink[T any](ctx context.Context, device *wireguard.Device[T], options Options, port uint16) *Link[T] {
	link := &Link[T]{
		ctx:    ctx,
		device: device,
		logger: options.Logger,
		port:   port,
	}
	options.Device = device
	options.OnListenerError = link.listenerError
	link.transport = NewTransport(options)
	return link
}

func NewDetourLink[T any](ctx context.Context, device *wireguard.Device[T], options Options, dialer N.Dialer) *Link[T] {
	link := &Link[T]{
		ctx:    ctx,
		device: device,
		logger: options.Logger,
	}
	options.Device = device
	link.transport = NewDetourTransport(options, dialer)
	return link
}

func (l *Link[T]) Endpoint(address M.Socksaddr, reserved [3]byte) wireguard.Endpoint {
	return l.transport.Endpoint(address, reserved)
}

func (l *Link[T]) Start() error {
	l.access.Lock()
	defer l.access.Unlock()
	if l.closed {
		return net.ErrClosed
	}
	if l.running {
		return nil
	}
	_, err := l.transport.Bind(l.ctx, l.port)
	if err != nil {
		return err
	}
	l.device.Start()
	l.running = true
	return nil
}

func (l *Link[T]) Running() bool {
	l.access.Lock()
	defer l.access.Unlock()
	return l.running
}

func (l *Link[T]) Suspend() {
	l.access.Lock()
	defer l.access.Unlock()
	if !l.running {
		return
	}
	l.running = false
	l.transport.Unbind()
	l.device.Suspend()
}

func (l *Link[T]) Rebind() error {
	l.access.Lock()
	defer l.access.Unlock()
	if !l.running {
		return nil
	}
	return l.rebindLocked()
}

func (l *Link[T]) rebindLocked() error {
	_, err := l.transport.Bind(l.ctx, l.port)
	if err != nil {
		l.running = false
		l.device.Suspend()
		return err
	}
	l.device.Refresh()
	return nil
}

func (l *Link[T]) listenerError(ctx context.Context, err error) {
	l.logger.Error(E.Cause(err, "receive WireGuard packets"))
	go func() {
		l.access.Lock()
		defer l.access.Unlock()
		if !l.running || ctx.Err() != nil {
			return
		}
		err := l.rebindLocked()
		if err != nil {
			l.logger.Error(E.Cause(err, "rebind WireGuard"))
		}
	}()
}

func (l *Link[T]) Close() error {
	l.closeOnce.Do(func() {
		l.access.Lock()
		l.closed = true
		l.running = false
		l.access.Unlock()
		l.closeErr = E.Errors(l.transport.Close(), l.device.Close())
	})
	return l.closeErr
}
