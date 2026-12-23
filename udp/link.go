package udp

import (
	"context"
	"net"
	"sync"
	"sync/atomic"

	"github.com/sagernet/sing-wireguard"
	E "github.com/sagernet/sing/common/exceptions"
	"github.com/sagernet/sing/common/logger"
	M "github.com/sagernet/sing/common/metadata"
)

type linkState uint32

const (
	linkStopped linkState = iota
	linkPending
	linkRunning
	linkClosed
)

type Link[T any] struct {
	ctx       context.Context
	device    *wireguard.Device[T]
	transport *Transport
	logger    logger.Logger
	port      uint16
	access    sync.Mutex
	state     atomic.Uint32
	closeOnce sync.Once
	closeErr  error
}

func (l *Link[T]) loadState() linkState {
	return linkState(l.state.Load())
}

func (l *Link[T]) setStateLocked(state linkState) {
	l.state.Store(uint32(state))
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
	options.OnSelectionChange = link.rebind
	link.transport = NewTransport(options)
	return link
}

func (l *Link[T]) Endpoint(address M.Socksaddr, reserved [3]byte) wireguard.Endpoint {
	return l.transport.Endpoint(address, reserved)
}

func (l *Link[T]) Start() error {
	l.access.Lock()
	defer l.access.Unlock()
	switch l.loadState() {
	case linkClosed:
		return net.ErrClosed
	case linkRunning:
		return nil
	}
	return l.bindLocked()
}

// Running reports whether the link is bound and the device has been started.
// It performs a lock-free atomic read and never blocks on in-flight binds.
func (l *Link[T]) Running() bool {
	return l.loadState() == linkRunning
}

// Pending reports whether the link is currently binding or waiting for recovery
// after a failed bind or rebind. It performs a lock-free atomic read and is an
// observation only; it does not synchronize with Device.Suspend completion.
func (l *Link[T]) Pending() bool {
	return l.loadState() == linkPending
}

func (l *Link[T]) Suspend() {
	l.access.Lock()
	defer l.access.Unlock()
	previous := l.loadState()
	if previous == linkClosed {
		return
	}
	l.setStateLocked(linkStopped)
	if previous == linkRunning {
		l.transport.Unbind()
		l.device.Suspend()
	}
}

func (l *Link[T]) Rebind() error {
	l.access.Lock()
	defer l.access.Unlock()
	switch l.loadState() {
	case linkStopped, linkClosed:
		return nil
	}
	return l.bindLocked()
}

func (l *Link[T]) bindLocked() error {
	wasRunning := l.loadState() == linkRunning
	l.setStateLocked(linkPending)
	_, err := l.transport.Bind(l.ctx, l.port)
	if err != nil {
		if wasRunning {
			l.device.Suspend()
		}
		return err
	}
	if wasRunning {
		l.device.Refresh()
	} else {
		l.device.Start()
	}
	l.setStateLocked(linkRunning)
	return nil
}

func (l *Link[T]) listenerError(ctx context.Context, err error) {
	l.logger.Error(E.Cause(err, "receive WireGuard packets"))
	go l.rebind(ctx)
}

func (l *Link[T]) rebind(ctx context.Context) {
	l.access.Lock()
	defer l.access.Unlock()
	if l.loadState() != linkRunning || ctx.Err() != nil {
		return
	}
	err := l.bindLocked()
	if err != nil {
		l.logger.Error(E.Cause(err, "rebind WireGuard"))
	}
}

func (l *Link[T]) Close() error {
	l.closeOnce.Do(func() {
		l.access.Lock()
		l.setStateLocked(linkClosed)
		l.access.Unlock()
		l.closeErr = E.Errors(l.transport.Close(), l.device.Close())
	})
	return l.closeErr
}
