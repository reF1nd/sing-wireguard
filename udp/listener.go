package udp

import (
	"context"
	"net/netip"

	"github.com/sagernet/sing/common/control"
	E "github.com/sagernet/sing/common/exceptions"
	"github.com/sagernet/sing/common/logger"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

type Listener interface {
	OpenUDP(ctx context.Context, network string, open func(bindAddress netip.Addr, control control.Func) error) (selected *control.Interface, err error)
	// WatchUDPEgress serializes additions and removals. Stopping the watch
	// removes all remaining members before returning.
	WatchUDPEgress(network string, logger logger.Logger, add func(interfaceIndex int, prefix netip.Prefix, control control.Func) (remove func(), err error)) (stop func())
}

// SocketLifecycleListener is an optional extension of Listener for exact socket
// lifecycle tracking. When implemented, OnUDPSocketCreated is invoked right
// after each managed UDP socket is created, and the returned cleanup runs
// before the socket is closed. If OnUDPSocketCreated returns a non-nil error,
// the callback must roll back any partial registration itself before returning.
type SocketLifecycleListener interface {
	OnUDPSocketCreated(conn any) (cleanup func(), err error)
}

func lifecycleListenerFor(listener Listener) SocketLifecycleListener {
	if listener == nil {
		return nil
	}
	lifecycle, _ := listener.(SocketLifecycleListener)
	return lifecycle
}

type systemListener struct{}

func (systemListener) OpenUDP(_ context.Context, _ string, open func(bindAddress netip.Addr, control control.Func) error) (*control.Interface, error) {
	return nil, open(netip.Addr{}, nil)
}

func (systemListener) WatchUDPEgress(string, logger.Logger, func(int, netip.Prefix, control.Func) (func(), error)) func() {
	return nil
}

func ListenPair(ctx context.Context, listener Listener, detour N.Dialer, logger logger.Logger, configured uint16, previous uint16, options N.ReadWaitOptions, onSelectionChange func(context.Context)) ([2]*Socket, error) {
	if detour != nil {
		return listenDetour(ctx, detour, options)
	}
	if listener == nil {
		listener = systemListener{}
	}
	if configured == 0 && previous != 0 {
		sockets, errs, fatalErr := listenPair(ctx, listener, previous, options, onSelectionChange)
		if fatalErr != nil {
			return [2]*Socket{}, fatalErr
		}
		if !isPortUnavailable(errs[0]) && !isPortUnavailable(errs[1]) {
			return acceptPair(ctx, listener, logger, sockets, errs, options)
		}
		closePair(sockets)
		logger.Debug(E.Cause(E.Errors(errs[0], errs[1]), "reuse UDP port ", previous))
	}
	sockets, errs, fatalErr := listenPair(ctx, listener, configured, options, onSelectionChange)
	if fatalErr != nil {
		return [2]*Socket{}, fatalErr
	}
	return acceptPair(ctx, listener, logger, sockets, errs, options)
}

func listenDetour(ctx context.Context, detour N.Dialer, options N.ReadWaitOptions) ([2]*Socket, error) {
	disableGSO := isGSODisabled(detour)
	var sockets [2]*Socket
	for index, address := range unspecified {
		conn, err := detour.ListenPacket(ctx, M.SocksaddrFrom(address, 0))
		if err != nil {
			closePair(sockets)
			return [2]*Socket{}, err
		}
		sockets[index] = newDetourSocket(conn, options, disableGSO)
	}
	return sockets, nil
}
