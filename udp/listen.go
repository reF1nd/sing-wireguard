package udp

import (
	"context"
	"net"
	"net/netip"
	"slices"
	"sync"
	"syscall"

	"github.com/sagernet/sing/common/control"
	E "github.com/sagernet/sing/common/exceptions"
	"github.com/sagernet/sing/common/logger"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

type Listener interface {
	UDPListenerControl() control.Func
	// WatchUDPEgress serializes additions and removals. Stopping the watch
	// removes all remaining members before returning.
	WatchUDPEgress(network string, logger logger.Logger, add func(prefix netip.Prefix, control control.Func) (remove func(), err error)) (stop func())
}

// SocketLifecycleListener is an optional extension of Listener for exact socket
// lifecycle tracking. When implemented, UDPListenerBaseControl is used for the
// pre-bind control callback, OnUDPSocketCreated is invoked right after each
// socket is created, and the returned cleanup runs before the socket is closed.
// If OnUDPSocketCreated returns a non-nil error, the callback must roll back
// any partial registration itself before returning.
type SocketLifecycleListener interface {
	UDPListenerBaseControl() control.Func
	OnUDPSocketCreated(conn any) (cleanup func(), err error)
}

func listenerControlFor(listener Listener) (control.Func, SocketLifecycleListener) {
	if listener == nil {
		return nil, nil
	}
	if lifecycle, ok := listener.(SocketLifecycleListener); ok {
		return lifecycle.UDPListenerBaseControl(), lifecycle
	}
	return listener.UDPListenerControl(), nil
}

func ListenPair(ctx context.Context, listener Listener, logger logger.Logger, port uint16, options N.ReadWaitOptions, allowPartial bool) ([2]*Socket, error) {
	var pair [2]*Socket
	listenerControl, lifecycle := listenerControlFor(listener)
	disableGSO := isGSODisabled(listener)
	for attempt := 0; ; attempt++ {
		sharedPort := port
		socket4, err4 := listenSocket(ctx, "udp4", netip.AddrPortFrom(netip.IPv4Unspecified(), port), listenerControl, options, disableGSO)
		if err4 == nil {
			if trackErr := socket4.attachLifecycle(lifecycle); trackErr != nil {
				socket4.Close()
				return pair, E.Cause(trackErr, "track UDP4 socket")
			}
			sharedPort = socket4.LocalPort()
		} else if !allowPartial && !E.IsMulti(err4, syscall.EAFNOSUPPORT) {
			return pair, E.Cause(err4, "listen UDP4")
		}
		socket6, err6 := listenSocket(ctx, "udp6", netip.AddrPortFrom(netip.IPv6Unspecified(), sharedPort), listenerControl, options, disableGSO)
		if err6 == nil {
			if trackErr := socket6.attachLifecycle(lifecycle); trackErr != nil {
				socket6.Close()
				if socket4 != nil {
					socket4.Close()
				}
				return pair, E.Cause(trackErr, "track UDP6 socket")
			}
		} else {
			if err4 != nil {
				return pair, E.Errors(E.Cause(err4, "listen UDP4"), E.Cause(err6, "listen UDP6"))
			}
			if port == 0 && attempt < 100 && E.IsMulti(err6, syscall.EADDRINUSE) {
				socket4.Close()
				continue
			}
			if !allowPartial && !E.IsMulti(err6, syscall.EAFNOSUPPORT) {
				socket4.Close()
				return pair, E.Cause(err6, "listen UDP6")
			}
		}
		pair = [2]*Socket{socket4, socket6}
		if listener != nil {
			if socket4 != nil {
				socket4.watchEgress(ctx, listener, logger, "udp4", options, disableGSO)
			}
			if socket6 != nil {
				socket6.watchEgress(ctx, listener, logger, "udp6", options, disableGSO)
			}
		}
		return pair, nil
	}
}

func listenStdSocket(ctx context.Context, network string, address netip.AddrPort, listenerControl control.Func, options N.ReadWaitOptions, disableGSO bool) (*Socket, error) {
	listener := net.ListenConfig{Control: listenerControl}
	conn, err := listener.ListenPacket(ctx, network, address.String())
	if err != nil {
		return nil, err
	}
	return newSocket(conn, options, disableGSO), nil
}

func dialStdSocket(ctx context.Context, destination M.Socksaddr, listenerControl control.Func, options N.ReadWaitOptions, disableGSO bool) (*Socket, error) {
	dialer := net.Dialer{Control: listenerControl}
	conn, err := dialer.DialContext(ctx, N.NetworkUDP, destination.String())
	if err != nil {
		return nil, err
	}
	return newConnectedSocket(conn, destination, options, disableGSO), nil
}

func (s *Socket) watchEgress(ctx context.Context, listener Listener, logger logger.Logger, network string, options N.ReadWaitOptions, disableGSO bool) {
	_, lifecycle := listenerControlFor(listener)
	s.stop = listener.WatchUDPEgress(network, logger, func(prefix netip.Prefix, memberControl control.Func) (remove func(), err error) {
		member, err := listenSocket(ctx, network, netip.AddrPortFrom(prefix.Addr(), s.localPort), memberControl, options, disableGSO)
		if err != nil {
			return nil, err
		}
		if trackErr := member.attachLifecycle(lifecycle); trackErr != nil {
			member.Close()
			return nil, trackErr
		}
		member.prefix = prefix.Masked()
		s.addMember(member)
		return func() {
			s.removeMember(member)
			member.Close()
		}, nil
	})
}

// StartReaders runs read once per socket, including members added later.
// Close stops new readers and wakes pending reads before the caller waits.
func (s *Socket) StartReaders(wait *sync.WaitGroup, read func(*Socket)) {
	s.access.Lock()
	defer s.access.Unlock()
	if s.closed.Load() {
		return
	}
	s.start = func(socket *Socket) {
		wait.Go(func() { read(socket) })
	}
	s.start(s)
	if members := s.members.Load(); members != nil {
		for _, member := range *members {
			s.start(member)
		}
	}
}

func (s *Socket) addMember(member *Socket) {
	s.access.Lock()
	defer s.access.Unlock()
	var members []*Socket
	if current := s.members.Load(); current != nil {
		members = slices.Clone(*current)
	}
	index, _ := slices.BinarySearchFunc(members, member.prefix.Bits(), func(socket *Socket, bits int) int {
		return bits - socket.prefix.Bits()
	})
	members = slices.Insert(members, index, member)
	s.members.Store(&members)
	if s.start != nil {
		s.start(member)
	}
}

func (s *Socket) removeMember(member *Socket) {
	s.access.Lock()
	defer s.access.Unlock()
	members := *s.members.Load()
	if len(members) == 1 {
		s.members.Store(nil)
		return
	}
	index := slices.Index(members, member)
	members = slices.Delete(slices.Clone(members), index, index+1)
	s.members.Store(&members)
}

func (s *Socket) lookup(destination netip.Addr) *Socket {
	if members := s.members.Load(); members != nil {
		address := destination.Unmap()
		for _, member := range *members {
			if member.prefix.Contains(address) {
				return member
			}
		}
	}
	return s
}
