package udp

import (
	"context"
	"net"
	"net/netip"
	"slices"
	"sync"
	"time"

	"github.com/sagernet/sing/common/control"
	E "github.com/sagernet/sing/common/exceptions"
	"github.com/sagernet/sing/common/logger"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

var (
	families    = [2]string{"udp4", "udp6"}
	unspecified = [2]netip.Addr{netip.IPv4Unspecified(), netip.IPv6Unspecified()}
)

func listenPair(ctx context.Context, listener Listener, port uint16, options N.ReadWaitOptions, onSelectionChange func(context.Context)) (sockets [2]*Socket, errs [2]error, fatalErr error) {
	lifecycle := lifecycleListenerFor(listener)
	disableGSO := isGSODisabled(listener)
	for attempt := 0; ; attempt++ {
		sockets = [2]*Socket{}
		sharedPort := port
		for index, family := range families {
			var selected *control.Interface
			selected, errs[index] = listener.OpenUDP(ctx, family, func(bindAddress netip.Addr, listenerControl control.Func) error {
				if !bindAddress.IsValid() {
					bindAddress = unspecified[index]
				}
				var err error
				sockets[index], err = listenSocket(ctx, family, netip.AddrPortFrom(bindAddress, sharedPort), listenerControl, options, disableGSO)
				return err
			})
			if errs[index] == nil {
				if trackErr := sockets[index].attachLifecycle(lifecycle); trackErr != nil {
					closePair(sockets)
					return [2]*Socket{}, [2]error{}, E.Cause(trackErr, "track ", family, " socket")
				}
				sharedPort = sockets[index].LocalPort()
				if selected != nil {
					sockets[index].selection = &selection{ctx: ctx, listener: listener, selected: *selected, onChange: onSelectionChange, checked: time.Now()}
				}
			} else {
				errs[index] = E.Cause(errs[index], "listen ", family)
			}
		}
		if port != 0 || attempt == 100 || sockets[0] == nil || !isPortUnavailable(errs[1]) {
			return
		}
		sockets[0].Close()
	}
}

func isPortUnavailable(err error) bool {
	return E.IsMulti(err, errPortInUse, errPortForbidden)
}

func acceptPair(ctx context.Context, listener Listener, logger logger.Logger, sockets [2]*Socket, errs [2]error, options N.ReadWaitOptions) ([2]*Socket, error) {
	if errs[0] != nil && errs[1] != nil {
		return [2]*Socket{}, E.Errors(errs[0], errs[1])
	}
	for index, socket := range sockets {
		if socket != nil {
			socket.watchEgress(ctx, listener, logger, families[index], options)
		} else if !E.IsMulti(errs[index], errFamilyUnsupported) {
			logger.Warn(errs[index])
		}
	}
	return sockets, nil
}

func closePair(sockets [2]*Socket) {
	for _, socket := range sockets {
		if socket != nil {
			socket.Close()
		}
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

func dialConn(ctx context.Context, listener Listener, destination M.Socksaddr) (net.Conn, *control.Interface, error) {
	family := families[0]
	if destination.IsIPv6() {
		family = families[1]
	}
	var conn net.Conn
	selected, err := listener.OpenUDP(ctx, family, func(bindAddress netip.Addr, listenerControl control.Func) error {
		dialer := net.Dialer{Control: listenerControl}
		if bindAddress.IsValid() {
			dialer.LocalAddr = net.UDPAddrFromAddrPort(netip.AddrPortFrom(bindAddress, 0))
		}
		var err error
		conn, err = dialer.DialContext(ctx, N.NetworkUDP, destination.String())
		return err
	})
	return conn, selected, err
}

func dialSocket(ctx context.Context, listener Listener, destination M.Socksaddr, options N.ReadWaitOptions) (*Socket, error) {
	conn, _, err := dialConn(ctx, listener, destination)
	if err != nil {
		return nil, err
	}
	socket := newConnectedSocket(conn, destination, options, isGSODisabled(listener))
	if trackErr := socket.attachLifecycle(lifecycleListenerFor(listener)); trackErr != nil {
		socket.Close()
		return nil, E.Cause(trackErr, "track connected UDP socket")
	}
	return socket, nil
}

func (s *Socket) watchEgress(ctx context.Context, listener Listener, logger logger.Logger, family string, options N.ReadWaitOptions) {
	lifecycle := lifecycleListenerFor(listener)
	disableGSO := isGSODisabled(listener)
	s.stop = listener.WatchUDPEgress(family, logger, func(interfaceIndex int, prefix netip.Prefix, memberControl control.Func) (remove func(), err error) {
		member, err := listenSocket(ctx, family, netip.AddrPortFrom(prefix.Addr(), s.LocalPort()), memberControl, options, disableGSO)
		if err != nil {
			return nil, err
		}
		if trackErr := member.attachLifecycle(lifecycle); trackErr != nil {
			member.Close()
			return nil, trackErr
		}
		member.interfaceIndex = interfaceIndex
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
