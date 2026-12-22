package rio

import (
	"errors"
	"net"
	"net/netip"
	"strconv"
	"sync"
	"sync/atomic"
	"syscall"
	"unsafe"

	"github.com/sagernet/sing/common/buf"
	"github.com/sagernet/sing/common/bufio"
	"github.com/sagernet/sing/common/control"
	E "github.com/sagernet/sing/common/exceptions"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"

	"golang.org/x/sys/windows"
)

type conn struct {
	fn            functions
	socket        windows.Handle
	addr          *net.UDPAddr
	stride        int
	closed        atomic.Bool
	fault         atomic.Pointer[error]
	rq            uintptr
	requestAccess sync.Mutex
	signalAccess  sync.Mutex
	rx, tx        queue

	options  N.ReadWaitOptions
	received []result
	packets  []*buf.Buffer
	sources  []M.Socksaddr

	free []int
	sent []result
}

type rawConn windows.Handle

func (r rawConn) Control(f func(uintptr)) error {
	f(uintptr(r))
	return nil
}

func (rawConn) Read(func(uintptr) bool) error {
	return errors.ErrUnsupported
}

func (rawConn) Write(func(uintptr) bool) error {
	return errors.ErrUnsupported
}

var (
	ErrUnavailable = E.New("registered I/O unavailable")
	disabled       atomic.Bool
)

func ListenPacket(network string, address netip.AddrPort, packetSize int, configure control.Func) (net.PacketConn, error) {
	if disabled.Load() {
		return nil, ErrUnavailable
	}
	family := int32(windows.AF_INET)
	if network == "udp6" {
		family = windows.AF_INET6
	}
	socket, err := windows.WSASocket(family, windows.SOCK_DGRAM, windows.IPPROTO_UDP, nil, 0, windows.WSA_FLAG_REGISTERED_IO|windows.WSA_FLAG_NO_HANDLE_INHERIT)
	if err != nil {
		return nil, ErrUnavailable
	}
	if packetSize <= 0 {
		packetSize = buf.UDPBufferSize
	}
	c := &conn{socket: socket, stride: (min(packetSize, 65535) + addressSize + 7) &^ 7}
	err = c.open(network, address, configure)
	if err != nil {
		c.Close()
		return nil, err
	}
	return c, nil
}

func (c *conn) open(network string, address netip.AddrPort, configure control.Func) error {
	if err := c.fn.load(c.socket); err != nil {
		return ErrUnavailable
	}
	if network == "udp6" {
		if err := windows.SetsockoptInt(c.socket, windows.IPPROTO_IPV6, windows.IPV6_V6ONLY, 1); err != nil {
			return ErrUnavailable
		}
	} else if err := windows.SetsockoptInt(c.socket, windows.SOL_SOCKET, windows.SO_BROADCAST, 1); err != nil {
		return ErrUnavailable
	}
	capacity := min(1024, (2<<20)/c.stride)
	if err := c.rx.open(&c.fn, c.stride, capacity); err != nil {
		return ErrUnavailable
	}
	if err := c.tx.open(&c.fn, c.stride, capacity); err != nil {
		return ErrUnavailable
	}
	rq, _, _ := syscall.SyscallN(c.fn.createRequestQueue, uintptr(c.socket), uintptr(capacity), 1, uintptr(capacity), 1, c.rx.cq, c.tx.cq, 0)
	if rq == 0 {
		return ErrUnavailable
	}
	c.rq = rq
	if configure != nil {
		err := configure(network, address.String(), rawConn(c.socket))
		if err != nil {
			return err
		}
	}
	sa := M.AddrPortToSockaddr(address)
	if zone := address.Addr().Zone(); zone != "" {
		id, err := scopeID(zone)
		if err != nil {
			return err
		}
		sa.(*windows.SockaddrInet6).ZoneId = id
	}
	if err := windows.Bind(c.socket, sa); err != nil {
		return err
	}
	local, err := windows.Getsockname(c.socket)
	if err != nil {
		return err
	}
	c.addr = net.UDPAddrFromAddrPort(M.AddrPortFromSockaddr(local))
	c.addr.Zone = address.Addr().Zone()
	c.free = make([]int, capacity)
	c.sent = make([]result, capacity)
	for i := range c.free {
		c.free[i] = i
		err = c.post(c.fn.receiveEx, &c.rx, i, c.stride-addressSize, i < capacity-1)
		if err != nil {
			return ErrUnavailable
		}
	}
	return nil
}

func scopeID(zone string) (uint32, error) {
	id, err := strconv.ParseUint(zone, 10, 32)
	if err == nil {
		return uint32(id), nil
	}
	i, err := net.InterfaceByName(zone)
	if err != nil {
		return 0, err
	}
	return uint32(i.Index), nil
}

func (c *conn) LocalAddr() net.Addr {
	return c.addr
}

// A broken provider must not be selected again on rebind. Wake the reader
// even on write failures, since the read loop is responsible for rebinding.
func (c *conn) fail(err error) error {
	if c.fault.CompareAndSwap(nil, &err) {
		disabled.Store(true)
		windows.SetEvent(c.rx.interrupt)
		windows.SetEvent(c.tx.interrupt)
	}
	return err
}

func (c *conn) requestError(op string, err error) error {
	switch err {
	case windows.WSAEOPNOTSUPP, windows.WSAENOTSOCK, windows.WSAEFAULT, windows.ERROR_INVALID_HANDLE:
		return c.fail(E.Cause(err, op))
	}
	return err
}

func (c *conn) status() error {
	if c.closed.Load() {
		return net.ErrClosed
	}
	if err := c.fault.Load(); err != nil {
		return *err
	}
	return nil
}

func (c *conn) Close() error {
	c.signalAccess.Lock()
	if c.closed.Swap(true) {
		c.signalAccess.Unlock()
		return net.ErrClosed
	}
	if c.rx.interrupt != 0 {
		windows.SetEvent(c.rx.interrupt)
	}
	if c.tx.interrupt != 0 {
		windows.SetEvent(c.tx.interrupt)
	}
	c.signalAccess.Unlock()
	c.rx.Lock()
	defer c.rx.Unlock()
	c.tx.Lock()
	defer c.tx.Unlock()
	err := windows.Closesocket(c.socket)
	c.rx.close(&c.fn, c.sent)
	c.tx.close(&c.fn, c.sent)
	return err
}

func (c *conn) InitializeReadWaiter(options N.ReadWaitOptions) bool {
	c.options = options
	n := options.BatchSize
	if n <= 0 {
		n = bufio.DefaultPacketReadBatchSize
	}
	c.received = make([]result, n)
	c.packets = make([]*buf.Buffer, n)
	c.sources = make([]M.Socksaddr, n)
	return false
}

func (c *conn) WaitReadPackets() ([]*buf.Buffer, []M.Socksaddr, error) {
	c.rx.Lock()
	defer c.rx.Unlock()
	n := 0
	err := c.read(c.received, func(data []byte, address M.Socksaddr) {
		packet := c.options.NewBufferSize(len(data))
		packet.Write(data)
		c.options.PostReturn(packet)
		c.packets[n] = packet
		c.sources[n] = address
		n++
	})
	if err != nil {
		buf.ReleaseMulti(c.packets[:n])
		return nil, nil, err
	}
	return c.packets[:n], c.sources[:n], nil
}

func (c *conn) ReadPacket(buffer *buf.Buffer) (M.Socksaddr, error) {
	c.rx.Lock()
	defer c.rx.Unlock()
	var source M.Socksaddr
	var short bool
	err := c.read(make([]result, 1), func(data []byte, address M.Socksaddr) {
		source = address
		short = len(data) > buffer.FreeLen()
		buffer.Write(data)
	})
	if err == nil && short {
		err = windows.WSAEMSGSIZE
	}
	return source, err
}

func (c *conn) ReadFrom(p []byte) (int, net.Addr, error) {
	buffer := buf.With(p)
	source, err := c.ReadPacket(buffer)
	if err != nil && err != windows.WSAEMSGSIZE {
		return 0, nil, err
	}
	return buffer.Len(), source.UDPAddr(), err
}

func (c *conn) read(results []result, consume func([]byte, M.Socksaddr)) error {
	for {
		completed, err := c.completions(&c.rx, results)
		if err != nil {
			return err
		}
		var received bool
		for _, r := range completed {
			if r.slot >= uint64(len(c.sent)) {
				return c.fail(errCorrupt)
			}
			// RIO sockets may reject SIO_UDP_NETRESET.
			switch windows.Errno(r.status) {
			case windows.WSAEMSGSIZE, windows.WSAECONNRESET, windows.WSAENETRESET:
				continue
			case 0:
			default:
				return c.requestError("RIOReceiveEx", windows.Errno(r.status))
			}
			if r.bytes > uint32(c.stride-addressSize) {
				return c.fail(errCorrupt)
			}
			start := int(r.slot) * c.stride
			raw := (*windows.RawSockaddr)(unsafe.Pointer(&c.rx.data[start]))
			source := M.AddrPortFromRawSockaddr(raw)
			if raw.Family == windows.AF_INET6 {
				scope := (*windows.RawSockaddrInet6)(unsafe.Pointer(raw)).Scope_id
				if scope != 0 {
					source = netip.AddrPortFrom(source.Addr().WithZone(strconv.FormatUint(uint64(scope), 10)), source.Port())
				}
			}
			start += addressSize
			consume(c.rx.data[start:start+int(r.bytes)], M.SocksaddrFromNetIP(source))
			received = true
		}
		c.requestAccess.Lock()
		for i, r := range completed {
			err = c.post(c.fn.receiveEx, &c.rx, int(r.slot), c.stride-addressSize, i < len(completed)-1)
			if err != nil {
				break
			}
		}
		c.requestAccess.Unlock()
		if err != nil {
			return c.requestError("RIOReceiveEx", err)
		}
		if received {
			return nil
		}
	}
}

func (c *conn) WriteTo(p []byte, destination net.Addr) (int, error) {
	err := c.WritePacket(buf.As(p), M.SocksaddrFromNet(destination))
	if err != nil {
		return 0, err
	}
	return len(p), nil
}

func (c *conn) WritePacket(buffer *buf.Buffer, destination M.Socksaddr) error {
	return c.WritePacketBatch([]*buf.Buffer{buffer}, []M.Socksaddr{destination})
}

func (c *conn) WritePacketBatch(packets []*buf.Buffer, destinations []M.Socksaddr) error {
	defer buf.ReleaseMulti(packets)
	c.tx.Lock()
	defer c.tx.Unlock()
	for len(packets) > 0 {
		if err := c.status(); err != nil {
			return err
		}
		if _, err := c.tx.timeout(); err != nil {
			return err
		}
		if len(c.free) == 0 {
			completed, err := c.completions(&c.tx, c.sent)
			if err != nil {
				return err
			}
			for _, r := range completed {
				if r.slot >= uint64(len(c.sent)) {
					return c.fail(errCorrupt)
				}
				c.free = append(c.free, int(r.slot))
				switch windows.Errno(r.status) {
				case 0, windows.WSAECONNRESET, windows.WSAENETRESET:
				default:
					err = c.requestError("RIOSendEx", windows.Errno(r.status))
				}
			}
			if err != nil {
				return err
			}
		}
		n := min(len(packets), len(c.free))
		err := c.send(packets[:n], destinations[:n])
		if err != nil {
			return err
		}
		packets, destinations = packets[n:], destinations[n:]
	}
	return nil
}

func (c *conn) send(packets []*buf.Buffer, destinations []M.Socksaddr) error {
	c.requestAccess.Lock()
	defer c.requestAccess.Unlock()
	var address []byte
	for i, packet := range packets {
		var err error
		if packet.Len() > c.stride-addressSize {
			err = windows.WSAEMSGSIZE
		} else {
			slot := c.free[len(c.free)-1]
			start := slot * c.stride
			if i == 0 || destinations[i] != destinations[i-1] {
				address, err = rawAddress(destinations[i].AddrPort())
			}
			if err == nil {
				copy(c.tx.data[start:], address)
				copy(c.tx.data[start+addressSize:], packet.Bytes())
				err = c.post(c.fn.sendEx, &c.tx, slot, packet.Len(), i < len(packets)-1)
			}
		}
		if err != nil {
			if i != 0 {
				ok, _, commitErr := syscall.SyscallN(c.fn.sendEx, c.rq, 0, 0, 0, 0, 0, 0, msgCommitOnly, 0)
				if ok == 0 {
					return c.fail(E.Cause(commitErr, "RIOSendEx commit"))
				}
			}
			return c.requestError("RIOSendEx", err)
		}
		c.free = c.free[:len(c.free)-1]
	}
	return nil
}

func rawAddress(address netip.AddrPort) ([]byte, error) {
	if !address.IsValid() {
		return nil, windows.WSAEDESTADDRREQ
	}
	addr, size := M.AddrPortToRawSockaddr(address, false)
	if zone := address.Addr().Zone(); zone != "" {
		id, err := scopeID(zone)
		if err != nil {
			return nil, err
		}
		(*windows.RawSockaddrInet6)(addr).Scope_id = id
	}
	return unsafe.Slice((*byte)(addr), size), nil
}
