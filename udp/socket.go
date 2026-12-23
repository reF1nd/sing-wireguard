package udp

import (
	"io"
	"net"
	"net/netip"
	"runtime"
	"slices"
	"sync"
	"sync/atomic"
	"syscall"

	"github.com/sagernet/sing/common"
	"github.com/sagernet/sing/common/buf"
	"github.com/sagernet/sing/common/bufio"
	"github.com/sagernet/sing/common/control"
	E "github.com/sagernet/sing/common/exceptions"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

type batchConn interface {
	enableSticky(is6 bool) error
	readPackets() ([]*buf.Buffer, []M.Socksaddr, []packetInfo, error)
	writePackets([]*buf.Buffer, M.Socksaddr, packetInfo) error
}

type Socket struct {
	conn            N.PacketConn
	reader          N.PacketBatchReadWaiter
	connectedReader N.ConnectedPacketBatchReadWaiter
	readOptions     N.ReadWaitOptions
	packet          [1]*buf.Buffer
	sources         []M.Socksaddr
	writer          N.PacketBatchWriter
	local           netip.AddrPort
	batch           packetBatch

	remote          M.Socksaddr
	connectedWriter N.ConnectedPacketBatchWriter
	frontHeadroom   int
	rearHeadroom    int

	native         batchConn
	raw            any
	onClose        func()
	prefix         netip.Prefix
	interfaceIndex int
	members        atomic.Pointer[[]*Socket]
	access         sync.Mutex
	start          func(*Socket)
	stop           func()
	closed         atomic.Bool

	selection *selection
}

type gsoControl interface {
	DisableGSO() bool
}

func isGSODisabled(value any) bool {
	for value != nil {
		if policy, loaded := value.(gsoControl); loaded {
			return policy.DisableGSO()
		}
		if writer, loaded := value.(N.WithUpstreamWriter); loaded {
			if upstream := writer.UpstreamWriter(); upstream != nil {
				value = upstream
				continue
			}
		}
		switch upstream := value.(type) {
		case common.WithUpstream:
			value = upstream.Upstream()
		case interface{ NetConn() net.Conn }:
			value = upstream.NetConn()
		default:
			return false
		}
	}
	return false
}

var (
	_ N.PacketBatchWriteCreator          = noGSOPacketConn{}
	_ N.ConnectedPacketBatchWriteCreator = noGSOPacketConn{}
)

type noGSOPacketConn struct {
	N.PacketConn
}

func (c noGSOPacketConn) DisableGSO() bool {
	return true
}

func (c noGSOPacketConn) Upstream() any {
	return c.PacketConn
}

func (c noGSOPacketConn) ReaderReplaceable() bool {
	return true
}

func (c noGSOPacketConn) WriterReplaceable() bool {
	return false
}

type noGSOSyscallPacketWriter struct {
	N.PacketWriter
	rawConn syscall.RawConn
}

func (w noGSOSyscallPacketWriter) DisableGSO() bool {
	return true
}

func (w noGSOSyscallPacketWriter) SyscallConn() (syscall.RawConn, error) {
	return w.rawConn, nil
}

func (w noGSOSyscallPacketWriter) Upstream() any {
	return w.PacketWriter
}

func syscallConnForWrite(writer any) syscall.RawConn {
	if sc, ok := writer.(syscall.Conn); ok {
		if rawConn, err := sc.SyscallConn(); err == nil && rawConn != nil {
			return rawConn
		}
	}
	if ioWriter, ok := writer.(io.Writer); ok {
		_, rawConn := N.SyscallConnForWrite(ioWriter)
		return rawConn
	}
	return nil
}

func nextReplaceableWriter(writer any) (any, bool) {
	u, ok := writer.(N.WriterWithUpstream)
	if !ok || !u.WriterReplaceable() {
		return nil, false
	}
	if wu, ok := writer.(N.WithUpstreamWriter); ok {
		if upstream := wu.UpstreamWriter(); upstream != nil {
			return upstream, true
		}
	}
	if cu, ok := writer.(common.WithUpstream); ok {
		if upstream := cu.Upstream(); upstream != nil {
			return upstream, true
		}
	}
	return nil, false
}

func (c noGSOPacketConn) CreatePacketBatchWriter() (N.PacketBatchWriter, bool) {
	var curr any = c.PacketConn
	for curr != nil {
		if batchCreator, ok := curr.(N.PacketBatchWriteCreator); ok {
			w, created := batchCreator.CreatePacketBatchWriter()
			if created && isGSODisabled(w) {
				return w, true
			}
			return nil, false
		}
		if batchWriter, ok := curr.(N.PacketBatchWriter); ok {
			if isGSODisabled(batchWriter) {
				return batchWriter, true
			}
			return nil, false
		}
		if rawConn := syscallConnForWrite(curr); rawConn != nil {
			pw, ok := curr.(N.PacketWriter)
			if !ok {
				pw = c.PacketConn
			}
			return bufio.CreatePacketBatchWriter(noGSOSyscallPacketWriter{
				PacketWriter: pw,
				rawConn:      rawConn,
			})
		}
		next, ok := nextReplaceableWriter(curr)
		if !ok {
			return nil, false
		}
		curr = next
	}
	return nil, false
}

func (c noGSOPacketConn) CreateConnectedPacketBatchWriter() (N.ConnectedPacketBatchWriter, bool) {
	var curr any = c.PacketConn
	for curr != nil {
		if batchCreator, ok := curr.(N.ConnectedPacketBatchWriteCreator); ok {
			w, created := batchCreator.CreateConnectedPacketBatchWriter()
			if created && isGSODisabled(w) {
				return w, true
			}
			if unbind, ok := curr.(*bufio.UnbindPacketConn); ok {
				if rawConn := syscallConnForWrite(unbind.ExtendedConn); rawConn != nil {
					return bufio.CreateConnectedPacketBatchWriter(noGSOSyscallPacketWriter{
						PacketWriter: c.PacketConn,
						rawConn:      rawConn,
					})
				}
			}
			return nil, false
		}
		if batchWriter, ok := curr.(N.ConnectedPacketBatchWriter); ok {
			if isGSODisabled(batchWriter) {
				return batchWriter, true
			}
			return nil, false
		}
		if rawConn := syscallConnForWrite(curr); rawConn != nil {
			pw, ok := curr.(N.PacketWriter)
			if !ok {
				pw = c.PacketConn
			}
			return bufio.CreateConnectedPacketBatchWriter(noGSOSyscallPacketWriter{
				PacketWriter: pw,
				rawConn:      rawConn,
			})
		}
		next, ok := nextReplaceableWriter(curr)
		if !ok {
			return nil, false
		}
		curr = next
	}
	return nil, false
}

func newConnectedSocket(conn net.Conn, destination M.Socksaddr, options N.ReadWaitOptions, disableGSO bool) *Socket {
	socket := &Socket{conn: bufio.NewUnbindPacketConn(conn), remote: destination, raw: conn}
	socket.initialize(conn, options, disableGSO || isGSODisabled(conn))
	return socket
}

func newDetourSocket(conn net.PacketConn, options N.ReadWaitOptions, disableGSO bool) *Socket {
	socket := newSocket(conn, options, disableGSO || isGSODisabled(conn))
	socket.local = netip.AddrPort{}
	socket.frontHeadroom = N.CalculateFrontHeadroom(socket.conn)
	socket.rearHeadroom = N.CalculateRearHeadroom(socket.conn)
	return socket
}

func newSocket(conn net.PacketConn, options N.ReadWaitOptions, disableGSO bool) *Socket {
	socket := &Socket{
		conn:  bufio.NewPacketConn(conn),
		local: M.AddrPortFromNet(conn.LocalAddr()),
		raw:   conn,
	}
	socket.initialize(conn, options, disableGSO || isGSODisabled(conn))
	return socket
}

func (s *Socket) attachLifecycle(lifecycle SocketLifecycleListener) error {
	if lifecycle == nil {
		return nil
	}
	cleanup, err := lifecycle.OnUDPSocketCreated(s.raw)
	if err != nil {
		return err
	}
	s.onClose = cleanup
	return nil
}

func (s *Socket) initialize(conn any, options N.ReadWaitOptions, disableGSO bool) {
	options.ReadOverhead = N.CalculateReaderOverhead(s.conn)
	options.BatchSize = bufio.DefaultPacketReadBatchSize
	s.readOptions = options
	if raw, ok := conn.(*net.UDPConn); ok {
		s.native = newBatchConn(raw, s.remote, options, disableGSO)
		if s.native != nil {
			return
		}
	}
	if disableGSO && !isGSODisabled(s.conn) && (runtime.GOOS == "linux" || runtime.GOOS == "android") {
		s.conn = noGSOPacketConn{PacketConn: s.conn}
	}
	if s.remote.IsValid() {
		s.connectedWriter = bufio.NewConnectedPacketBatchWriter(s.conn)
		if reader, created := bufio.CreateConnectedPacketBatchReadWaiter(s.conn); created {
			reader.InitializeReadWaiter(options)
			s.connectedReader = reader
		}
	} else {
		s.writer = bufio.NewPacketBatchWriter(s.conn)
		if reader, created := bufio.CreatePacketBatchReadWaiter(s.conn); created {
			reader.InitializeReadWaiter(options)
			s.reader = reader
		}
	}
}

func (s *Socket) ReadPackets() ([]*buf.Buffer, []M.Socksaddr, error) {
	packets, sources, _, err := s.readPackets()
	return packets, sources, err
}

func (s *Socket) readPackets() ([]*buf.Buffer, []M.Socksaddr, []packetInfo, error) {
	if s.native != nil {
		return s.native.readPackets()
	}
	if s.reader != nil {
		packets, sources, err := s.reader.WaitReadPackets()
		return packets, sources, nil, err
	}
	if s.connectedReader != nil {
		packets, source, err := s.connectedReader.WaitReadConnectedPackets()
		if err != nil {
			return nil, nil, nil, err
		}
		s.sources = slices.Grow(s.sources[:0], len(packets))[:len(packets)]
		for i := range s.sources {
			s.sources[i] = source
		}
		return packets, s.sources, nil, nil
	}
	buffer := s.readOptions.NewPacketBuffer()
	source, err := s.conn.ReadPacket(buffer)
	if err != nil {
		buffer.Release()
		return nil, nil, nil, err
	}
	s.readOptions.PostReturn(buffer)
	s.packet[0] = buffer
	s.sources = append(s.sources[:0], source)
	return s.packet[:], s.sources, nil, nil
}

func (s *Socket) LocalPort() uint16 {
	if s == nil {
		return 0
	}
	return s.local.Port()
}

func (s *Socket) Accepts(iif control.Interface, address netip.Addr) bool {
	if s == nil || s.closed.Load() || !s.local.IsValid() {
		return false
	}
	address = address.Unmap().WithZone("")
	if members := s.members.Load(); members != nil {
		for _, member := range *members {
			if member.interfaceIndex == iif.Index && member.local.Addr().Unmap().WithZone("") == address && !member.closed.Load() {
				return true
			}
		}
	}
	if s.selection != nil {
		selected := s.selection.selected
		if selected.Index != iif.Index || selected.Name != iif.Name {
			return false
		}
	}
	bound := s.local.Addr().Unmap().WithZone("")
	return bound == address || bound.IsUnspecified() && bound.Is4() == address.Is4()
}

func (s *Socket) LocalInterfaces(interfaces []control.Interface) []control.Interface {
	var local []control.Interface
	for _, iif := range interfaces {
		var addresses []netip.Prefix
		for _, prefix := range iif.Addresses {
			if s.Accepts(iif, prefix.Addr()) {
				addresses = append(addresses, prefix)
			}
		}
		if len(addresses) > 0 {
			iif.Addresses = addresses
			local = append(local, iif)
		}
	}
	return local
}

func (s *Socket) Closed() bool {
	return s.closed.Load()
}

func (s *Socket) Close() error {
	if s.closed.Swap(true) {
		return nil
	}
	if s.stop != nil {
		s.stop()
	}
	if s.onClose != nil {
		s.onClose()
	}
	return s.conn.Close()
}

type packetBatch struct {
	access       sync.Mutex
	destinations []M.Socksaddr
}

func (s *Socket) WritePackets(packets []*buf.Buffer, destination M.Socksaddr) error {
	if s == nil {
		buf.ReleaseMulti(packets)
		return E.New("no UDP socket for ", destination)
	}
	return s.batch.write(s, packets, destination, packetInfo{})
}

func (b *packetBatch) write(s *Socket, packets []*buf.Buffer, destination M.Socksaddr, local packetInfo) error {
	err := b.send(s, packets, destination, local)
	if err != nil && s.selection != nil {
		s.checkSelection(destination, err)
	}
	return err
}

func (b *packetBatch) send(s *Socket, packets []*buf.Buffer, destination M.Socksaddr, local packetInfo) error {
	if member := s.lookup(destination.Addr); member != s {
		s = member
		local = packetInfo{}
	}
	if s.native != nil {
		return s.native.writePackets(packets, destination, local)
	}
	if s.connectedWriter != nil {
		return s.connectedWriter.WriteConnectedPacketBatch(packets)
	}
	if s.frontHeadroom != 0 || s.rearHeadroom != 0 {
		for i, packet := range packets {
			buffer := buf.NewSize(s.frontHeadroom + packet.Len() + s.rearHeadroom)
			buffer.Resize(s.frontHeadroom, 0)
			buffer.Write(packet.Bytes())
			packet.Release()
			packets[i] = buffer
		}
	}
	b.access.Lock()
	defer b.access.Unlock()
	b.destinations = slices.Grow(b.destinations[:0], len(packets))[:len(packets)]
	for i := range b.destinations {
		b.destinations[i] = destination
	}
	return s.writer.WritePacketBatch(packets, b.destinations)
}
