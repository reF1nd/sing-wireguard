package udp

import (
	"net"
	"net/netip"
	"slices"
	"sync"
	"sync/atomic"

	"github.com/sagernet/sing/common/buf"
	"github.com/sagernet/sing/common/bufio"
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
	localPort       uint16
	batch           packetBatch

	remote          M.Socksaddr
	connectedWriter N.ConnectedPacketBatchWriter
	frontHeadroom   int
	rearHeadroom    int

	native  batchConn
	raw     any
	onClose func()
	prefix  netip.Prefix
	members atomic.Pointer[[]*Socket]
	access  sync.Mutex
	start   func(*Socket)
	stop    func()
	closed  atomic.Bool
}

func newConnectedSocket(conn net.Conn, destination M.Socksaddr, options N.ReadWaitOptions) *Socket {
	socket := &Socket{conn: bufio.NewUnbindPacketConn(conn), remote: destination, raw: conn}
	socket.initialize(conn, options)
	return socket
}

func NewDetourSocket(conn net.PacketConn, options N.ReadWaitOptions) *Socket {
	socket := newSocket(conn, options)
	socket.localPort = 0
	socket.frontHeadroom = N.CalculateFrontHeadroom(socket.conn)
	socket.rearHeadroom = N.CalculateRearHeadroom(socket.conn)
	return socket
}

func newSocket(conn net.PacketConn, options N.ReadWaitOptions) *Socket {
	socket := &Socket{
		conn:      bufio.NewPacketConn(conn),
		localPort: M.AddrPortFromNet(conn.LocalAddr()).Port(),
		raw:       conn,
	}
	socket.initialize(conn, options)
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

func (s *Socket) initialize(conn any, options N.ReadWaitOptions) {
	options.ReadOverhead = N.CalculateReaderOverhead(s.conn)
	options.BatchSize = bufio.DefaultPacketReadBatchSize
	s.readOptions = options
	if raw, ok := conn.(*net.UDPConn); ok {
		s.native = newBatchConn(raw, s.remote, options)
		if s.native != nil {
			return
		}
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
	return s.localPort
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
