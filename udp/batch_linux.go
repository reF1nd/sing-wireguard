package udp

import (
	"encoding/binary"
	"io"
	"math"
	"net"
	"net/netip"
	"os"
	"runtime"
	"sync"
	"syscall"
	"unsafe"

	"github.com/sagernet/sing/common/buf"
	"github.com/sagernet/sing/common/control"
	E "github.com/sagernet/sing/common/exceptions"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"

	"golang.org/x/sys/unix"
)

const (
	controlSize      = 64
	groBatchSize     = 16
	maxSegments      = 64
	maxSegmentedSize = 65507
)

type packetInfo struct {
	address netip.Addr
	index   uint32
}

type mmsghdr struct {
	header unix.Msghdr
	length uint32
}

type udpBatchConn struct {
	rawConn syscall.RawConn
	remote  M.Socksaddr
	options N.ReadWaitOptions

	readFunc   func(fd uintptr) bool
	readN      int
	readIndex  int
	readOffset int
	gro        bool
	readErr    error
	buffers    []*buf.Buffer
	names      []unix.RawSockaddrAny
	iovecs     []unix.Iovec
	controls   [][controlSize]byte
	messages   []mmsghdr
	packets    []*buf.Buffer
	sources    []M.Socksaddr
	locals     []packetInfo

	writeAccess    sync.Mutex
	writeFunc      func(fd uintptr) bool
	segmentOff     bool
	name           unix.RawSockaddrAny
	nameLen        uint32
	local          packetInfo
	pending        []*buf.Buffer
	writeIovecs    []unix.Iovec
	writeControls  [][controlSize]byte
	writeMessages  []mmsghdr
	writeFirst     []int
	unsent         []mmsghdr
	writeErr       syscall.Errno
	messageTooLong bool
}

func newBatchConn(conn *net.UDPConn, remote M.Socksaddr, options N.ReadWaitOptions, disableGSO bool) batchConn {
	rawConn, err := conn.SyscallConn()
	if err != nil {
		return nil
	}
	c := &udpBatchConn{rawConn: rawConn, remote: remote, options: options, segmentOff: disableGSO}
	err = rawConn.Control(func(fd uintptr) {
		if !disableGSO {
			_, err := unix.GetsockoptInt(int(fd), unix.IPPROTO_UDP, unix.UDP_SEGMENT)
			c.segmentOff = err != nil
		}
		// Kernels before 5.12 can enable UDP_GRO but cannot read it back.
		gro, err := unix.GetsockoptInt(int(fd), unix.IPPROTO_UDP, unix.UDP_GRO)
		c.gro = err == nil && (gro != 0 || unix.SetsockoptInt(int(fd), unix.IPPROTO_UDP, unix.UDP_GRO, 1) == nil)
	})
	if err != nil {
		return nil
	}
	size := options.BatchSize
	if c.gro {
		size = min(size, groBatchSize)
	}
	c.buffers = make([]*buf.Buffer, size)
	c.iovecs = make([]unix.Iovec, size)
	c.controls = make([][controlSize]byte, size)
	c.messages = make([]mmsghdr, size)
	c.packets = make([]*buf.Buffer, options.BatchSize)
	c.sources = make([]M.Socksaddr, options.BatchSize)
	if !remote.IsValid() {
		c.names = make([]unix.RawSockaddrAny, size)
	}
	for i := range c.messages {
		header := &c.messages[i].header
		if c.names != nil {
			header.Name = (*byte)(unsafe.Pointer(&c.names[i]))
		}
		header.Iov = &c.iovecs[i]
		header.SetIovlen(1)
		header.Control = &c.controls[i][0]
	}
	if c.gro {
		c.messages = c.messages[:1]
	}
	c.readFunc = c.read
	c.writeFunc = c.write
	return c
}

func (c *udpBatchConn) enableSticky(is6 bool) error {
	if runtime.GOOS == "android" {
		return nil
	}
	err := control.Raw(c.rawConn, func(fd uintptr) error {
		if is6 {
			return unix.SetsockoptInt(int(fd), unix.IPPROTO_IPV6, unix.IPV6_RECVPKTINFO, 1)
		}
		return unix.SetsockoptInt(int(fd), unix.IPPROTO_IP, unix.IP_PKTINFO, 1)
	})
	if E.IsMulti(err, syscall.ENOPROTOOPT, syscall.EOPNOTSUPP) {
		return nil
	}
	if err != nil {
		return E.Cause(err, "enable packet info")
	}
	c.locals = make([]packetInfo, c.options.BatchSize)
	return nil
}

func (c *udpBatchConn) read(fd uintptr) bool {
	if c.readN == len(c.messages) && len(c.messages) < cap(c.messages) {
		c.messages = c.messages[:min(2*c.readN, cap(c.messages))]
	}
	for i := range c.messages {
		if c.buffers[i] == nil {
			var buffer *buf.Buffer
			if c.gro {
				buffer = buf.NewSize(math.MaxUint16)
			} else {
				buffer = c.options.NewPacketBuffer()
			}
			c.buffers[i] = buffer
			c.iovecs[i] = buffer.Iovec(buffer.FreeLen())
		}
		header := &c.messages[i].header
		if c.names != nil {
			header.Namelen = unix.SizeofSockaddrAny
		}
		header.SetControllen(controlSize)
	}
	for {
		n, errno := mmsg(unix.SYS_RECVMMSG, fd, c.messages)
		switch errno {
		case 0:
			c.readN, c.readErr = n, nil
		case syscall.EINTR:
			continue
		case syscall.EAGAIN:
			return false
		default:
			c.readN, c.readErr = 0, os.NewSyscallError("recvmmsg", errno)
		}
		return true
	}
}

func (c *udpBatchConn) receive() error {
	c.readIndex = 0
	for {
		err := c.rawConn.Read(c.readFunc)
		if err == nil {
			err = c.readErr
		}
		if err == nil && c.readN == 0 {
			err = io.EOF
		}
		if err == nil {
			return nil
		}
		buf.ReleaseMulti(c.buffers)
		clear(c.buffers)
		clear(c.iovecs)
		c.readN = 0
		if !c.gro || !offloadError(err) {
			return err
		}
		if disableErr := control.Raw(c.rawConn, func(fd uintptr) error {
			return unix.SetsockoptInt(int(fd), unix.IPPROTO_UDP, unix.UDP_GRO, 0)
		}); disableErr != nil {
			return err
		}
		c.gro = false
		c.messages = c.messages[:cap(c.messages)]
	}
}

func (c *udpBatchConn) readPackets() ([]*buf.Buffer, []M.Socksaddr, []packetInfo, error) {
	count := 0
	for count == 0 {
		if c.readIndex == c.readN {
			if err := c.receive(); err != nil {
				return nil, nil, nil, err
			}
		}
		for c.readIndex < c.readN && count < len(c.packets) {
			i := c.readIndex
			message := &c.messages[i]
			if message.header.Flags&(unix.MSG_TRUNC|unix.MSG_CTRUNC) != 0 {
				c.readIndex++
				continue
			}
			source := c.remote
			if c.names != nil {
				source = M.SocksaddrFromRawSockaddrAny(&c.names[i])
			}
			local, segmentSize := parseControl(c.controls[i][:message.header.Controllen])
			length := int(message.length)
			if !c.gro || segmentSize == 0 {
				segmentSize = length
			}
			for count < len(c.packets) {
				size := min(segmentSize, length-c.readOffset)
				packet := c.buffers[i]
				if c.gro {
					packet = c.options.NewBufferSize(size)
					copy(packet.Extend(size), c.buffers[i].Range(c.readOffset, c.readOffset+size))
				} else {
					c.buffers[i] = nil
					packet.Truncate(size)
				}
				c.options.PostReturn(packet)
				c.packets[count] = packet
				c.sources[count] = source
				if c.locals != nil {
					c.locals[count] = local
				}
				count++
				c.readOffset += size
				if c.readOffset == length {
					c.readOffset = 0
					c.readIndex++
					break
				}
			}
		}
	}
	locals := c.locals
	if locals != nil {
		locals = locals[:count]
	}
	return c.packets[:count], c.sources[:count], locals, nil
}

func parseControl(control []byte) (local packetInfo, segmentSize int) {
	for len(control) >= unix.SizeofCmsghdr {
		header, data, remaining, err := unix.ParseOneSocketControlMessage(control)
		if err != nil {
			break
		}
		switch {
		case header.Level == unix.IPPROTO_UDP && header.Type == unix.UDP_GRO && len(data) >= 4:
			segmentSize = int(binary.NativeEndian.Uint32(data))
		case header.Level == unix.IPPROTO_IP && header.Type == unix.IP_PKTINFO && len(data) >= unix.SizeofInet4Pktinfo:
			info := (*unix.Inet4Pktinfo)(unsafe.Pointer(&data[0]))
			local = packetInfo{address: netip.AddrFrom4(info.Spec_dst), index: uint32(info.Ifindex)}
		case header.Level == unix.IPPROTO_IPV6 && header.Type == unix.IPV6_PKTINFO && len(data) >= unix.SizeofInet6Pktinfo:
			info := (*unix.Inet6Pktinfo)(unsafe.Pointer(&data[0]))
			local = packetInfo{address: netip.AddrFrom16(info.Addr), index: info.Ifindex}
		}
		control = remaining
	}
	return local, segmentSize
}

func (c *udpBatchConn) writePackets(packets []*buf.Buffer, destination M.Socksaddr, local packetInfo) error {
	c.writeAccess.Lock()
	defer c.writeAccess.Unlock()
	defer buf.ReleaseMulti(packets)
	if c.names != nil {
		c.nameLen = M.AddrPortToRawSockaddrAny(&c.name, destination.AddrPort(), destination.IsIPv6())
	}
	c.local = local
	c.pending = packets
	c.prepare(0, !c.segmentOff)
	c.writeErr, c.messageTooLong = 0, false
	err := c.rawConn.Write(c.writeFunc)
	c.pending = nil
	clear(c.writeIovecs[:len(packets)])
	clear(c.writeMessages)
	if c.writeErr != 0 {
		err = os.NewSyscallError("sendmmsg", c.writeErr)
	} else if err == nil && c.messageTooLong {
		err = os.NewSyscallError("sendmmsg", syscall.EMSGSIZE)
	}
	return err
}

func (c *udpBatchConn) prepare(start int, segment bool) {
	packets := c.pending[start:]
	c.writeIovecs = growSlice(c.writeIovecs, len(packets))
	c.writeControls = growSlice(c.writeControls, len(packets))
	c.writeMessages = c.writeMessages[:0]
	c.writeFirst = c.writeFirst[:0]
	for first := 0; first < len(packets); {
		size := packets[first].Len()
		end := first + 1
		if segment {
			total := size
			for end < len(packets) && end-first < maxSegments {
				next := packets[end].Len()
				if next == 0 || next > size || total+next > maxSegmentedSize {
					break
				}
				total += next
				end++
				if next < size {
					break
				}
			}
		}
		for i := first; i < end; i++ {
			c.writeIovecs[i] = packets[i].Iovec(packets[i].Len())
		}
		var message mmsghdr
		if c.names != nil {
			message.header.Name = (*byte)(unsafe.Pointer(&c.name))
			message.header.Namelen = c.nameLen
		}
		message.header.Iov = &c.writeIovecs[first]
		message.header.SetIovlen(end - first)
		controlData := c.writeControls[len(c.writeMessages)][:0]
		if c.local.address.IsValid() {
			if c.local.address.Is6() {
				var data []byte
				controlData, data = appendControl(controlData, unix.IPPROTO_IPV6, unix.IPV6_PKTINFO, unix.SizeofInet6Pktinfo)
				*(*unix.Inet6Pktinfo)(unsafe.Pointer(&data[0])) = unix.Inet6Pktinfo{Addr: c.local.address.As16(), Ifindex: c.local.index}
			} else {
				var data []byte
				controlData, data = appendControl(controlData, unix.IPPROTO_IP, unix.IP_PKTINFO, unix.SizeofInet4Pktinfo)
				*(*unix.Inet4Pktinfo)(unsafe.Pointer(&data[0])) = unix.Inet4Pktinfo{Ifindex: int32(c.local.index), Spec_dst: c.local.address.As4()}
			}
		}
		if end-first > 1 {
			var data []byte
			controlData, data = appendControl(controlData, unix.IPPROTO_UDP, unix.UDP_SEGMENT, 2)
			binary.NativeEndian.PutUint16(data, uint16(size))
		}
		if len(controlData) > 0 {
			message.header.Control = &controlData[0]
			message.header.SetControllen(len(controlData))
		}
		c.writeMessages = append(c.writeMessages, message)
		c.writeFirst = append(c.writeFirst, start+first)
		first = end
	}
	c.unsent = c.writeMessages
}

func appendControl(controlData []byte, level int32, controlType int32, size int) ([]byte, []byte) {
	offset := len(controlData)
	controlData = controlData[:offset+unix.CmsgSpace(size)]
	clear(controlData[offset:])
	header := (*unix.Cmsghdr)(unsafe.Pointer(&controlData[offset]))
	header.Level = level
	header.Type = controlType
	header.SetLen(unix.CmsgLen(size))
	return controlData, controlData[offset+unix.CmsgLen(0) : offset+unix.CmsgLen(size)]
}

func (c *udpBatchConn) write(fd uintptr) bool {
	for len(c.unsent) > 0 {
		n, errno := mmsg(unix.SYS_SENDMMSG, fd, c.unsent)
		switch errno {
		case 0:
			if n == 0 {
				c.writeErr = syscall.EIO
				return true
			}
			c.unsent = c.unsent[n:]
			continue
		case syscall.EINTR:
			continue
		case syscall.EAGAIN:
			return false
		}
		index := len(c.writeMessages) - len(c.unsent)
		first := c.writeFirst[index]
		segmented := c.unsent[0].header.Iovlen > 1
		switch {
		case errno == syscall.EMSGSIZE && segmented:
			c.prepare(first, false)
		case errno == syscall.EMSGSIZE:
			c.messageTooLong = true
			c.unsent = c.unsent[1:]
		case segmented && offloadError(errno):
			c.segmentOff = true
			c.prepare(first, false)
		case c.local.address.IsValid():
			c.local = packetInfo{}
			c.prepare(first, !c.segmentOff)
		default:
			c.writeErr = errno
			return true
		}
	}
	return true
}

func offloadError(err error) bool {
	return E.IsMulti(err, syscall.EINVAL, syscall.EIO, syscall.ENOPROTOOPT, syscall.EOPNOTSUPP)
}

func mmsg(trap uintptr, fd uintptr, messages []mmsghdr) (int, syscall.Errno) {
	n, _, errno := unix.Syscall6(trap, fd, uintptr(unsafe.Pointer(&messages[0])), uintptr(len(messages)), 0, 0, 0)
	return int(n), errno
}

func growSlice[T any](values []T, size int) []T {
	if cap(values) < size {
		return make([]T, size)
	}
	return values[:size]
}
