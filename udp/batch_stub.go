//go:build !linux

package udp

import (
	"net"

	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

type packetInfo struct{}

func newBatchConn(*net.UDPConn, M.Socksaddr, N.ReadWaitOptions, bool) batchConn {
	return nil
}
