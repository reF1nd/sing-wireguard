package udp

import (
	"context"
	"net/netip"

	"github.com/sagernet/sing-wireguard/internal/rio"
	"github.com/sagernet/sing/common/control"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

func listenSocket(ctx context.Context, network string, address netip.AddrPort, configure control.Func, options N.ReadWaitOptions, disableGSO bool) (*Socket, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	conn, err := rio.ListenPacket(network, address, options.MTU+options.ReadOverhead, configure)
	if err == rio.ErrUnavailable {
		return listenStdSocket(ctx, network, address, configure, options, disableGSO)
	}
	if err != nil {
		return nil, err
	}
	return newSocket(conn, options, disableGSO), nil
}

func dialSocket(ctx context.Context, destination M.Socksaddr, configure control.Func, options N.ReadWaitOptions, disableGSO bool) (*Socket, error) {
	return dialStdSocket(ctx, destination, configure, options, disableGSO)
}
