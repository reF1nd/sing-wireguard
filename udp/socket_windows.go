package udp

import (
	"context"
	"net/netip"

	"github.com/sagernet/sing-wireguard/internal/rio"
	"github.com/sagernet/sing/common/control"
	N "github.com/sagernet/sing/common/network"

	"golang.org/x/sys/windows"
)

const (
	errFamilyUnsupported = windows.WSAEAFNOSUPPORT
	errPortInUse         = windows.WSAEADDRINUSE
	errPortForbidden     = windows.WSAEACCES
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
