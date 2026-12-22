//go:build !windows

package udp

var (
	listenSocket = listenStdSocket
	dialSocket   = dialStdSocket
)
