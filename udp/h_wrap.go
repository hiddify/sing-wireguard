package udp

import (
	"context"
	"net"
	"net/netip"

	"github.com/sagernet/sing/common/control"
	N "github.com/sagernet/sing/common/network"
)

// PacketConnWrapper is a Listener that puts something on the sockets it listens on, such as a mask over
// the packets. They are read and written one by one then, not in the system's batches.
type PacketConnWrapper interface {
	WrapPacketConn(conn net.PacketConn) (net.PacketConn, error)
}

func listenFor(listener Listener, ctx context.Context, network string, address netip.AddrPort, listenerControl control.Func, options N.ReadWaitOptions) (*Socket, error) {
	wrapper, wraps := listener.(PacketConnWrapper)
	if !wraps {
		return listenSocket(ctx, network, address, listenerControl, options)
	}
	config := net.ListenConfig{Control: listenerControl}
	conn, err := config.ListenPacket(ctx, network, address.String())
	if err != nil {
		return nil, err
	}
	wrapped, err := wrapper.WrapPacketConn(conn)
	if err != nil {
		conn.Close()
		return nil, err
	}
	return newSocket(wrapped, options), nil
}
