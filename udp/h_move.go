package udp

import (
	"github.com/sagernet/sing-wireguard"
	M "github.com/sagernet/sing/common/metadata"
)

// Move makes a peer's endpoint, one this transport gave, send to address from now on, and forgets the
// address the peer was last heard from. A socket made for the old address, by a detour or a connected
// one, is closed, and the next send makes another: a proxy may carry UDP only to the address it was
// asked for. It reports whether there was one.
func (t *Transport) Move(peer wireguard.Endpoint, address M.Socksaddr) (reconnects bool) {
	e := peer.(*endpoint)
	e.access.Lock()
	e.address = address
	e.roaming = M.Socksaddr{}
	e.local = packetInfo{}
	e.lookup = nil
	e.access.Unlock()
	b := t.current.Load()
	if b == nil || b.mode == modeListen {
		return false
	}
	return b.disconnect()
}

// disconnect closes the sockets made by dialing; what is sent next dials again.
func (b *binding) disconnect() (closed bool) {
	b.dialAccess.Lock()
	defer b.dialAccess.Unlock()
	if b.ctx.Err() != nil {
		return false
	}
	for i, socket := range b.sockets {
		if socket != nil {
			b.sockets[i] = nil
			socket.Close()
			closed = true
		}
	}
	return closed
}

// Address is where the peer's endpoint sends to: where the peer was last heard from, or its own address.
func (l *Link[T]) Address(peer wireguard.Endpoint) M.Socksaddr {
	e := peer.(*endpoint)
	e.access.Lock()
	defer e.access.Unlock()
	if e.roaming.IsValid() {
		return e.roaming
	}
	return e.address
}

// Move is Transport.Move.
func (l *Link[T]) Move(peer wireguard.Endpoint, address M.Socksaddr) (reconnects bool) {
	return l.transport.Move(peer, address)
}

// interrupt ends the dial and the noise on their way, whose senders the device waits for when it is
// suspended.
func (t *Transport) interrupt() {
	if b := t.current.Load(); b != nil {
		b.cancel()
	}
}
