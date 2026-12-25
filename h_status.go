package wireguard

import (
	"sync/atomic"
	"time"
)

// Status is what is known of a peer's tunnel.
type Status struct {
	// Handshake is when the last one was made, zero without one.
	Handshake time.Time
	// Sent and Received are the bytes of the WireGuard messages: a tunnel that sent and has no handshake
	// has a dead path, one that sent nothing is only idle.
	Sent, Received uint64
}

type status struct {
	handshake      atomic.Int64 // unix nanoseconds
	sent, received atomic.Uint64
}

// Status takes no lock: it answers also while a send of the peer is held up.
func (p *Peer[T]) Status() Status {
	status := Status{Sent: p.status.sent.Load(), Received: p.status.received.Load()}
	if handshake := p.status.handshake.Load(); handshake != 0 {
		status.Handshake = time.Unix(0, handshake)
	}
	return status
}
