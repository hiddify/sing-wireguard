package wireguard

import "time"

// A handshake that keeps failing from the same socket rarely recovers: the NAT mapping of its
// 5-tuple may have expired (after the device slept) or DPI may have flagged it, and every retry
// goes out the same way. Opening the socket again gives a new ephemeral port, a new 5-tuple (and on a
// detour, a new dial). It happens when a handshake cycle gives up, and earlier, after
// earlyRebindAttempts unanswered initiations, when the session is already dead. At most one
// rebind per handshakeTimeout covers both. A configured listen port is kept.
//
// A session is dead too when it left what was sent unanswered for 15 seconds, which starts this
// handshake: a filter drops the packets of the flow from some moment on. It is no proof that the
// session is young. The tunnel then stood still until it was 3 minutes old and the next cycle gave
// up, up to 4 minutes; now one unanswered initiation is enough, 20 seconds after the cut.
// Ported from Leadaxe/sing-box-lx SPEC 041 (triggers 1 and 2).

const (
	earlyRebindAttempts  = 3
	silentRebindAttempts = 1
)

// OnHandshakeFailure sets what opens the device's sockets again. It is called with the peer locked, and
// reports whether it will: with early set, it then calls RetryHandshake on the new socket. The initiation
// it was called for is not sent: from the old socket, its answer would no longer arrive.
func (d *Device[T]) OnHandshakeFailure(rebind func(peer *Peer[T], early bool) bool) {
	d.rebind.Store(&rebind)
}

func (p *Peer[T]) rebindAfterFailure(early bool) bool {
	rebind := p.device.rebind.Load()
	return rebind != nil && (*rebind)(p, early)
}

// rebindEarly is asked before each initiation of a cycle.
func (p *Peer[T]) rebindEarly(now time.Time) bool {
	p.attempts++
	if p.silent {
		return p.attempts > silentRebindAttempts && p.rebindAfterFailure(true)
	}
	return p.attempts > earlyRebindAttempts && !p.active(now) && p.rebindAfterFailure(true)
}

// RetryHandshake sends the next initiation of a handshake that is on its way now.
func (p *Peer[T]) RetryHandshake() {
	p.access.Lock()
	defer p.access.Unlock()
	if !p.timers.retry.IsZero() {
		p.timers.retry = time.Now()
		p.schedule()
	}
}
