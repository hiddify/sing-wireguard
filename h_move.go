package wireguard

import "time"

// Move runs move, which gives the peer's endpoint another address, and makes one handshake there at once.
//
// The session goes first and nothing starts a handshake until move returned: a packet that waited for the
// tunnel started one of its own, to the old address or over the connection move closes, and the peer
// refuses a second one that follows within milliseconds. The tunnel then waited 5 seconds for the retry
// (hiddify-app#3039).
func (p *Peer[T]) Move(move func()) {
	p.access.Lock()
	p.dropKeys()
	p.moving = true
	p.access.Unlock()
	move()
	p.access.Lock()
	defer p.access.Unlock()
	p.moving = false
	p.lastInitiated = time.Time{}
	p.requestHandshake(time.Now())
}

// Renew drops the session and makes a new handshake at once, for a path that changed under the tunnel. A
// handshake made or started a moment ago went over the new path, as it is what found out: it stays.
func (p *Peer[T]) Renew() {
	p.access.Lock()
	defer p.access.Unlock()
	now := time.Now()
	if p.initiation != nil && now.Sub(p.lastInitiated) < rekeyTimeout || p.current != nil && now.Sub(p.current.created) < rekeyTimeout {
		return
	}
	p.dropKeys()
	p.lastInitiated = time.Time{}
	p.requestHandshake(now)
}
