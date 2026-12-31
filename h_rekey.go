package wireguard

import "time"

// Rekey makes a new handshake at once and keeps the session, which goes on until the new one is there: nothing on its
// way is lost. One that is still unanswered is given up for it. Restart and Renew drop the session, for a path that is
// gone.
func (p *Peer[T]) Rekey() {
	p.access.Lock()
	defer p.access.Unlock()
	p.forgetInitiation()
	p.lastInitiated = time.Time{}
	p.requestHandshake(time.Now())
}
