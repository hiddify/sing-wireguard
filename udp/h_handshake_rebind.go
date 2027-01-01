package udp

import (
	"context"
	"time"

	"github.com/sagernet/sing-wireguard"
	E "github.com/sagernet/sing/common/exceptions"
)

// handshakeRebindInterval is the least time between two rebinds after failed handshakes.
const handshakeRebindInterval = 90 * time.Second

// handshakeFailed opens the transport's sockets again, see wireguard.Device.OnHandshakeFailure.
func (l *Link[T]) handshakeFailed(peer *wireguard.Peer[T], early bool) bool {
	now := time.Now().UnixNano()
	last := l.lastHandshakeRebind.Load()
	if last != 0 && time.Duration(now-last) < handshakeRebindInterval || !l.lastHandshakeRebind.CompareAndSwap(last, now) {
		return false
	}
	go func() {
		l.access.Lock()
		if l.state != linkRunning {
			l.access.Unlock()
			return
		}
		port, err := l.transport.Bind(l.ctx, l.port)
		l.access.Unlock()
		if early {
			peer.RetryHandshake() // also after an error: it keeps the retries going
		}
		if err != nil {
			l.logger.Error(E.Cause(err, "rebind WireGuard after failed handshakes with ", peer))
			return
		}
		l.logger.Debug(peer, ": opened UDP again after failed handshakes, port ", port)
	}()
	return true
}

// waitListenerRetry lets a second pass between two rebinds after a listener that failed: one that fails at
// once, each time, would keep a processor busy.
func (l *Link[T]) waitListenerRetry(ctx context.Context) {
	last := l.lastListenerError.Swap(time.Now().UnixNano())
	if last == 0 || time.Since(time.Unix(0, last)) > time.Second {
		return
	}
	select {
	case <-ctx.Done():
	case <-time.After(time.Second):
	}
}
