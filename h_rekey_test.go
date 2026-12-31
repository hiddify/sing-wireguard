package wireguard

import "testing"

// A rekey starts a handshake at once, also a moment after another one, and the session stays: its packets on their way
// were lost when it went first.
func TestH_RekeyKeepsTheSession(t *testing.T) {
	_, peer, sent := newRecorded(t)
	session := giveSession(peer, 7, 1)
	for count := 1; count <= 3; count++ {
		peer.Rekey()
		sent.wait(t, count)
		peer.access.Lock()
		kept, initiated := peer.current == session, peer.initiation != nil
		peer.access.Unlock()
		if !kept || !initiated {
			t.Fatalf("rekey %d: session kept %v, handshake on its way %v", count, kept, initiated)
		}
	}
}
