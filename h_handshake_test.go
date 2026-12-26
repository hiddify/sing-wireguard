package wireguard

import (
	"crypto/ecdh"
	"crypto/rand"
	"encoding/binary"
	"encoding/hex"
	"net/netip"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sagernet/sing-wireguard/internal/noise"
	"github.com/sagernet/sing/common/buf"
	"github.com/sagernet/sing/common/logger"
)

// recorder is a peer's endpoint that counts the handshake initiations, by the address they went to.
type recorder struct {
	access  sync.Mutex
	address int
	sent    []int
}

type recorderSource string

func (s recorderSource) Identity() []byte { return []byte(s) }
func (s recorderSource) Reply(packet *buf.Buffer) error {
	packet.Release()
	return nil
}

func (r *recorder) Send(packets []*buf.Buffer) error {
	buf.ReleaseMulti(packets)
	return nil
}

func (r *recorder) SendInitiation(packet *buf.Buffer) error {
	r.access.Lock()
	defer r.access.Unlock()
	r.sent = append(r.sent, r.address)
	packet.Release()
	return nil
}

func (r *recorder) Authenticated(Source) {}

func (r *recorder) initiations() []int {
	r.access.Lock()
	defer r.access.Unlock()
	return append([]int(nil), r.sent...)
}

func (r *recorder) wait(t *testing.T, count int) []int {
	t.Helper()
	for deadline := time.Now().Add(3 * time.Second); len(r.initiations()) < count; time.Sleep(5 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatalf("%d handshake initiations sent, want %d", len(r.initiations()), count)
		}
	}
	return r.initiations()
}

func newRecorded(t *testing.T) (*Device[struct{}], *Peer[struct{}], *recorder) {
	t.Helper()
	private, _ := ecdh.X25519().GenerateKey(rand.Reader)
	remote, _ := ecdh.X25519().GenerateKey(rand.Reader)
	device, err := NewDevice(Options[struct{}]{
		Logger: logger.NOP(), PrivateKey: [32]byte(private.Bytes()), MTU: 1280, Workers: 1,
		WriteInbound: func(_ *Peer[struct{}], packets []*buf.Buffer) error {
			buf.ReleaseMulti(packets)
			return nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { device.Close() })
	sent := new(recorder)
	err = device.SetPeers([]PeerOptions{{
		PublicKey: [32]byte(remote.PublicKey().Bytes()), Endpoint: sent,
		AllowedIPs: []netip.Prefix{netip.MustParsePrefix("0.0.0.0/0")},
	}}, nil)
	if err != nil {
		t.Fatal(err)
	}
	device.Start()
	return device, device.network.Load().order[0], sent
}

// giveSession gives the peer a session with the receiver index, in which sent packets went out.
func giveSession(p *Peer[struct{}], index uint32, sent uint64) *keypair {
	p.access.Lock()
	defer p.access.Unlock()
	p.current = &keypair{Keys: noise.Keys{RemoteIndex: index}, created: time.Now(), initiator: true, counter: sent}
	p.source = recorderSource("warp")
	return p.current
}

func receive(t *testing.T, device *Device[struct{}], from string, packet string) {
	t.Helper()
	data, err := hex.DecodeString(packet)
	if err != nil {
		t.Fatal(err)
	}
	device.Receive([]Datagram{{Source: recorderSource(from), Buffer: buf.As(data)}})
}

// WARP answers a session it does not know, after the client's port changed, with 16 bytes: a
// handshake starts at once instead of after 15 seconds of silence. The packets are from
// Leadaxe/sing-box-lx SPEC 195, captured on a live WARP.
func TestH_WARPRefusalStartsHandshake(t *testing.T) {
	device, peer, sent := newRecorded(t)
	session := giveSession(peer, binary.LittleEndian.Uint32([]byte{0x01, 0x49, 0xf9, 0x00}), 5)
	for name, packet := range map[string]string{
		"another type":                "ce0000000049f9010400000000000000",
		"another session":             "cf0000000048f9010400000000000000",
		"a counter not sent yet":      "cf0000000049f9010600000000000000",
		"longer than a refusal is":    "cf0000000049f901040000000000000000",
		"shorter than a refusal is":   "cf0000000049f90104000000000000",
		"the session's last byte off": "cf0000000049f9020400000000000000",
	} {
		receive(t, device, "warp", packet)
		time.Sleep(20 * time.Millisecond)
		if len(sent.initiations()) != 0 {
			t.Fatal("a handshake was started by ", name)
		}
	}
	receive(t, device, "another address", "cf0000000049f9010400000000000000")
	time.Sleep(20 * time.Millisecond)
	if len(sent.initiations()) != 0 {
		t.Fatal("a handshake was started by another address")
	}
	for range 20 { // one refusal for each packet that went out
		receive(t, device, "warp", "cf0000000049f9010400000000000000")
	}
	sent.wait(t, 1)
	time.Sleep(50 * time.Millisecond)
	if count := len(sent.initiations()); count != 1 {
		t.Fatalf("%d handshakes were started, want 1", count)
	}
	peer.access.Lock()
	defer peer.access.Unlock()
	if peer.current != session || session.counter != 5 {
		t.Fatal("the refusal, which is not authenticated, ended the session")
	}
}

// A move makes one handshake, at the new address and at once, also with packets waiting for the tunnel.
func TestH_MoveMakesOneHandshake(t *testing.T) {
	device, peer, sent := newRecorded(t)
	packet := make([]byte, 28)
	packet[0], packet[3] = 0x45, 28
	device.WritePackets([][]byte{packet})
	sent.wait(t, 1)
	peer.Move(func() {
		device.WritePackets([][]byte{packet}) // one that waits, while the address is being set
		time.Sleep(50 * time.Millisecond)
		sent.access.Lock()
		sent.address = 1
		sent.access.Unlock()
	})
	sent.wait(t, 2)
	time.Sleep(100 * time.Millisecond)
	if addresses := sent.initiations(); len(addresses) != 2 || addresses[1] != 1 {
		t.Fatalf("the handshakes went to %v, want one more, to 1", addresses)
	}
}

// retryNow makes the pending retry of a handshake due, as the one after attempts initiations.
func retryNow(p *Peer[struct{}], attempts int) {
	p.access.Lock()
	p.attempts = attempts
	p.timers.retry = time.Now()
	p.schedule()
	p.access.Unlock()
}

// After a few unanswered initiations, or when the handshake gives up, the sockets are opened again: the
// old 5-tuple may be dead in a NAT or flagged. The retry then goes once, from the new socket. A live
// session is left alone.
func TestH_FailedHandshakeRebinds(t *testing.T) {
	device, peer, sent := newRecorded(t)
	var early, late atomic.Int32
	device.OnHandshakeFailure(func(peer *Peer[struct{}], isEarly bool) bool {
		if !isEarly {
			late.Add(1)
			return true
		}
		if early.Add(1) > 1 {
			return false // as the link: not twice in a row
		}
		go func() {
			sent.access.Lock()
			sent.address = 1
			sent.access.Unlock()
			peer.RetryHandshake()
		}()
		return true
	})
	peer.Restart()
	sent.wait(t, 1)
	retryNow(peer, earlyRebindAttempts-1)
	sent.wait(t, 2)
	if early.Load() != 0 {
		t.Fatal("rebound after two unanswered initiations")
	}
	retryNow(peer, earlyRebindAttempts)
	sent.wait(t, 3)
	time.Sleep(50 * time.Millisecond)
	if addresses := sent.initiations(); len(addresses) != 3 || addresses[2] != 1 {
		t.Fatalf("the initiations left from %v, want one more from the new socket", addresses)
	}

	giveSession(peer, 1, 0)
	early.Store(0)
	retryNow(peer, earlyRebindAttempts)
	sent.wait(t, 4)
	if early.Load() != 0 {
		t.Fatal("a live session was rebound")
	}
	// a young session that answers nothing is not live
	peer.access.Lock()
	peer.silent = true
	peer.access.Unlock()
	retryNow(peer, silentRebindAttempts)
	sent.wait(t, 5)
	if early.Load() == 0 {
		t.Fatal("a session that answers nothing kept its socket")
	}
	peer.access.Lock()
	peer.current = nil
	peer.timers.giveUp = time.Now()
	peer.access.Unlock()
	retryNow(peer, 1)
	for deadline := time.Now().Add(3 * time.Second); late.Load() == 0; time.Sleep(5 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal("a handshake that gave up left the socket")
		}
	}
}
