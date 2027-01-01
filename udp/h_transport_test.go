package udp

import (
	"bytes"
	"context"
	"net"
	"net/netip"
	"testing"
	"time"

	"github.com/sagernet/sing-wireguard"
	"github.com/sagernet/sing-wireguard/hiddify"
	"github.com/sagernet/sing/common/buf"
	"github.com/sagernet/sing/common/logger"
	M "github.com/sagernet/sing/common/metadata"
)

type nopDevice struct{}

func (nopDevice) MTU() int { return 1280 }
func (nopDevice) Receive(packets []wireguard.Datagram) {
	for _, packet := range packets {
		packet.Buffer.Release()
	}
}

func testTransport(t *testing.T, noise hiddify.FakePacketOptions, addresses ...netip.Addr) *Transport {
	transport := NewTransport(Options{
		Device: nopDevice{}, Logger: logger.NOP(), Noise: noise,
		OnListenerError: func(context.Context, error) {},
		Lookup:          func(context.Context, string) ([]netip.Addr, error) { return addresses, nil },
	})
	if _, err := transport.Bind(t.Context(), 0); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { transport.Close() })
	return transport
}

func peerSocket(t *testing.T) (*net.UDPConn, M.Socksaddr) {
	conn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.Close() })
	return conn, M.SocksaddrFromNet(conn.LocalAddr())
}

func read(t *testing.T, conn *net.UDPConn) []byte {
	t.Helper()
	conn.SetReadDeadline(time.Now().Add(3 * time.Second))
	packet := make([]byte, 2000)
	n, err := conn.Read(packet)
	if err != nil {
		t.Fatal(err)
	}
	return packet[:n]
}

// Noise goes before the initiation, in order: the templates as they are, and the default mode's packets
// with the reserved bytes, unless they are not to be modified. What is no initiation has none.
func TestH_NoiseBeforeTheInitiation(t *testing.T) {
	conn, address := peerSocket(t)
	for _, noModify := range []bool{false, true} {
		transport := testTransport(t, hiddify.FakePacketOptions{
			Enabled: true, Packets: []string{"<b 0x0102030405>"}, NoModify: noModify,
			Count: hiddify.Range{From: 2, To: 2}, Size: hiddify.Range{From: 10, To: 10}, Delay: hiddify.Range{From: 1, To: 2},
		})
		for _, peer := range []wireguard.Endpoint{
			transport.Endpoint(address, [3]byte{7, 8, 9}),
			testTransportDomain(t, transport, address),
		} {
			if err := peer.SendInitiation(buf.As([]byte{1, 0, 0, 0, 42})); err != nil {
				t.Fatal(err)
			}
			if packet := read(t, conn); !bytes.Equal(packet, []byte{1, 2, 3, 4, 5}) {
				t.Fatalf("the template came as %x", packet)
			}
			for range 2 {
				packet := read(t, conn)
				if reserved := bytes.Equal(packet[1:4], []byte{7, 8, 9}); reserved == noModify || len(packet) != 5+8+4+10 {
					t.Fatalf("no_modify %v: the noise came as %x", noModify, packet)
				}
			}
			if packet := read(t, conn); !bytes.Equal(packet, []byte{1, 7, 8, 9, 42}) {
				t.Fatalf("the initiation came as %x", packet)
			}
			if err := peer.Send([]*buf.Buffer{buf.As([]byte{4, 0, 0, 0, 43})}); err != nil {
				t.Fatal(err)
			}
			if packet := read(t, conn); !bytes.Equal(packet, []byte{4, 7, 8, 9, 43}) {
				t.Fatalf("a data packet came as %x", packet)
			}
		}
	}
}

func testTransportDomain(t *testing.T, transport *Transport, address M.Socksaddr) wireguard.Endpoint {
	transport.options.Lookup = func(context.Context, string) ([]netip.Addr, error) { return []netip.Addr{address.Addr}, nil }
	return transport.Endpoint(M.Socksaddr{Fqdn: "peer.test", Port: address.Port}, [3]byte{7, 8, 9})
}

// The end of the binding ends the noise that is being sent, and with it the initiation.
func TestH_NoiseEndsWithTheBinding(t *testing.T) {
	_, address := peerSocket(t)
	transport := testTransport(t, hiddify.FakePacketOptions{
		Enabled: true, Count: hiddify.Range{From: 5, To: 5}, Size: hiddify.Range{From: 10, To: 10}, Delay: hiddify.Range{From: 60000, To: 60000},
	})
	time.AfterFunc(50*time.Millisecond, transport.interrupt)
	started := time.Now()
	if err := transport.Endpoint(address, [3]byte{}).SendInitiation(buf.As(make([]byte, 148))); err == nil {
		t.Fatal("the initiation went out")
	}
	if time.Since(started) > 5*time.Second {
		t.Fatal("the noise held on")
	}
}

// A peer that moved is sent to at its new address, though it was heard from at the old one.
func TestH_Move(t *testing.T) {
	_, first := peerSocket(t)
	conn, second := peerSocket(t)
	transport := testTransport(t, hiddify.FakePacketOptions{})
	peer := transport.Endpoint(first, [3]byte{})
	b := transport.current.Load()
	peer.Authenticated(&source{binding: b, socket: b.sockets[0], address: first})
	if transport.Move(peer, second) {
		t.Fatal("a listening socket was made again")
	}
	if err := peer.Send([]*buf.Buffer{buf.As([]byte{4, 0, 0, 0, 1})}); err != nil {
		t.Fatal(err)
	}
	read(t, conn)
}

// Without a listen port each family, and each interface's socket, is opened on port 0: Windows asks the
// user about a socket on any other. A port asked for is on both.
func TestH_Ports(t *testing.T) {
	for _, testCase := range []struct {
		port, port4 uint16
		share       bool
		port6       uint16
	}{{0, 4000, false, 0}, {0, 4000, true, 4000}, {51820, 51820, false, 51820}} {
		if port := secondPort(testCase.port, testCase.port4, testCase.share); port != testCase.port6 {
			t.Fatalf("%+v: the IPv6 socket is on %d", testCase, port)
		}
	}
	transport := testTransport(t, hiddify.FakePacketOptions{})
	for _, socket := range transport.current.Load().sockets {
		if socket != nil && socket.memberPort() != 0 {
			t.Fatal("an interface's socket is bound to a port")
		}
	}
}

// A port asked for is a server's: when another program has it on one family, its peers there would reach
// that program, so the transport does not start. Without a port either family will do.
func TestH_PortTaken(t *testing.T) {
	for _, network := range []string{"udp4", "udp6"} {
		taken, err := net.ListenUDP(network, nil)
		if err != nil {
			t.Skip(network, " is not here: ", err)
		}
		port := uint16(taken.LocalAddr().(*net.UDPAddr).Port)
		transport := NewTransport(Options{Device: nopDevice{}, Logger: logger.NOP(), OnListenerError: func(context.Context, error) {}})
		if _, err = transport.Bind(t.Context(), port); err == nil {
			t.Errorf("%s port %d is taken, and nobody was told", network, port)
		} else if transport.Bound() {
			t.Error("the transport is bound after an error")
		}
		transport.Close()
		// Nothing of the failed try holds the port.
		taken.Close()
		if _, err = transport.Bind(t.Context(), port); err != nil {
			t.Errorf("%s port %d is free again: %v", network, port, err)
		}
		transport.Close()
	}
}

// Opening the same port again and again, as after a change of the network, never meets the sockets of
// before.
func TestH_SamePortAgain(t *testing.T) {
	transport := testTransport(t, hiddify.FakePacketOptions{})
	port := transport.current.Load().sockets[0].LocalPort()
	for range 200 {
		if got, err := transport.Bind(t.Context(), port); err != nil || got != port {
			t.Fatalf("port %d: got %d, %v", port, got, err)
		}
	}
}
