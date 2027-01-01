package udp

// Ports of the listening sockets.
//
// The IPv4 socket is opened on the port asked for (0: any), and the IPv6 socket on the IPv4 socket's port.
// That binds a UDP socket to an explicit port on every address, and Windows takes that for a server: it
// asks the user to allow the app through its firewall ("Windows Firewall has blocked some features of
// Hiddify Core"), for a client that never takes a connection. A socket on port 0 is never asked about.
//
// So a WireGuard transport without a listen port opens each family, and the sockets of each interface, on
// port 0. A port asked for (a server's) is bound on both families, as upstream does.
//
// Without a listen port one family is enough, for a client without IPv6. With one, a family that fails is an
// error, unless the system does not have it: another program on the port would get the packets of the peers.

// secondPort is the port of the IPv6 socket.
func secondPort(port uint16, port4 uint16, share bool) uint16 {
	if port == 0 && !share {
		return 0
	}
	return port4
}

// memberPort is the port of the socket for one interface's addresses.
func (s *Socket) memberPort() uint16 {
	if s.ephemeral {
		return 0
	}
	return s.localPort
}
