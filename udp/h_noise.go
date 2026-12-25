package udp

import (
	"net"
	"time"

	"github.com/sagernet/sing/common/buf"
	E "github.com/sagernet/sing/common/exceptions"
	M "github.com/sagernet/sing/common/metadata"
)

// sendNoise sends the fake packets of Options.Noise to every address a handshake initiation is about to
// go to, before it. A lost fake packet does not hold back the handshake; only the end of the binding does.
func (e *endpoint) sendNoise(b *binding, destinations []M.Socksaddr, local packetInfo) error {
	packets, err := b.options.Noise.Build()
	if err != nil {
		return E.Cause(err, "build noise packets")
	}
	for _, packet := range packets {
		if b.ctx.Err() != nil {
			return net.ErrClosed
		}
		for _, destination := range destinations {
			buffer := buf.NewSize(len(packet.Data))
			buffer.Write(packet.Data)
			if !packet.NoModify && e.reserved != [3]byte{} && buffer.Len() > 3 {
				copy(buffer.Bytes()[1:4], e.reserved[:])
			}
			err = b.send(&e.batch, []*buf.Buffer{buffer}, destination, local)
			if err != nil {
				b.options.Logger.Debug(E.Cause(err, "send noise packet"))
			}
		}
		if packet.Delay > 0 {
			timer := time.NewTimer(packet.Delay)
			select {
			case <-b.ctx.Done():
				timer.Stop()
				return net.ErrClosed
			case <-timer.C:
			}
		}
	}
	return nil
}
