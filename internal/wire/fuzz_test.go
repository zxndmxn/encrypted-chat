package wire

import (
	"io"
	"net"
	"testing"
	"time"
)

// fed returns a connection that delivers data and swallows what is written.
func fed(data []byte) net.Conn {
	a, b := net.Pipe()
	go io.Copy(io.Discard, b)
	go func() {
		b.Write(data)
		b.Close()
	}()
	return a
}

// No bytes from the network may crash either side or complete a handshake.
func FuzzHandshake(f *testing.F) {
	priv, pub := make([]byte, 32), make([]byte, 32)
	f.Add([]byte{}, false)
	f.Add(append([]byte{4, 161, protocol}, make([]byte, kemKey+2+hs1)...), false)
	f.Add(append([]byte{4, 64}, make([]byte, kemText+2+hs2)...), true)
	f.Add(append([]byte{0, 32}, make([]byte, 32)...), false)
	f.Fuzz(func(t *testing.T, data []byte, initiator bool) {
		c := fed(data)
		defer c.Close()
		if _, err := Handshake(c, priv, pub, initiator, 200*time.Millisecond); err == nil {
			t.Fatal("completed a handshake from arbitrary bytes")
		}
	})
}
