package wire

import (
	"bytes"
	"crypto/mlkem"
	"errors"
	"io"
	"net"
	"strings"
	"testing"
	"time"
)

// The five handshake frames in order. Even ones come from the connecting side.
var frameSizes = []int{kemHello, kemText, hs1, hs2, hs3}

// through runs a handshake with a relay in the middle. change may alter frame i;
// returning false cuts the connection instead of forwarding it.
func through(t *testing.T, change func(i int, body []byte) ([]byte, bool)) (errA, errB error, seen [][]byte) {
	t.Helper()
	ap, aP := key(t)
	bp, bP := key(t)
	a, toA := tcpPair(t)
	toB, b := tcpPair(t)
	relayed := make(chan struct{})
	go func() {
		defer close(relayed)
		for i := range frameSizes {
			from, to := toA, toB
			if i%2 == 1 {
				from, to = toB, toA
			}
			from.SetReadDeadline(time.Now().Add(time.Second))
			body, err := readFrame(from, 1, 4096)
			ok := err == nil
			if ok {
				seen = append(seen, bytes.Clone(body))
				body, ok = change(i, body)
			}
			if !ok {
				toA.Close()
				toB.Close()
				return
			}
			writeFrame(to, body)
		}
	}()
	done := make(chan error, 1)
	go func() {
		_, err := Handshake(a, ap, aP, true, 400*time.Millisecond)
		if err != nil {
			a.Close()
		}
		done <- err
	}()
	_, errB = Handshake(b, bp, bP, false, 400*time.Millisecond)
	if errB != nil {
		b.Close()
	}
	errA = <-done
	<-relayed
	return errA, errB, seen
}

// hello is the first frame a connecting side would send with this ML-KEM key.
func hello(dk *mlkem.DecapsulationKey768) []byte {
	return append([]byte{protocol}, dk.EncapsulationKey().Bytes()...)
}

func untouched(_ int, b []byte) ([]byte, bool) { return b, true }

func TestExactSizesAndFreshKEMKeys(t *testing.T) {
	var keys [][]byte
	for range 2 {
		errA, errB, seen := through(t, untouched)
		if errA != nil || errB != nil {
			t.Fatal(errA, errB)
		}
		for i, f := range seen {
			if len(f) != frameSizes[i] {
				t.Fatalf("frame %d is %d bytes, want %d", i, len(f), frameSizes[i])
			}
		}
		keys = append(keys, seen[0])
	}
	if bytes.Equal(keys[0], keys[1]) {
		t.Fatal("ML-KEM key was reused")
	}
}

func TestChangedFrames(t *testing.T) {
	for i, size := range frameSizes {
		for _, pos := range []int{0, size / 2, size - 1} {
			errA, errB, _ := through(t, func(n int, b []byte) ([]byte, bool) {
				if n == i {
					b[pos] ^= 1
				}
				return b, true
			})
			// The initiator has finished once it sends the last frame, so only
			// the listener can notice a change to that one.
			if errB == nil || (i < 4 && errA == nil) {
				t.Errorf("frame %d byte %d changed: connecting=%v listener=%v", i, pos, errA, errB)
			}
		}
	}
}

// A well-formed ML-KEM key or ciphertext from someone else must fail too, not
// only a flipped bit.
func TestSubstitutedKEM(t *testing.T) {
	other, err := mlkem.GenerateKey768()
	if err != nil {
		t.Fatal(err)
	}
	_, text := other.EncapsulationKey().Encapsulate()
	for i, fake := range [][]byte{hello(other), text} {
		errA, errB, _ := through(t, func(n int, b []byte) ([]byte, bool) {
			if n == i {
				return fake, true
			}
			return b, true
		})
		if errA == nil || errB == nil {
			t.Error("accepted substituted frame", i, errA, errB)
		}
	}
}

func TestInvalidKEMKeyRefused(t *testing.T) {
	errA, errB, _ := through(t, func(n int, b []byte) ([]byte, bool) {
		if n == 0 {
			return append([]byte{protocol}, bytes.Repeat([]byte{0xff}, kemKey)...), true
		}
		return b, true
	})
	if errA == nil || errB == nil || !strings.Contains(errB.Error(), "mlkem") {
		t.Fatal(errA, errB)
	}
}

func TestWrongSizes(t *testing.T) {
	for i, size := range frameSizes {
		for _, n := range []int{0, size - 1, size + 1, 4000} {
			errA, errB, _ := through(t, func(f int, b []byte) ([]byte, bool) {
				if f == i {
					return make([]byte, n), true
				}
				return b, true
			})
			if errB == nil || (i < 4 && errA == nil) {
				t.Errorf("frame %d as %d bytes: %v / %v", i, n, errA, errB)
			}
		}
	}
}

// Everything a connecting side sent in a real session, played back to a new
// listener, gets nowhere.
func TestReplayedHandshake(t *testing.T) {
	errA, errB, seen := through(t, untouched)
	if errA != nil || errB != nil {
		t.Fatal(errA, errB)
	}
	priv, pub := key(t)
	a, b := tcpPair(t)
	for _, i := range []int{0, 2, 4} {
		writeFrame(a, seen[i])
	}
	if _, err := Handshake(b, priv, pub, false, time.Second); err == nil {
		t.Fatal("accepted a replayed handshake")
	}
}

// Only the announced length is sent: a wrong one must be refused at once.
func TestWrongSizeRefusedWithoutReadingIt(t *testing.T) {
	priv, pub := key(t)
	a, b := tcpPair(t)
	a.Write([]byte{0xff, 0xff})
	start := time.Now()
	if _, err := Handshake(b, priv, pub, false, 2*time.Second); err == nil || time.Since(start) > time.Second {
		t.Fatal(err, time.Since(start))
	}
}

func TestCutOffExchange(t *testing.T) {
	for i := range frameSizes {
		errA, errB, _ := through(t, func(n int, b []byte) ([]byte, bool) { return b, n != i })
		if errB == nil || (i < 4 && errA == nil) {
			t.Error("cut at frame", i, errA, errB)
		}
	}
	// Cut in the middle of each ML-KEM message.
	priv, pub := key(t)
	a, b := tcpPair(t)
	a.Write(append([]byte{kemHello >> 8, kemHello & 0xff, protocol}, make([]byte, 500)...))
	a.Close()
	if _, err := Handshake(b, priv, pub, false, time.Second); !errors.Is(err, io.ErrUnexpectedEOF) {
		t.Fatal(err)
	}
	a, b = tcpPair(t)
	go func() {
		readFrame(b, kemHello, kemHello)
		b.Write(append([]byte{kemText >> 8, kemText & 0xff}, make([]byte, 500)...))
		b.Close()
	}()
	if _, err := Handshake(a, priv, pub, true, time.Second); !errors.Is(err, io.ErrUnexpectedEOF) {
		t.Fatal(err)
	}
}

func TestOldVersionPeer(t *testing.T) {
	priv, pub := key(t)

	// Old connecting sides: v0.1 sends 32 bytes first, v0.2 sends 1184. Both
	// must be refused at once, with nothing sent back.
	for _, n := range []int{helloV01, helloV02} {
		a, b := tcpPair(t)
		a.Write(append([]byte{byte(n >> 8), byte(n)}, make([]byte, n)...))
		start := time.Now()
		_, err := Handshake(b, priv, pub, false, 2*time.Second)
		if !errors.Is(err, ErrOldPeer) || !strings.Contains(err.Error(), "update needed") || time.Since(start) > time.Second {
			t.Fatal(n, err)
		}
		b.Close()
		a.SetReadDeadline(time.Now().Add(time.Second))
		if got, _ := io.ReadAll(a); len(got) != 0 {
			t.Fatal("answered an old client with", len(got), "bytes")
		}
	}

	// A version byte that is not ours.
	a, b := tcpPair(t)
	a.Write(append([]byte{kemHello >> 8, kemHello & 0xff, protocol + 1}, make([]byte, kemKey)...))
	if _, err := Handshake(b, priv, pub, false, time.Second); err == nil || !strings.Contains(err.Error(), "update needed") {
		t.Fatal(err)
	}

	// Old listener: reads the length, does not expect it, and hangs up.
	a, b = tcpPair(t)
	go func() {
		io.ReadFull(b, make([]byte, 2))
		b.Close()
	}()
	start := time.Now()
	_, err := Handshake(a, priv, pub, true, 2*time.Second)
	if err == nil || !strings.Contains(err.Error(), "update needed") || time.Since(start) > time.Second {
		t.Fatal(err)
	}
}

// The time limit covers the whole handshake, wherever the peer stops.
func TestStalledPeer(t *testing.T) {
	priv, pub := key(t)
	ek, err := mlkem.GenerateKey768()
	if err != nil {
		t.Fatal(err)
	}
	stalls := map[string]struct {
		initiator bool
		peer      func(net.Conn)
	}{
		"listener, silent": {false, func(net.Conn) {}},
		"listener, stops after the key": {false, func(c net.Conn) {
			writeFrame(c, hello(ek))
		}},
		"listener, trickled key": {false, func(c net.Conn) {
			c.Write([]byte{kemHello >> 8, kemHello & 0xff})
			for range 40 {
				time.Sleep(25 * time.Millisecond)
				c.Write([]byte{0})
			}
		}},
		"connecting, silent": {true, func(net.Conn) {}},
		"connecting, stops after the ciphertext": {true, func(c net.Conn) {
			readFrame(c, kemHello, kemHello)
			writeFrame(c, make([]byte, kemText))
		}},
	}
	for name, s := range stalls {
		a, b := tcpPair(t)
		go s.peer(b)
		start := time.Now()
		_, err := Handshake(a, priv, pub, s.initiator, 200*time.Millisecond)
		var ne net.Error
		if !errors.As(err, &ne) || !ne.Timeout() || time.Since(start) > 600*time.Millisecond {
			t.Error(name, err, time.Since(start))
		}
	}
}

// Same prologue, different ML-KEM secrets. The listener must refuse the very
// first Noise message and send nothing, so its long-term key never leaves it
// for anyone without the secret. This fails if the secret is mixed in later.
func TestMismatchedSecretFailsAtFirstMessage(t *testing.T) {
	ap, aP := key(t)
	bp, bP := key(t)
	a, b := tcpPair(t)
	deadline := time.Now().Add(time.Second)
	a.SetDeadline(deadline)
	b.SetDeadline(deadline)
	// Take message 1 off one connection and hand it to a listener on another,
	// so that whatever the listener sends can be counted.
	x, y := tcpPair(t)
	x.SetDeadline(deadline)
	y.SetDeadline(deadline)
	go noiseHandshake(a, ap, aP, true, []byte("p"), bytes.Repeat([]byte{7}, 32), nil)
	msg1, err := readFrame(b, hs1, hs1)
	if err != nil {
		t.Fatal(err)
	}
	writeFrame(x, msg1)
	if _, err := noiseHandshake(y, bp, bP, false, []byte("p"), bytes.Repeat([]byte{8}, 32), nil); err == nil {
		t.Fatal("listener accepted a different secret")
	}
	y.Close()
	// A fresh deadline: an expired one would read nothing and pass regardless.
	x.SetDeadline(time.Now().Add(time.Second))
	got, err := io.ReadAll(x)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 0 {
		t.Fatalf("listener sent %d bytes to someone without the secret", len(got))
	}
}

func TestEmptySecretRefused(t *testing.T) {
	priv, pub := key(t)
	a, _ := tcpPair(t)
	for _, psk := range [][]byte{nil, {}, make([]byte, 31)} {
		if _, err := noiseHandshake(a, priv, pub, true, nil, psk, nil); err == nil {
			t.Fatal("ran without a secret")
		}
	}
}

func TestFingerprintUnchangedFromV01(t *testing.T) {
	const want = "8376 DFB6 9BBA 5B52 C6B6 550E 35E2 47AF"
	if got := Fingerprint(make([]byte, 32)); got != want {
		t.Fatal(got)
	}
}
