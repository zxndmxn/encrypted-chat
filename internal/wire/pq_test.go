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
var frameSizes = []int{kemKey, kemText, hs1, hs2, hs3}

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
	for i, fake := range [][]byte{other.EncapsulationKey().Bytes(), text} {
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
			return bytes.Repeat([]byte{0xff}, kemKey), true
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
	a.Write(append([]byte{kemKey >> 8, kemKey & 0xff}, make([]byte, 500)...))
	a.Close()
	if _, err := Handshake(b, priv, pub, false, time.Second); !errors.Is(err, io.ErrUnexpectedEOF) {
		t.Fatal(err)
	}
	a, b = tcpPair(t)
	go func() {
		readFrame(b, kemKey, kemKey)
		b.Write(append([]byte{kemText >> 8, kemText & 0xff}, make([]byte, 500)...))
		b.Close()
	}()
	if _, err := Handshake(a, priv, pub, true, time.Second); !errors.Is(err, io.ErrUnexpectedEOF) {
		t.Fatal(err)
	}
}

func TestOldVersionPeer(t *testing.T) {
	priv, pub := key(t)

	// Old connecting side: 32 bytes first.
	a, b := tcpPair(t)
	a.Write(append([]byte{0, 32}, make([]byte, 32)...))
	start := time.Now()
	_, err := Handshake(b, priv, pub, false, 2*time.Second)
	if !errors.Is(err, ErrOldPeer) || !strings.Contains(err.Error(), "update needed") || time.Since(start) > time.Second {
		t.Fatal(err)
	}

	// Old listener: reads the length, finds it is not 32, and hangs up.
	a, b = tcpPair(t)
	go func() {
		io.ReadFull(b, make([]byte, 2))
		b.Close()
	}()
	start = time.Now()
	_, err = Handshake(a, priv, pub, true, 2*time.Second)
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
			writeFrame(c, ek.EncapsulationKey().Bytes())
		}},
		"listener, trickled key": {false, func(c net.Conn) {
			c.Write([]byte{kemKey >> 8, kemKey & 0xff})
			for range 40 {
				time.Sleep(25 * time.Millisecond)
				c.Write([]byte{0})
			}
		}},
		"connecting, silent": {true, func(net.Conn) {}},
		"connecting, stops after the ciphertext": {true, func(c net.Conn) {
			readFrame(c, kemKey, kemKey)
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

// Both sides have the same prologue but different ML-KEM secrets: this shows the
// secret really is part of the keys.
func TestMismatchedSecretFails(t *testing.T) {
	for _, differ := range []bool{false, true} {
		ap, aP := key(t)
		bp, bP := key(t)
		a, b := tcpPair(t)
		deadline := time.Now().Add(time.Second)
		a.SetDeadline(deadline)
		b.SetDeadline(deadline)
		psk := bytes.Repeat([]byte{7}, 32)
		other := bytes.Clone(psk)
		if differ {
			other[31] ^= 1
		}
		done := make(chan error, 1)
		go func() {
			_, err := noiseHandshake(b, bp, bP, false, []byte("p"), other)
			if err != nil {
				b.Close()
			}
			done <- err
		}()
		s, errA := noiseHandshake(a, ap, aP, true, []byte("p"), psk)
		errB := <-done
		if !differ {
			if errA != nil || errB != nil {
				t.Fatal("control failed", errA, errB)
			}
			continue
		}
		if errB == nil {
			t.Fatal("listener accepted a different secret")
		}
		// XXpsk3 mixes the secret into the last message, so the connecting side
		// learns of it from the listener hanging up.
		if errA != nil {
			t.Fatal(errA)
		}
		s.writeTimeout = time.Second
		wantError(t, s)
	}
}

func TestFingerprintUnchangedFromV01(t *testing.T) {
	const want = "8376 DFB6 9BBA 5B52 C6B6 550E 35E2 47AF"
	if got := Fingerprint(make([]byte, 32)); got != want {
		t.Fatal(got)
	}
}
