package wire

import (
	"bytes"
	"crypto/ecdh"
	"crypto/rand"
	"testing"
	"time"

	"github.com/flynn/noise"
)

// recoverStatic plays the attacker who holds a recording and has broken X25519, which
// here means knowing the connecting side's ephemeral private key. They do not
// know the ML-KEM secret. They try to read the listener's long-term key out of
// Noise message 2 under every way the handshake could have been built, using no
// pre-shared key or a guessed one.
func recoverStatic(t *testing.T, ephemeral, prologue, msg2 []byte, guess []byte) []byte {
	t.Helper()
	for _, placement := range []int{-1, 0, 1, 2, 3} {
		priv, pub := key(t)
		cfg := noise.Config{
			CipherSuite:   suite,
			Pattern:       noise.HandshakeXX,
			Initiator:     true,
			Prologue:      prologue,
			Random:        bytes.NewReader(ephemeral),
			StaticKeypair: noise.DHKey{Private: priv, Public: pub},
		}
		if placement >= 0 {
			cfg.PresharedKey, cfg.PresharedKeyPlacement = guess, placement
		}
		hs, err := noise.NewHandshakeState(cfg)
		if err != nil {
			t.Fatal(err)
		}
		if _, _, _, err := hs.WriteMessage(nil, nil); err != nil {
			t.Fatal(err)
		}
		if _, _, _, err := hs.ReadMessage(nil, msg2); err == nil {
			return hs.PeerStatic()
		}
	}
	return nil
}

// A recording must not give up the long-term keys. This runs the program's own
// handshake and fails if the ML-KEM secret stops protecting message 2, whether
// by moving later in the pattern, being replaced by something guessable or
// being left out.
func TestRecordingDoesNotRevealKeys(t *testing.T) {
	ephemeral := make([]byte, 32)
	rand.Read(ephemeral)
	ek, err := ecdh.X25519().NewPrivateKey(ephemeral)
	if err != nil {
		t.Fatal(err)
	}

	ap, aP := key(t)
	bp, bP := key(t)
	a, toA := tcpPair(t)
	toB, b := tcpPair(t)
	var seen [][]byte
	relayed := make(chan struct{})
	go func() {
		defer close(relayed)
		for i := range frameSizes {
			from, to := toA, toB
			if i%2 == 1 {
				from, to = toB, toA
			}
			body, err := readFrame(from, 1, 4096)
			if err != nil {
				return
			}
			seen = append(seen, body)
			writeFrame(to, body)
		}
	}()
	done := make(chan error, 1)
	go func() {
		_, err := handshake(a, ap, aP, true, time.Second, bytes.NewReader(ephemeral))
		done <- err
	}()
	if _, err := Handshake(b, bp, bP, false, time.Second); err != nil {
		t.Fatal(err)
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	<-relayed
	hello, text, msg1, msg2 := seen[0], seen[1], seen[2], seen[3]
	// Without this the attacker could be holding the wrong key and fail for the
	// wrong reason.
	if !bytes.Equal(msg1[:32], ek.PublicKey().Bytes()) {
		t.Fatal("the test does not control the ephemeral key")
	}
	prologue := prologueFor(hello[1:], text)

	for _, guess := range [][]byte{make([]byte, 32), hello[1:33], text[:32]} {
		if got := recoverStatic(t, ephemeral, prologue, msg2, guess); got != nil {
			t.Fatalf("a recording revealed a long-term key: %x", got)
		}
	}
}

// The control: the same attacker does succeed against the v0.2 design (psk3),
// so the test above is not passing because the attack is broken.
func TestRecordingAttackWorksAgainstPSK3(t *testing.T) {
	ephemeral := make([]byte, 32)
	rand.Read(ephemeral)
	prologue := []byte("any")
	ap, aP := key(t)
	bp, bP := key(t)
	secret := make([]byte, 32)
	rand.Read(secret)
	side := func(initiator bool, priv, pub []byte, random []byte) *noise.HandshakeState {
		cfg := noise.Config{
			CipherSuite: suite, Pattern: noise.HandshakeXX, Initiator: initiator, Prologue: prologue,
			PresharedKey: secret, PresharedKeyPlacement: 3,
			StaticKeypair: noise.DHKey{Private: priv, Public: pub},
		}
		if random != nil {
			cfg.Random = bytes.NewReader(random)
		}
		hs, err := noise.NewHandshakeState(cfg)
		if err != nil {
			t.Fatal(err)
		}
		return hs
	}
	a, b := side(true, ap, aP, ephemeral), side(false, bp, bP, nil)
	msg1, _, _, err := a.WriteMessage(nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, _, err := b.ReadMessage(nil, msg1); err != nil {
		t.Fatal(err)
	}
	msg2, _, _, err := b.WriteMessage(nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if got := recoverStatic(t, ephemeral, prologue, msg2, make([]byte, 32)); !bytes.Equal(got, bP) {
		t.Fatal("the attack should work against psk3")
	}
}
