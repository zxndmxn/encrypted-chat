package wire

import (
	"bytes"
	"crypto/ecdh"
	"crypto/rand"
	"encoding/binary"
	"io"
	"net"
	"testing"
	"time"
)

func key(t *testing.T) (priv, pub []byte) {
	k, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return k.Bytes(), k.PublicKey().Bytes()
}

func tcpPair(t *testing.T) (net.Conn, net.Conn) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	ch := make(chan net.Conn, 1)
	go func() {
		c, _ := ln.Accept()
		ch <- c
	}()
	a, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	b := <-ch
	t.Cleanup(func() { a.Close(); b.Close() })
	return a, b
}

// pair returns two sessions plus the raw socket under the initiator, so a test
// can put its own bytes on the wire.
func pair(t *testing.T) (*Conn, *Conn, net.Conn) {
	a, b := tcpPair(t)
	ap, aP := key(t)
	bp, bP := key(t)
	ch := make(chan *Conn, 1)
	go func() {
		s, err := Handshake(b, bp, bP, false, time.Second)
		if err != nil {
			t.Error(err)
		}
		ch <- s
	}()
	s, err := Handshake(a, ap, aP, true, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	r := <-ch
	if !bytes.Equal(s.PeerKey, bP) || !bytes.Equal(r.PeerKey, aP) {
		t.Fatal("wrong peer keys")
	}
	return s, r, a
}

// capture returns the raw frame that s.Write would send.
func capture(t *testing.T, s *Conn, text string) []byte {
	real := s.c
	x, y := tcpPair(t)
	s.c = x
	if err := s.Write(Msg, []byte(text)); err != nil {
		t.Fatal(err)
	}
	s.c = real
	body, err := readFrame(y, 1, MaxFrame)
	if err != nil {
		t.Fatal(err)
	}
	return body
}

func wantError(t *testing.T, r *Conn) {
	t.Helper()
	if typ, text, err := r.Read(time.Second); err == nil {
		t.Fatalf("accepted type %d %q", typ, text)
	}
}

func TestRoundTripAndNoPlaintext(t *testing.T) {
	s, r, raw := pair(t)
	body := capture(t, s, "secret words")
	if bytes.Contains(body, []byte("secret")) || len(body) != padBlock+tagLen {
		t.Fatal("not encrypted or not padded", len(body))
	}
	writeFrame(raw, body)
	typ, text, err := r.Read(time.Second)
	if err != nil || typ != Msg || string(text) != "secret words" {
		t.Fatal(typ, text, err)
	}
	if err := r.Write(Msg, bytes.Repeat([]byte("x"), MaxText)); err != nil {
		t.Fatal(err)
	}
	if _, text, err = s.Read(time.Second); err != nil || len(text) != MaxText {
		t.Fatal(len(text), err)
	}
	if s.Write(Msg, make([]byte, MaxText+1)) == nil {
		t.Fatal("sent an over-long message")
	}
}

func TestReplayed(t *testing.T) {
	s, r, raw := pair(t)
	body := capture(t, s, "pay me")
	writeFrame(raw, body)
	if _, _, err := r.Read(time.Second); err != nil {
		t.Fatal(err)
	}
	writeFrame(raw, body)
	wantError(t, r)
}

func TestReordered(t *testing.T) {
	s, r, raw := pair(t)
	_ = capture(t, s, "one")
	writeFrame(raw, capture(t, s, "two"))
	wantError(t, r)
}

func TestReflected(t *testing.T) {
	s, _, _ := pair(t)
	body := capture(t, s, "echo")
	// Our own frame sent back to us must not decrypt.
	x, y := tcpPair(t)
	writeFrame(y, body)
	s.c = x
	wantError(t, s)
}

func TestChangedBytes(t *testing.T) {
	for _, i := range []int{0, 100, padBlock, padBlock + tagLen - 1} {
		s, r, raw := pair(t)
		body := capture(t, s, "hello")
		body[i] ^= 1
		writeFrame(raw, body)
		wantError(t, r)
	}
}

func TestCutOff(t *testing.T) {
	s, r, raw := pair(t)
	body := capture(t, s, "hello")
	raw.Write(binary.BigEndian.AppendUint16(nil, uint16(len(body))))
	raw.Write(body[:20])
	raw.Close()
	_, _, err := r.Read(time.Second)
	if err != io.ErrUnexpectedEOF {
		t.Fatal(err)
	}
}

func TestHugeAndTinyFrames(t *testing.T) {
	for _, n := range []int{0, 1, MaxFrame + 1, 65535} {
		_, r, raw := pair(t)
		// Only the length is sent: it must be refused without waiting for more.
		raw.Write(binary.BigEndian.AppendUint16(nil, uint16(n)))
		start := time.Now()
		wantError(t, r)
		if time.Since(start) > 500*time.Millisecond {
			t.Fatal("waited for the body", n)
		}
	}
}

func TestSilentAndTrickling(t *testing.T) {
	_, r, raw := pair(t)
	go func() {
		raw.Write([]byte{1, 16})
		for range 20 {
			time.Sleep(50 * time.Millisecond)
			raw.Write([]byte{0})
		}
	}()
	start := time.Now()
	_, _, err := r.Read(200 * time.Millisecond)
	if err == nil || time.Since(start) > time.Second {
		t.Fatal("trickled bytes held the session open", err)
	}
}

func TestBadHandshakes(t *testing.T) {
	priv, pub := key(t)
	for name, send := range map[string][]byte{
		"nothing":       nil,
		"http":          []byte("GET / HTTP/1.1\r\n\r\n"),
		"huge":          {0xff, 0xff},
		"long first":    append([]byte{0, 33}, make([]byte, 33)...),
		"low-order key": append([]byte{0, 32}, make([]byte, 32)...),
		"cut":           {0, 32, 1, 2, 3},
	} {
		a, b := tcpPair(t)
		a.Write(send)
		if name == "cut" {
			a.Close()
		}
		if _, err := Handshake(b, priv, pub, false, 200*time.Millisecond); err == nil {
			t.Error(name, "accepted")
		}
	}
}

// Someone in the middle who alters any handshake message gets nothing.
func TestAlteredHandshake(t *testing.T) {
	ap, aP := key(t)
	bp, bP := key(t)
	for target, pos := range []int{5, 60, 40} {
		a, toA := tcpPair(t)
		toB, b := tcpPair(t)
		relay := func(from, to net.Conn, msg int) {
			body, err := readFrame(from, 1, 200)
			if err != nil {
				to.Close()
				return
			}
			if msg == target {
				body[pos] ^= 1
			}
			writeFrame(to, body)
		}
		go func() {
			relay(toA, toB, 0)
			relay(toB, toA, 1)
			relay(toA, toB, 2)
		}()
		errs := make(chan error, 2)
		go func() {
			_, err := Handshake(a, ap, aP, true, 300*time.Millisecond)
			errs <- err
		}()
		_, errB := Handshake(b, bp, bP, false, 300*time.Millisecond)
		errA := <-errs
		if errB == nil {
			t.Error("responder accepted altered message", target+1)
		}
		if target < 2 && errA == nil {
			t.Error("initiator accepted altered message", target+1)
		}
	}
}

func TestFingerprint(t *testing.T) {
	a := Fingerprint(make([]byte, 32))
	if len(a) != 39 || a == Fingerprint(append(make([]byte, 31), 1)) {
		t.Fatal(a)
	}
}
