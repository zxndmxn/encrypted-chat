// Package wire is the network protocol: a Noise XX handshake done by
// github.com/flynn/noise, then length-prefixed encrypted frames.
package wire

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
	"sync"
	"time"

	"github.com/flynn/noise"
)

// Frame types.
const (
	Accept byte = 1 // "I verified you"
	Msg    byte = 2
	Ping   byte = 3
	Bye    byte = 4
)

const (
	prologue = "encrypted-chat/1"
	// MaxText is the longest chat message, in bytes.
	MaxText  = 4096
	padBlock = 256
	header   = 3 // type + 2-byte length
	tagLen   = 16
	maxPlain = (header + MaxText + padBlock - 1) / padBlock * padBlock
	// MaxFrame is the largest frame accepted from the network.
	MaxFrame = maxPlain + tagLen
	// Exact sizes of the three XX messages with empty payloads.
	hs1, hs2, hs3 = 32, 96, 64
)

var suite = noise.NewCipherSuite(noise.DH25519, noise.CipherChaChaPoly, noise.HashSHA256)

// Fingerprint is what two people compare: 128 bits of a hash of a public key.
func Fingerprint(pub []byte) string {
	sum := sha256.Sum256(append([]byte("encrypted-chat fingerprint v1"), pub...))
	h := strings.ToUpper(hex.EncodeToString(sum[:16]))
	var g []string
	for i := 0; i < len(h); i += 4 {
		g = append(g, h[i:i+4])
	}
	return strings.Join(g, " ")
}

// Conn is an established encrypted session.
type Conn struct {
	c       net.Conn
	PeerKey []byte

	wmu          sync.Mutex
	send, recv   *noise.CipherState
	writeTimeout time.Duration
}

func writeFrame(c net.Conn, body []byte) error {
	b := binary.BigEndian.AppendUint16(make([]byte, 0, 2+len(body)), uint16(len(body)))
	_, err := c.Write(append(b, body...))
	return err
}

// readFrame checks the announced length before reading or allocating the body.
func readFrame(c net.Conn, min, max int) ([]byte, error) {
	var l [2]byte
	if _, err := io.ReadFull(c, l[:]); err != nil {
		return nil, err
	}
	n := int(binary.BigEndian.Uint16(l[:]))
	if n < min || n > max {
		return nil, fmt.Errorf("bad frame size %d", n)
	}
	b := make([]byte, n)
	if _, err := io.ReadFull(c, b); err != nil {
		if errors.Is(err, io.EOF) {
			err = io.ErrUnexpectedEOF
		}
		return nil, err
	}
	return b, nil
}

// Handshake runs Noise XX over c. The whole exchange must finish within limit.
// On success PeerKey is a key the other side has proved it holds; whether that
// is the right person is for the caller to decide.
func Handshake(c net.Conn, priv, pub []byte, initiator bool, limit time.Duration) (*Conn, error) {
	if err := c.SetDeadline(time.Now().Add(limit)); err != nil {
		return nil, err
	}
	hs, err := noise.NewHandshakeState(noise.Config{
		CipherSuite:   suite,
		Pattern:       noise.HandshakeXX,
		Initiator:     initiator,
		Prologue:      []byte(prologue),
		StaticKeypair: noise.DHKey{Private: priv, Public: pub},
	})
	if err != nil {
		return nil, err
	}
	var cs1, cs2 *noise.CipherState
	write := func() error {
		var out []byte
		if out, cs1, cs2, err = hs.WriteMessage(nil, nil); err != nil {
			return err
		}
		return writeFrame(c, out)
	}
	read := func(size int) error {
		in, err := readFrame(c, size, size)
		if err != nil {
			return err
		}
		_, cs1, cs2, err = hs.ReadMessage(nil, in)
		return err
	}
	steps := []func() error{
		func() error { return read(hs1) },
		write,
		func() error { return read(hs3) },
	}
	if initiator {
		steps = []func() error{write, func() error { return read(hs2) }, write}
	}
	for _, step := range steps {
		if err := step(); err != nil {
			return nil, fmt.Errorf("handshake: %w", err)
		}
	}
	if cs1 == nil || cs2 == nil {
		return nil, errors.New("handshake did not finish")
	}
	if err := c.SetDeadline(time.Time{}); err != nil {
		return nil, err
	}
	s := &Conn{c: c, PeerKey: append([]byte(nil), hs.PeerStatic()...), send: cs1, recv: cs2, writeTimeout: limit}
	if !initiator {
		s.send, s.recv = cs2, cs1
	}
	return s, nil
}

// Write encrypts one frame. The plaintext is padded to a multiple of 256 bytes.
func (s *Conn) Write(typ byte, text []byte) error {
	if len(text) > MaxText {
		return errors.New("message too long")
	}
	plain := make([]byte, (header+len(text)+padBlock-1)/padBlock*padBlock)
	plain[0] = typ
	binary.BigEndian.PutUint16(plain[1:], uint16(len(text)))
	copy(plain[header:], text)

	s.wmu.Lock()
	defer s.wmu.Unlock()
	sealed, err := s.send.Encrypt(nil, nil, plain)
	if err != nil {
		return err
	}
	if err := s.c.SetWriteDeadline(time.Now().Add(s.writeTimeout)); err != nil {
		return err
	}
	return writeFrame(s.c, sealed)
}

// Read returns the next frame. The whole frame must arrive within idle. Any
// error means the session is over: Noise counts messages, so a replayed,
// reordered, dropped or altered frame fails to decrypt.
// Read must not be called from two goroutines.
func (s *Conn) Read(idle time.Duration) (byte, []byte, error) {
	if err := s.c.SetReadDeadline(time.Now().Add(idle)); err != nil {
		return 0, nil, err
	}
	sealed, err := readFrame(s.c, padBlock+tagLen, MaxFrame)
	if err != nil {
		return 0, nil, err
	}
	plain, err := s.recv.Decrypt(nil, nil, sealed)
	if err != nil {
		return 0, nil, errors.New("a message failed to decrypt (changed or replayed)")
	}
	if len(plain)%padBlock != 0 {
		return 0, nil, errors.New("badly formed message")
	}
	typ, n := plain[0], int(binary.BigEndian.Uint16(plain[1:]))
	if typ < Accept || typ > Bye || n > MaxText || header+n > len(plain) || (typ != Msg && n != 0) {
		return 0, nil, errors.New("badly formed message")
	}
	return typ, plain[header : header+n], nil
}

// CloseWrite ends our half of the connection.
func (s *Conn) CloseWrite() {
	if t, ok := s.c.(interface{ CloseWrite() error }); ok {
		t.CloseWrite()
	}
}

// Close closes the connection.
func (s *Conn) Close() error { return s.c.Close() }
