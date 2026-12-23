// Package wire is the network protocol: an ML-KEM-768 exchange, then a Noise
// XXpsk3 handshake done by github.com/flynn/noise with the ML-KEM secret as the
// pre-shared key, then length-prefixed encrypted frames. A recorded session is
// safe unless both X25519 and ML-KEM-768 are broken. Who the peer is rests on
// X25519 alone.
package wire

import (
	"crypto/mlkem"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
	"sync"
	"syscall"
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
	version = "encrypted-chat/2"
	// MaxText is the longest chat message, in bytes.
	MaxText  = 4096
	padBlock = 256
	header   = 3 // type + 2-byte length
	tagLen   = 16
	maxPlain = (header + MaxText + padBlock - 1) / padBlock * padBlock
	// MaxFrame is the largest frame accepted from the network.
	MaxFrame = maxPlain + tagLen
	// Exact sizes on the wire, in order. First the two ML-KEM messages.
	kemKey  = mlkem.EncapsulationKeySize768 // 1184
	kemText = mlkem.CiphertextSize768       // 1088
	// Then XXpsk3 with empty payloads. In a PSK handshake the first "e" also
	// sets a key, so message 1 carries a tag and is 48 bytes, not 32.
	hs1, hs2, hs3 = 48, 96, 64
	// The first frame a v0.1 connecting side sends.
	oldHello = 32
)

// ErrOldPeer means the other side speaks the v0.1 protocol. There is no
// fallback: it has to be updated.
var ErrOldPeer = errors.New("update needed: the other side runs encrypted-chat v0.1, which this version will not talk to")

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

type sizeError int

func (n sizeError) Error() string { return fmt.Sprintf("bad frame size %d", int(n)) }

// readFrame checks the announced length before reading or allocating the body.
func readFrame(c net.Conn, min, max int) ([]byte, error) {
	var l [2]byte
	if _, err := io.ReadFull(c, l[:]); err != nil {
		return nil, err
	}
	n := int(binary.BigEndian.Uint16(l[:]))
	if n < min || n > max {
		return nil, sizeError(n)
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

// kemInitiator sends a fresh public key and recovers the secret from the reply.
// The private key exists only for this call.
func kemInitiator(c net.Conn) (secret, key, text []byte, err error) {
	dk, err := mlkem.GenerateKey768()
	if err != nil {
		return nil, nil, nil, err
	}
	key = dk.EncapsulationKey().Bytes()
	if err = writeFrame(c, key); err == nil {
		text, err = readFrame(c, kemText, kemText)
	}
	// A v0.1 listener sees a first frame of the wrong size and hangs up.
	if errors.Is(err, io.EOF) || errors.Is(err, syscall.ECONNRESET) || errors.Is(err, syscall.EPIPE) {
		err = fmt.Errorf("the other side closed during setup; if they run encrypted-chat v0.1, update needed: %w", err)
	}
	if err != nil {
		return nil, nil, nil, err
	}
	secret, err = dk.Decapsulate(text)
	return secret, key, text, err
}

// kemResponder reads the public key and replies with a new secret's ciphertext.
func kemResponder(c net.Conn) (secret, key, text []byte, err error) {
	key, err = readFrame(c, kemKey, kemKey)
	if n := sizeError(0); errors.As(err, &n) && n == oldHello {
		err = ErrOldPeer
	}
	if err != nil {
		return nil, nil, nil, err
	}
	ek, err := mlkem.NewEncapsulationKey768(key)
	if err != nil {
		return nil, nil, nil, err
	}
	secret, text = ek.Encapsulate()
	return secret, key, text, writeFrame(c, text)
}

// Handshake runs the ML-KEM exchange and then Noise XXpsk3 over c. The whole
// of it must finish within limit. On success PeerKey is a key the other side has proved it holds; whether that
// is the right person is for the caller to decide.
func Handshake(c net.Conn, priv, pub []byte, initiator bool, limit time.Duration) (*Conn, error) {
	if err := c.SetDeadline(time.Now().Add(limit)); err != nil {
		return nil, err
	}
	kem := kemResponder
	if initiator {
		kem = kemInitiator
	}
	secret, key, text, err := kem(c)
	if err != nil {
		return nil, fmt.Errorf("handshake: %w", err)
	}
	// Binding both ML-KEM messages means a change to either fails the handshake.
	prologue := append(append([]byte(version), key...), text...)
	s, err := noiseHandshake(c, priv, pub, initiator, prologue, secret)
	if err != nil {
		return nil, err
	}
	if err := c.SetDeadline(time.Time{}); err != nil {
		return nil, err
	}
	s.writeTimeout = limit
	return s, nil
}

func noiseHandshake(c net.Conn, priv, pub []byte, initiator bool, prologue, psk []byte) (*Conn, error) {
	hs, err := noise.NewHandshakeState(noise.Config{
		CipherSuite:           suite,
		Pattern:               noise.HandshakeXX,
		Initiator:             initiator,
		Prologue:              prologue,
		PresharedKey:          psk,
		PresharedKeyPlacement: 3,
		StaticKeypair:         noise.DHKey{Private: priv, Public: pub},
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
	s := &Conn{c: c, PeerKey: append([]byte(nil), hs.PeerStatic()...), send: cs1, recv: cs2}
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
