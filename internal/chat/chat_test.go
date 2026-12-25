package chat

import (
	"bytes"
	"context"
	"errors"
	"net"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/zxndmxn/encrypted-chat/internal/store"
	"github.com/zxndmxn/encrypted-chat/internal/wire"
)

var quick = Timeouts{
	Handshake: 500 * time.Millisecond,
	Ping:      50 * time.Millisecond,
	Idle:      400 * time.Millisecond,
	Confirm:   3 * time.Second,
	Goodbye:   300 * time.Millisecond,
}

type screen struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *screen) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}

func (s *screen) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.String()
}

type person struct {
	t    *testing.T
	cfg  *Config
	in   chan string
	out  *screen
	done chan error
}

func newPerson(t *testing.T, peer string) *person {
	st, err := store.Open(filepath.Join(t.TempDir(), "d"))
	if err != nil {
		t.Fatal(err)
	}
	priv, pub, _, err := st.Identity()
	if err != nil {
		t.Fatal(err)
	}
	p := &person{t: t, in: make(chan string), out: &screen{}, done: make(chan error, 1)}
	p.cfg = &Config{Store: st, Priv: priv, Pub: pub, Peer: peer, In: p.in, Out: p.out, T: quick}
	return p
}

// again gives the same identity a fresh screen and keyboard.
func (p *person) again() *person {
	q := &person{t: p.t, in: make(chan string), out: &screen{}, done: make(chan error, 1)}
	c := *p.cfg
	c.In, c.Out = q.in, q.out
	q.cfg = &c
	return q
}

func (p *person) listen(ctx context.Context) string {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		p.t.Fatal(err)
	}
	go func() { p.done <- p.cfg.Listen(ctx, ln) }()
	return ln.Addr().String()
}

func (p *person) connect(ctx context.Context, addr string) {
	go func() { p.done <- p.cfg.Connect(ctx, addr) }()
}

func (p *person) sees(s string) {
	p.t.Helper()
	for end := time.Now().Add(3 * time.Second); time.Now().Before(end); time.Sleep(5 * time.Millisecond) {
		if strings.Contains(p.out.String(), s) {
			return
		}
	}
	p.t.Fatalf("never saw %q in:\n%s", s, p.out.String())
}

func (p *person) types(s string) {
	p.t.Helper()
	select {
	case p.in <- s:
	case <-time.After(3 * time.Second):
		p.t.Fatalf("input not read; screen:\n%s", p.out.String())
	}
}

func (p *person) ends(want error) {
	p.t.Helper()
	select {
	case err := <-p.done:
		if !errors.Is(err, want) {
			p.t.Fatalf("ended with %v, want %v\n%s", err, want, p.out.String())
		}
	case <-time.After(3 * time.Second):
		p.t.Fatalf("did not end:\n%s", p.out.String())
	}
}

func (p *person) running() {
	p.t.Helper()
	select {
	case err := <-p.done:
		p.t.Fatalf("ended early: %v\n%s", err, p.out.String())
	default:
	}
}

func verify(a, b *person) {
	a.t.Helper()
	a.sees(`Type "yes"`)
	b.sees(`Type "yes"`)
	a.types("yes")
	b.types("yes")
	a.sees("connected to")
	b.sees("connected to")
}

func TestChatVerifyThenRemember(t *testing.T) {
	ctx := context.Background()
	a, b := newPerson(t, "bob"), newPerson(t, "alice")
	b.connect(ctx, a.listen(ctx))
	a.sees(wire.Fingerprint(b.cfg.Pub))
	b.sees(wire.Fingerprint(a.cfg.Pub))
	verify(a, b)
	a.types("hi bob")
	b.sees("alice> hi bob")
	b.types("hi alice")
	a.sees("bob> hi alice")
	time.Sleep(2 * quick.Idle) // keepalives hold an idle chat open
	a.running()
	b.types("/quit")
	b.ends(nil)
	a.sees("bob left the chat")
	a.ends(nil)

	a2, b2 := a.again(), b.again()
	b2.connect(ctx, a2.listen(ctx))
	a2.sees("connected to bob")
	b2.sees("connected to alice")
	if strings.Contains(a2.out.String()+b2.out.String(), `Type "yes`) {
		t.Fatal("asked to verify a known person again")
	}
	close(a2.in) // Ctrl-D
	a2.ends(nil)
	b2.ends(nil)
}

func TestNoMessagesBeforeBothAccept(t *testing.T) {
	ctx := context.Background()
	a, b := newPerson(t, "bob"), newPerson(t, "alice")
	b.connect(ctx, a.listen(ctx))
	a.sees(`Type "yes"`)
	b.sees(`Type "yes"`)
	a.types("yes")
	a.types("too early")
	a.sees("that was not sent")
	b.types("yes")
	b.sees("connected to")
	a.types("on time")
	b.sees("alice> on time")
	if strings.Contains(b.out.String(), "too early") {
		t.Fatal("sent before both accepted")
	}
}

func TestSayingNo(t *testing.T) {
	ctx := context.Background()
	a, b := newPerson(t, "bob"), newPerson(t, "alice")
	b.connect(ctx, a.listen(ctx))
	b.sees(`Type "yes"`)
	b.types("no")
	b.ends(ErrRejected)
	a.sees("still listening")
	a.running()
	if got, _, _ := b.cfg.Store.Lookup("alice", nil); got != nil {
		t.Fatal("saved a rejected key")
	}
}

// Both people hold an old key for the other.
func TestBothSidesChangedKey(t *testing.T) {
	ctx := context.Background()
	a, b := newPerson(t, "bob"), newPerson(t, "alice")
	old := bytes.Repeat([]byte{9}, 32)
	a.cfg.Store.Trust("bob", old)
	b.cfg.Store.Trust("alice", old)
	b.connect(ctx, a.listen(ctx))
	b.ends(ErrKeyChanged)
	a.sees(`THE KEY FOR "bob" HAS CHANGED`)
	b.sees(`THE KEY FOR "alice" HAS CHANGED`)
	a.running()
	for _, p := range []*person{a, b} {
		got, _, _ := p.cfg.Store.Lookup(p.cfg.Peer, nil)
		if !bytes.Equal(got, old) {
			t.Fatal("saved key was replaced")
		}
		if strings.Contains(p.out.String(), "connected to") {
			t.Fatal("chatted anyway")
		}
	}
}

func TestStrangersDoNotStopTheListener(t *testing.T) {
	ctx := context.Background()
	a, b := newPerson(t, "bob"), newPerson(t, "alice")
	a.cfg.Store.Trust("bob", b.cfg.Pub)
	b.cfg.Store.Trust("alice", a.cfg.Pub)
	addr := a.listen(ctx)

	// Idle sockets, more than the pending limits.
	for range 3 * maxPending {
		c, err := net.Dial("tcp", addr)
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
	}
	// Junk.
	j, _ := net.Dial("tcp", addr)
	j.Write([]byte("GET / HTTP/1.1\r\n\r\n"))
	j.Close()
	// A working client with the wrong key.
	m := newPerson(t, "alice")
	m.connect(ctx, addr)
	a.sees("HAS CHANGED")
	a.running()

	start := time.Now()
	b.connect(ctx, addr)
	b.sees("connected to alice")
	a.sees("connected to bob")
	if time.Since(start) > quick.Handshake {
		t.Fatal("the real peer had to wait for the strangers", time.Since(start))
	}
}

func TestListenerNamesAnOldVersion(t *testing.T) {
	a := newPerson(t, "bob")
	addr := a.listen(context.Background())
	j, _ := net.Dial("tcp", addr)
	j.Write([]byte("junk"))
	j.Close()
	a.sees("failed the handshake")
	old, _ := net.Dial("tcp", addr)
	defer old.Close()
	old.Write(append([]byte{4, 160}, make([]byte, 1184)...)) // a v0.2 client
	a.sees("update needed")
	a.running()
}

// Before anyone is verified a stranger can ask first; refusing them must lead
// to the real person, and a late "yes" must not accept the wrong one.
func TestTwoAtOnceUnverified(t *testing.T) {
	ctx := context.Background()
	a, b, m := newPerson(t, "bob"), newPerson(t, "alice"), newPerson(t, "alice")
	addr := a.listen(ctx)
	m.connect(ctx, addr)
	a.sees(wire.Fingerprint(m.cfg.Pub))
	b.connect(ctx, addr)
	a.sees("is waiting")
	a.types("no")
	a.sees(wire.Fingerprint(b.cfg.Pub))
	a.sees(`Type "yes 2"`)
	a.types("yes") // meant for the first one
	a.sees(`type "yes 2" or "no"`)
	if got, _, _ := a.cfg.Store.Lookup("bob", nil); got != nil {
		t.Fatal("a stale yes saved a key")
	}
	a.types("yes 2")
	b.types("yes")
	a.sees("connected to bob")
	b.sees("connected to alice")
}

func TestTwoAtOnceVerified(t *testing.T) {
	ctx := context.Background()
	for range 20 {
		a, b := newPerson(t, "bob"), newPerson(t, "alice")
		a.cfg.Store.Trust("bob", b.cfg.Pub)
		b.cfg.Store.Trust("alice", a.cfg.Pub)
		b2 := b.again()
		addr := a.listen(ctx)
		b.connect(ctx, addr)
		b2.connect(ctx, addr)
		a.sees("connected to bob")
		var winner, loser *person
		select {
		case <-b.done:
			winner, loser = b2, b
		case <-b2.done:
			winner, loser = b, b2
		case <-time.After(3 * time.Second):
			t.Fatal("both stayed")
		}
		winner.sees("connected to alice")
		if strings.Contains(loser.out.String(), "connected to") {
			t.Fatal("both thought they were connected:\n" + loser.out.String())
		}
		a.types("one")
		winner.sees("alice> one")
		a.types("/quit")
		a.ends(nil)
		winner.ends(nil)
	}
}

func TestEscapeCodesAndHugeInput(t *testing.T) {
	ctx := context.Background()
	a, b := newPerson(t, "bob"), newPerson(t, "alice")
	b.connect(ctx, a.listen(ctx))
	verify(a, b)
	a.types("\x1b[2J\x1b]0;x\x07\r*** fake\nline\u202e\u009b31m\xff")
	b.sees("fake")
	for _, r := range []string{"\x1b", "\x07", "\r", "\nline", "\u202e", "\u009b", "\xff"} {
		if strings.Contains(b.out.String(), r) {
			t.Errorf("%q reached the screen", r)
		}
	}
	a.types(strings.Repeat("x", wire.MaxText+1))
	a.sees("not sent: longer than")
	a.types("still here")
	b.sees("alice> still here")
}

// relay is someone on the path who can cut, freeze or damage traffic.
func relay(t *testing.T, to string) (addr string, cut, freeze func()) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	var mu sync.Mutex
	var conns []net.Conn
	frozen := make(chan struct{})
	pipe := func(dst, src net.Conn) {
		buf := make([]byte, 4096)
		for {
			n, err := src.Read(buf)
			select {
			case <-frozen:
				return // swallow everything, keep the sockets open
			default:
			}
			if n > 0 {
				dst.Write(buf[:n])
			}
			if err != nil {
				dst.(*net.TCPConn).CloseWrite()
				return
			}
		}
	}
	go func() {
		in, err := ln.Accept()
		if err != nil {
			return
		}
		out, err := net.Dial("tcp", to)
		if err != nil {
			return
		}
		mu.Lock()
		conns = []net.Conn{in, out}
		mu.Unlock()
		go pipe(out, in)
		go pipe(in, out)
	}()
	cut = func() {
		mu.Lock()
		defer mu.Unlock()
		for _, c := range conns {
			c.Close()
		}
	}
	// Also keeps the sockets referenced after a freeze. Otherwise the garbage
	// collector may close them, and "silent" turns into "reset".
	t.Cleanup(cut)
	return ln.Addr().String(), cut, func() { close(frozen) }
}

func TestCutAndSilent(t *testing.T) {
	for name, want := range map[string]string{"cut": "cut", "silent": "went silent"} {
		t.Run(name, func(t *testing.T) {
			ctx := context.Background()
			a, b := newPerson(t, "bob"), newPerson(t, "alice")
			addr, cut, freeze := relay(t, a.listen(ctx))
			b.connect(ctx, addr)
			verify(a, b)
			if name == "cut" {
				cut()
			} else {
				freeze()
			}
			for _, p := range []*person{a, b} {
				p.sees("CONNECTION LOST")
				p.sees("may not have arrived")
			}
			a.sees(want)
			b.ends(ErrLost)
			// The listener stays and waits for the same person.
			a.sees("waiting for bob to connect again")
			a.running()
		})
	}
}

// After a cut chat the listener takes the same key back without asking, and
// still turns away any other.
func TestListenerWaitsForTheSamePersonAgain(t *testing.T) {
	ctx := context.Background()
	a, b := newPerson(t, "bob"), newPerson(t, "alice")
	target := a.listen(ctx)
	addr, cut, _ := relay(t, target)
	b.connect(ctx, addr)
	verify(a, b)
	cut()
	b.ends(ErrLost)
	a.sees("waiting for bob to connect again")
	a.types("typed while nobody is there")
	a.sees("that was not sent")

	stranger := newPerson(t, "alice")
	stranger.connect(ctx, target)
	a.sees(`THE KEY FOR "bob" HAS CHANGED`)
	a.running()

	b2 := b.again()
	b2.connect(ctx, target)
	b2.sees("connected to alice")
	a.types("welcome back")
	b2.sees("alice> welcome back")
	if strings.Count(a.out.String(), `Type "yes`) != 1 || strings.Contains(b2.out.String(), "typed while nobody") {
		t.Fatal("asked again, or sent a line typed while alone")
	}
	// A goodbye is not a cut: the listener leaves.
	b2.types("/quit")
	b2.ends(nil)
	a.ends(nil)
}

func TestListenerCanQuitWhileWaitingAgain(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	a, b := newPerson(t, "bob"), newPerson(t, "alice")
	addr, cut, _ := relay(t, a.listen(ctx))
	b.connect(context.Background(), addr)
	verify(a, b)
	cut()
	a.sees("connect again")
	cancel()
	a.ends(nil)
}

// Someone in the middle running their own session with each side shows each
// person a fingerprint that is not the other's: that is what comparing catches.
func TestInTheMiddleIsVisible(t *testing.T) {
	ctx := context.Background()
	a, b := newPerson(t, "bob"), newPerson(t, "alice")
	asBob, asAlice := newPerson(t, "alice"), newPerson(t, "bob")
	asBob.connect(ctx, a.listen(ctx))
	b.connect(ctx, asAlice.listen(ctx))
	a.sees("THEIR fingerprint")
	b.sees("THEIR fingerprint")
	if strings.Contains(a.out.String(), wire.Fingerprint(b.cfg.Pub)) ||
		strings.Contains(b.out.String(), wire.Fingerprint(a.cfg.Pub)) {
		t.Fatal("middle is invisible")
	}
}

func TestInterrupt(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	a, b := newPerson(t, "bob"), newPerson(t, "alice")
	b.connect(ctx, a.listen(context.Background()))
	verify(a, b)
	cancel()
	b.ends(nil)
	a.sees("bob left the chat")
	a.ends(nil)
}

func TestConfirmTimeout(t *testing.T) {
	ctx := context.Background()
	a, b := newPerson(t, "bob"), newPerson(t, "alice")
	a.cfg.T.Confirm, b.cfg.T.Confirm = 200*time.Millisecond, 200*time.Millisecond
	b.connect(ctx, a.listen(ctx))
	b.ends(ErrLost)
	a.sees("still listening")
	a.running()
}

func TestSanitizeKeepsText(t *testing.T) {
	// The last three need a zero-width joiner or non-joiner.
	s := "héllo 世界 🔐 ok \U0001F468\u200d\U0001F469\u200d\U0001F467 \U0001F3F3\ufe0f\u200d\U0001F308 \u0645\u06cc\u200c\u0631\u0648\u0645"
	if Sanitize([]byte(s)) != s {
		t.Fatal(Sanitize([]byte(s)))
	}
}
