package chat

import (
	"context"
	"net"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/zxndmxn/encrypted-chat/internal/wire"
)

// from dials addr with a chosen source address and completes a handshake as a
// stranger, returning the connection and the stranger's own public key. All of 127.0.0.0/8 is loopback on Linux.
func from(t *testing.T, ip, addr string) (*wire.Conn, []byte) {
	t.Helper()
	s := newPerson(t, "x")
	d := net.Dialer{LocalAddr: &net.TCPAddr{IP: net.ParseIP(ip)}, Timeout: time.Second}
	nc, err := d.Dial("tcp", addr)
	if err != nil {
		t.Skip("cannot dial from a second loopback address:", err)
	}
	t.Cleanup(func() { nc.Close() })
	conn, err := wire.Handshake(nc, s.cfg.Priv, s.cfg.Pub, true, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	return conn, s.cfg.Pub
}

// One machine must not be able to push the real person out of the line while
// the listener is still deciding, or to bury the screen in notices.
func TestOneAddressCannotFlushTheQueue(t *testing.T) {
	ctx := context.Background()
	a, b := newPerson(t, "bob"), newPerson(t, "alice")
	a.cfg.T.Idle, b.cfg.T.Idle = 3*time.Second, 3*time.Second
	addr := a.listen(ctx)
	from(t, "127.0.0.2", addr)
	a.sees(`Type "yes"`)
	b.connect(ctx, addr)
	a.sees("is waiting")
	for range 3 * maxWaiting {
		from(t, "127.0.0.2", addr)
	}
	time.Sleep(200 * time.Millisecond)
	if n := strings.Count(a.out.String(), "is waiting"); n != 1 {
		t.Errorf("%d waiting notices", n)
	}
	// Refuse strangers until the real person is shown.
	for i := 1; !strings.Contains(a.out.String(), wire.Fingerprint(b.cfg.Pub)); i++ {
		if i > 4 {
			t.Fatalf("the real peer was pushed out or buried:\n%s", a.out.String())
		}
		a.types("no")
		time.Sleep(500 * time.Millisecond)
	}
}

// Someone who connects and leaves while waiting must not be asked about later.
func TestDepartedStrangerIsNotPrompted(t *testing.T) {
	ctx := context.Background()
	a, b := newPerson(t, "bob"), newPerson(t, "alice")
	addr := a.listen(ctx)
	from(t, "127.0.0.2", addr)
	a.sees(`Type "yes"`)
	gone, gonePub := from(t, "127.0.0.3", addr)
	a.sees("is waiting")
	gone.Close()
	b.connect(ctx, addr)
	time.Sleep(200 * time.Millisecond)
	a.types("no")
	a.sees(wire.Fingerprint(b.cfg.Pub))
	if strings.Contains(a.out.String(), wire.Fingerprint(gonePub)) {
		t.Fatal("asked about someone who had already left")
	}
}

// A flood of connections must leave no goroutines behind.
func TestFloodLeavesNothingRunning(t *testing.T) {
	before := runtime.NumGoroutine()
	ctx, cancel := context.WithCancel(context.Background())
	a, b := newPerson(t, "bob"), newPerson(t, "alice")
	a.cfg.Store.Trust("bob", b.cfg.Pub)
	b.cfg.Store.Trust("alice", a.cfg.Pub)
	addr := a.listen(ctx)
	done := make(chan struct{})
	for range 16 {
		go func() {
			defer func() { done <- struct{}{} }()
			for i := range 25 {
				c, err := net.Dial("tcp", addr)
				if err != nil {
					return
				}
				if i%2 == 0 {
					c.Write([]byte{0xff, 0xff, 1})
				}
				c.Close()
			}
		}()
	}
	for range 10 {
		c, _ := from(t, "127.0.0.2", addr)
		c.Close()
	}
	b.connect(context.Background(), addr)
	b.sees("connected to alice")
	for range 16 {
		<-done
	}
	cancel()
	a.ends(nil)
	b.ends(nil)
	for end := time.Now().Add(3 * time.Second); runtime.NumGoroutine() > before+2; time.Sleep(20 * time.Millisecond) {
		if time.Now().After(end) {
			buf := make([]byte, 1<<16)
			t.Fatalf("%d goroutines, started with %d:\n%s", runtime.NumGoroutine(), before, buf[:runtime.Stack(buf, true)])
		}
	}
}
