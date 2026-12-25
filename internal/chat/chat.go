// Package chat decides who to talk to and runs the conversation.
package chat

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/zxndmxn/encrypted-chat/internal/store"
	"github.com/zxndmxn/encrypted-chat/internal/wire"
)

var (
	// ErrKeyChanged means a saved person presented a different key.
	ErrKeyChanged = errors.New("peer key changed")
	// ErrRejected means the user did not accept the fingerprint.
	ErrRejected = errors.New("fingerprint not accepted")
	// ErrLost means the connection ended without an authenticated goodbye.
	ErrLost = errors.New("connection lost")
)

// Timeouts are the limits on a silent or slow peer.
type Timeouts struct {
	Handshake time.Duration // whole handshake
	Ping      time.Duration // how often we send keepalives
	Idle      time.Duration // silence that ends a session
	Confirm   time.Duration // for both people to accept
	Goodbye   time.Duration // waiting for the other side to close
}

// Default are the limits used by the program.
var Default = Timeouts{
	Handshake: 10 * time.Second,
	Ping:      15 * time.Second,
	Idle:      45 * time.Second,
	Confirm:   2 * time.Minute,
	Goodbye:   2 * time.Second,
}

const (
	maxPending      = 32 // handshakes in progress
	maxPendingPerIP = 4
	maxWaiting      = 8 // finished handshakes waiting their turn
	maxWaitingPerIP = 2
)

// Config is one run of listen or connect.
type Config struct {
	Store     *store.Store
	Priv, Pub []byte
	Peer      string        // the name this person is saved under
	In        <-chan string // lines typed by the user; closed at end of input
	Out       io.Writer
	T         Timeouts

	lastAlarm time.Time
}

type event struct {
	typ  byte
	text []byte
	err  error
}

// session is a connection that has finished the handshake.
type session struct {
	conn   *wire.Conn
	from   string
	events chan event
	done   chan struct{}
	once   sync.Once
	ip     string
	dead   atomic.Bool // the other side has gone
}

func (c *Config) start(conn *wire.Conn, from string) *session {
	ip, _, _ := net.SplitHostPort(from)
	s := &session{conn: conn, from: from, ip: ip, events: make(chan event, 16), done: make(chan struct{})}
	go func() {
		for {
			typ, text, err := conn.Read(c.T.Idle)
			if err == nil && typ == wire.Ping {
				continue
			}
			if err != nil || typ == wire.Bye {
				s.dead.Store(true)
			}
			select {
			case s.events <- event{typ, text, err}:
			case <-s.done:
				return
			}
			if err != nil || typ == wire.Bye {
				return
			}
		}
	}()
	go func() {
		t := time.NewTicker(c.T.Ping)
		defer t.Stop()
		for {
			select {
			case <-t.C:
				if conn.Write(wire.Ping, nil) != nil {
					return
				}
			case <-s.done:
				return
			}
		}
	}()
	return s
}

func (s *session) close() {
	s.once.Do(func() {
		close(s.done)
		s.conn.Close()
	})
}

// goodbye sends an authenticated bye and waits briefly for the other side, so
// that closing does not throw away data still in flight.
func (c *Config) goodbye(s *session) {
	defer s.close()
	if s.conn.Write(wire.Bye, nil) != nil {
		return
	}
	s.conn.CloseWrite()
	deadline := time.After(c.T.Goodbye)
	for {
		select {
		case ev := <-s.events:
			if ev.err != nil || ev.typ == wire.Bye {
				return
			}
		case <-deadline:
			return
		}
	}
}

func (c *Config) say(format string, a ...any) { fmt.Fprintf(c.Out, "*** "+format+"\n", a...) }

// alarm is printed at most once in 10 seconds, so that a stranger who keeps
// reconnecting cannot scroll everything else away.
func (c *Config) alarm(saved, got []byte, from string) {
	if time.Since(c.lastAlarm) < 10*time.Second {
		return
	}
	c.lastAlarm = time.Now()
	c.say("!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!")
	c.say("WARNING: THE KEY FOR %q HAS CHANGED. CONNECTION CLOSED.", c.Peer)
	c.say("Someone may be in the middle, or pretending to be %s.", c.Peer)
	c.say("saved key: %s", wire.Fingerprint(saved))
	c.say("new key:   %s  (from %s)", wire.Fingerprint(got), from)
	c.say("If %s really has a new key, confirm that in person or by phone,", c.Peer)
	c.say("then run: encrypted-chat forget %s", c.Peer)
	c.say("!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!")
}

// Connect dials addr and chats with whoever proves to be c.Peer.
func (c *Config) Connect(ctx context.Context, addr string) error {
	d := net.Dialer{Timeout: c.T.Handshake}
	nc, err := d.DialContext(ctx, "tcp", addr)
	if err != nil {
		return err
	}
	conn, err := wire.Handshake(nc, c.Priv, c.Pub, true, c.T.Handshake)
	if err != nil {
		nc.Close()
		return err
	}
	arrivals := make(chan *session, 1)
	arrivals <- c.start(conn, nc.RemoteAddr().String())
	return c.run(ctx, arrivals, false, func() {})
}

// Listen waits on ln for c.Peer and chats. If the chat is cut, rather than ended
// by either person, it waits on the same address again: by then the peer's key
// is saved, so only that key gets back in without being asked about. ln is
// closed before Listen returns.
func (c *Config) Listen(ctx context.Context, ln net.Listener) error {
	addr := ln.Addr().String()
	for {
		err := c.listenOnce(ctx, ln)
		if !errors.Is(err, ErrLost) {
			return err
		}
		if ln, err = net.Listen("tcp", addr); err != nil {
			return fmt.Errorf("%w, and could not listen again: %v", ErrLost, err)
		}
		c.say("waiting for %s to connect again; /quit or Ctrl-D to stop", c.Peer)
	}
}

// listenOnce serves one chat. Connections that fail or are refused do not stop
// it.
func (c *Config) listenOnce(ctx context.Context, ln net.Listener) error {
	arrivals := make(chan *session)
	g := &gate{open: map[net.Conn]pending{}}
	stopped := make(chan struct{})
	var once sync.Once
	// stop refuses everyone else, once a chat has begun or we are leaving.
	stop := func() {
		once.Do(func() {
			close(stopped)
			ln.Close()
			g.closeAll()
		})
	}
	defer stop()

	var logMu sync.Mutex
	var lastLog, lastOld time.Time
	failed := make(chan string, 1)
	go func() {
		for {
			nc, err := ln.Accept()
			if err != nil {
				select {
				case <-stopped:
					return
				default:
				}
				// For example, out of file descriptors: back off and go on.
				time.Sleep(100 * time.Millisecond)
				if errors.Is(err, net.ErrClosed) {
					return
				}
				continue
			}
			g.add(nc)
			go func() {
				conn, err := wire.Handshake(nc, c.Priv, c.Pub, false, c.T.Handshake)
				if !g.remove(nc) || err != nil {
					nc.Close()
					logMu.Lock()
					defer logMu.Unlock()
					if err == nil {
						return
					}
					// An old version is worth its own message, with its own
					// limit so that junk cannot hide it.
					last, why := &lastLog, "failed the handshake"
					if errors.Is(err, wire.ErrOldPeer) {
						last, why = &lastOld, "was refused. "+wire.ErrOldPeer.Error()
					}
					if time.Since(*last) > 5*time.Second {
						*last = time.Now()
						select {
						case failed <- fmt.Sprintf("a connection from %s %s", nc.RemoteAddr(), why):
						default:
						}
					}
					return
				}
				s := c.start(conn, nc.RemoteAddr().String())
				select {
				case arrivals <- s:
				case <-stopped:
					s.close()
				}
			}()
		}
	}()

	merged := make(chan *session)
	go func() {
		for {
			select {
			case s := <-arrivals:
				select {
				case merged <- s:
				case <-stopped:
					s.close()
					return
				}
			case what := <-failed:
				c.say("%s; still listening", what)
			case <-stopped:
				return
			}
		}
	}()
	return c.run(ctx, merged, true, stop)
}

// run is the single loop that owns all state: who we are talking to, who is
// waiting, and whether both people have accepted.
func (c *Config) run(ctx context.Context, arrivals <-chan *session, listening bool, stopListening func()) error {
	var (
		cur                       *session
		waiting                   []*session
		localOK, remoteOK, chatOn bool
		prompts                   int
		answer                    string
		refused                   = map[string]bool{}
		timer                     = time.NewTimer(time.Hour)
	)
	timer.Stop()
	if _, _, err := c.Store.Lookup(c.Peer, c.Pub); err != nil {
		return err
	}
	defer timer.Stop()
	defer func() {
		if cur != nil {
			cur.close()
		}
		for _, s := range waiting {
			s.close()
		}
	}()

	// check returns false, after warning, if s must not be talked to.
	check := func(s *session) (bool, error) {
		saved, _, err := c.Store.Lookup(c.Peer, s.conn.PeerKey)
		if err != nil {
			return false, err
		}
		if saved != nil && !bytes.Equal(saved, s.conn.PeerKey) {
			c.alarm(saved, s.conn.PeerKey, s.from)
			return false, ErrKeyChanged
		}
		return true, nil
	}

	accept := func() error {
		localOK = true
		if err := cur.conn.Write(wire.Accept, nil); err != nil {
			return fmt.Errorf("%w: %v", ErrLost, err)
		}
		return nil
	}

	begin := func() {
		if !chatOn && localOK && remoteOK {
			chatOn = true
			timer.Stop()
			stopListening()
			for _, s := range waiting {
				s.close()
			}
			waiting = nil
			c.say("connected to %s. Type to chat; /quit or Ctrl-D to leave.", c.Peer)
		}
	}

	// offer makes s the current connection.
	offer := func(s *session) error {
		ok, err := check(s)
		if !ok {
			s.close()
			return err
		}
		cur, localOK, remoteOK = s, false, false
		timer.Reset(c.T.Confirm)
		saved, others, err := c.Store.Lookup(c.Peer, s.conn.PeerKey)
		if err != nil {
			return err
		}
		if saved != nil {
			c.say("%s from %s: key matches the one you verified before", c.Peer, s.from)
			if err := accept(); err != nil {
				return err
			}
			c.say("waiting for %s to accept you", c.Peer)
			return nil
		}
		prompts++
		answer = "yes"
		if prompts > 1 {
			// A "yes" typed for an earlier connection must not accept this one.
			answer = fmt.Sprintf("yes %d", prompts)
		}
		// Throw away anything typed before this question was asked.
		for drained := false; !drained; {
			select {
			case _, open := <-c.In:
				drained = !open
			default:
				drained = true
			}
		}
		c.say("new connection from %s. You have not verified this person.", s.from)
		if len(others) > 0 {
			c.say("note: this same key is already saved as %s", strings.Join(others, ", "))
		}
		c.say("YOUR fingerprint:  %s", wire.Fingerprint(c.Pub))
		c.say("THEIR fingerprint: %s", wire.Fingerprint(s.conn.PeerKey))
		c.say("Compare both with %s in person or by phone, not through this chat.", c.Peer)
		c.say("Type %q if they match, or \"no\".", answer)
		return nil
	}

	// drop ends the current connection. A listener moves on to the next one;
	// a connecting run ends with err.
	drop := func(err error) error {
		cur.close()
		cur = nil
		timer.Stop()
		if !listening {
			return err
		}
		for len(waiting) > 0 && cur == nil {
			s := waiting[0]
			waiting = waiting[1:]
			if refused[string(s.conn.PeerKey)] || s.dead.Load() {
				s.close()
				continue
			}
			if err := offer(s); err != nil {
				if cur != nil {
					cur.close()
					cur = nil
				} else if !errors.Is(err, ErrKeyChanged) {
					return err
				}
			}
		}
		if cur == nil {
			c.say("still listening")
		}
		return nil
	}

	for {
		var events chan event
		if cur != nil {
			events = cur.events
		}
		select {
		case <-ctx.Done():
			if cur != nil {
				c.goodbye(cur)
			}
			return nil

		case s := <-arrivals:
			switch {
			case chatOn || refused[string(s.conn.PeerKey)]:
				s.close()
			case cur == nil:
				if err := offer(s); err != nil {
					if !listening || (cur == nil && !errors.Is(err, ErrKeyChanged)) {
						return err
					}
					if cur != nil {
						if err := drop(err); err != nil {
							return err
						}
					}
				}
			default:
				if ok, _ := check(s); !ok {
					s.close()
					continue
				}
				quiet := len(waiting) > 0
				waiting = enqueue(waiting, s)
				// Said once per queue, so that it cannot be used to scroll the
				// fingerprints off the screen.
				if !quiet {
					c.say("another connection from %s is waiting", s.from)
				}
			}

		case <-timer.C:
			if cur == nil || chatOn {
				continue
			}
			c.say("gave up: both sides did not accept in time")
			if err := drop(ErrLost); err != nil {
				return err
			}

		case ev := <-events:
			switch {
			case ev.err != nil:
				if chatOn {
					c.say("CONNECTION LOST: %s", describe(ev.err))
					c.say("%s did not say goodbye; your last messages may not have arrived", c.Peer)
					return ErrLost
				}
				c.say("connection ended before the chat started: %s", describe(ev.err))
				if err := drop(ErrLost); err != nil {
					return err
				}
			case ev.typ == wire.Bye:
				cur.conn.Write(wire.Bye, nil)
				cur.close()
				if chatOn {
					c.say("%s left the chat", c.Peer)
					return nil
				}
				c.say("the other side closed before the chat started")
				if err := drop(ErrLost); err != nil {
					return err
				}
			case ev.typ == wire.Accept && !remoteOK:
				remoteOK = true
				begin()
				if !chatOn {
					c.say("the other side accepted; your turn")
				}
			case ev.typ == wire.Msg && chatOn:
				fmt.Fprintf(c.Out, "%s> %s\n", c.Peer, Sanitize(ev.text))
			default:
				c.say("protocol violation; closing")
				if chatOn {
					return ErrLost
				}
				if err := drop(ErrLost); err != nil {
					return err
				}
			}

		case line, open := <-c.In:
			if !open || strings.TrimSpace(line) == "/quit" {
				if cur != nil {
					c.goodbye(cur)
				}
				c.say("bye")
				return nil
			}
			switch {
			case chatOn:
				if line == "" {
					continue
				}
				if len(line) > wire.MaxText {
					c.say("not sent: longer than %d bytes", wire.MaxText)
					continue
				}
				if err := cur.conn.Write(wire.Msg, []byte(line)); err != nil {
					c.say("CONNECTION LOST: %s", describe(err))
					c.say("that message may not have arrived")
					return ErrLost
				}
			case cur != nil && !localOK:
				switch strings.ToLower(strings.TrimSpace(line)) {
				case answer:
					// Look again: another run may have saved a key meanwhile.
					if err := c.Store.Trust(c.Peer, cur.conn.PeerKey); err != nil {
						if errors.Is(err, store.ErrKeyChanged) {
							c.say("not saved: %v", err)
							if err := drop(ErrKeyChanged); err != nil {
								return err
							}
							continue
						}
						return err
					}
					c.say("saved %s", c.Peer)
					if err := accept(); err != nil {
						if err := drop(err); err != nil {
							return err
						}
						continue
					}
					begin()
					if !chatOn {
						c.say("waiting for %s to accept you", c.Peer)
					}
				case "no":
					c.say("not accepted; nothing saved")
					refused[string(cur.conn.PeerKey)] = true
					c.goodbye(cur)
					if err := drop(ErrRejected); err != nil {
						return err
					}
				default:
					c.say("type %q or \"no\"", answer)
				}
			default:
				c.say("not connected yet; that was not sent")
			}
		}
	}
}

// enqueue adds s to the line. It drops those who have left, and makes room at
// the expense of the newcomer's own address first, so that one machine cannot
// push everyone else out.
func enqueue(waiting []*session, s *session) []*session {
	var keep []*session
	same := 0
	for _, w := range waiting {
		if w.dead.Load() {
			w.close()
			continue
		}
		if w.ip == s.ip {
			same++
		}
		keep = append(keep, w)
	}
	evict := -1
	if same >= maxWaitingPerIP {
		for i, w := range keep {
			if w.ip == s.ip {
				evict = i
				break
			}
		}
	} else if len(keep) >= maxWaiting {
		evict = 0
	}
	if evict >= 0 {
		keep[evict].close()
		keep = append(keep[:evict], keep[evict+1:]...)
	}
	return append(keep, s)
}

// describe turns a network error into a short line without addresses.
func describe(err error) string {
	var ne net.Error
	switch {
	case errors.Is(err, io.EOF), errors.Is(err, io.ErrUnexpectedEOF):
		return "the connection was cut"
	case errors.As(err, &ne) && ne.Timeout():
		return "the other side went silent"
	}
	var op *net.OpError
	if errors.As(err, &op) {
		return op.Err.Error()
	}
	return err.Error()
}

type pending struct {
	ip  string
	seq uint64
}

// gate bounds handshakes in progress. When full, the oldest is dropped rather
// than the newest refused, so idle strangers cannot shut everyone else out.
type gate struct {
	mu     sync.Mutex
	open   map[net.Conn]pending
	seq    uint64
	closed bool
}

func (g *gate) add(c net.Conn) {
	ip, _, _ := net.SplitHostPort(c.RemoteAddr().String())
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.closed {
		c.Close()
		return
	}
	var all, same []net.Conn
	for o, p := range g.open {
		all = append(all, o)
		if p.ip == ip {
			same = append(same, o)
		}
	}
	evict := func(list []net.Conn) {
		sort.Slice(list, func(i, j int) bool { return g.open[list[i]].seq < g.open[list[j]].seq })
		list[0].Close()
		delete(g.open, list[0])
	}
	if len(same) >= maxPendingPerIP {
		evict(same)
	} else if len(all) >= maxPending {
		evict(all)
	}
	g.seq++
	g.open[c] = pending{ip, g.seq}
}

// remove reports whether c was still wanted.
func (g *gate) remove(c net.Conn) bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	_, ok := g.open[c]
	delete(g.open, c)
	return ok
}

func (g *gate) closeAll() {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.closed = true
	for c := range g.open {
		c.Close()
		delete(g.open, c)
	}
}
