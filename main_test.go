package main

import (
	"fmt"
	"io"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/zxndmxn/encrypted-chat/internal/wire"
)

type screen struct {
	mu sync.Mutex
	b  strings.Builder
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

// pty returns both ends of a real terminal, so the kernel's own line handling
// is part of the test.
func pty(t *testing.T) (master, slave *os.File) {
	m, err := os.OpenFile("/dev/ptmx", os.O_RDWR|unix.O_NOCTTY, 0)
	if err != nil {
		t.Skip("no pseudo-terminal:", err)
	}
	if err := unix.IoctlSetPointerInt(int(m.Fd()), unix.TIOCSPTLCK, 0); err != nil {
		t.Fatal(err)
	}
	n, err := unix.IoctlGetInt(int(m.Fd()), unix.TIOCGPTN)
	if err != nil {
		t.Fatal(err)
	}
	s, err := os.OpenFile(fmt.Sprintf("/dev/pts/%d", n), os.O_RDWR|unix.O_NOCTTY, 0)
	if err != nil {
		t.Fatal(err)
	}
	go io.Copy(io.Discard, m) // the echo
	t.Cleanup(func() { s.Close(); m.Close() })
	return m, s
}

func next(t *testing.T, ch <-chan string) string {
	t.Helper()
	select {
	case s := <-ch:
		return s
	case <-time.After(3 * time.Second):
		t.Fatal("no line")
		return ""
	}
}

// The terminal cuts a long line without saying so. It must be refused, not sent
// with its end missing.
func TestTerminalLineNeverSentCutShort(t *testing.T) {
	m, s := pty(t)
	out := &screen{}
	ch := lines(s, out)
	whole := strings.Repeat("a", maxTyped)
	go func() {
		for _, n := range []int{maxTyped + 1, wire.MaxText, 10000} {
			io.WriteString(m, strings.Repeat("x", n)+"\n")
		}
		io.WriteString(m, whole+"\n")
	}()
	if got := next(t, ch); got != whole {
		t.Fatalf("sent a line of %d bytes", len(got))
	}
	if n := strings.Count(out.String(), "not sent"); n != 3 {
		t.Fatalf("refused %d lines, want 3:\n%s", n, out)
	}
}

// Input that is not a terminal is not cut, so the full message size applies.
func TestPipedLineLimit(t *testing.T) {
	out := &screen{}
	full := strings.Repeat("a", wire.MaxText)
	ch := lines(strings.NewReader(strings.Repeat("b", wire.MaxText+1)+"\n"+strings.Repeat("c", 3*wire.MaxText)+"\n"+full+"\nlast"), out)
	if next(t, ch) != full || next(t, ch) != "last" {
		t.Fatal("wrong lines")
	}
	if n := strings.Count(out.String(), "not sent"); n != 2 {
		t.Fatal(n)
	}
}
