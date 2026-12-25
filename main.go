// Command encrypted-chat is a two-person encrypted terminal chat.
package main

import (
	"bufio"
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"

	"golang.org/x/sys/unix"

	"github.com/zxndmxn/encrypted-chat/internal/chat"
	"github.com/zxndmxn/encrypted-chat/internal/store"
	"github.com/zxndmxn/encrypted-chat/internal/wire"
)

const version = "0.3.0"

const usage = `usage:
  encrypted-chat id                              show your fingerprint
  encrypted-chat listen  --peer NAME [--addr :7777]
  encrypted-chat connect --peer NAME HOST:PORT
  encrypted-chat forget  NAME                    remove a saved key
  encrypted-chat version

Keys are kept in $ENCRYPTED_CHAT_DIR, or encrypted-chat in your config folder.
Exit codes: 0 ok, 1 error, 2 usage, 3 key changed or not accepted, 4 connection lost.
`

var errUsage = errors.New("usage")

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM, syscall.SIGHUP)
	defer stop()
	err := run(ctx, os.Args[1:], os.Stdin, os.Stdout)
	switch {
	case err == nil:
		return
	case errors.Is(err, errUsage):
		fmt.Fprint(os.Stderr, usage)
		os.Exit(2)
	}
	fmt.Fprintln(os.Stderr, "encrypted-chat:", err)
	switch {
	case errors.Is(err, chat.ErrKeyChanged), errors.Is(err, chat.ErrRejected):
		os.Exit(3)
	case errors.Is(err, chat.ErrLost):
		os.Exit(4)
	}
	os.Exit(1)
}

func dataDir() (string, error) {
	if d := os.Getenv("ENCRYPTED_CHAT_DIR"); d != "" {
		return d, nil
	}
	d, err := os.UserConfigDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(d, "encrypted-chat"), nil
}

func run(ctx context.Context, args []string, stdin io.Reader, out io.Writer) error {
	if len(args) == 0 {
		return errUsage
	}
	cmd, args := args[0], args[1:]
	fs := flag.NewFlagSet(cmd, flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	var peer, addr string
	switch cmd {
	case "version", "--version":
		fmt.Fprintln(out, "encrypted-chat", version)
		return nil
	case "help", "-h", "--help":
		fmt.Fprint(out, usage)
		return nil
	case "listen":
		fs.StringVar(&peer, "peer", "", "")
		fs.StringVar(&addr, "addr", ":7777", "")
	case "connect":
		fs.StringVar(&peer, "peer", "", "")
	case "id", "forget":
	default:
		return errUsage
	}
	want := map[string]int{"id": 0, "listen": 0, "connect": 1, "forget": 1}[cmd]
	if err := fs.Parse(args); err != nil || fs.NArg() != want {
		return errUsage
	}
	if cmd == "forget" {
		peer = fs.Arg(0)
	}
	if cmd != "id" && !store.ValidName(peer) {
		return fmt.Errorf("a name is needed: letters, digits, . _ - (up to 32), as in --peer alex")
	}

	dir, err := dataDir()
	if err != nil {
		return err
	}
	st, err := store.Open(dir)
	if err != nil {
		return err
	}
	if cmd == "forget" {
		if err := st.Forget(peer); err != nil {
			return err
		}
		fmt.Fprintf(out, "forgot %s; you will be asked to verify them again\n", peer)
		return nil
	}
	priv, pub, created, err := st.Identity()
	if err != nil {
		return err
	}
	if created {
		fmt.Fprintf(out, "*** made your identity key in %s\n", dir)
	}
	if cmd == "id" {
		fmt.Fprintln(out, wire.Fingerprint(pub))
		return nil
	}

	cfg := &chat.Config{Store: st, Priv: priv, Pub: pub, Peer: peer, In: lines(stdin, out), Out: out, T: chat.Default}
	if cmd == "connect" {
		return cfg.Connect(ctx, fs.Arg(0))
	}
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return err
	}
	fmt.Fprintf(out, "*** listening on %s for %s. Your fingerprint: %s\n", ln.Addr(), peer, wire.Fingerprint(pub))
	return cfg.Listen(ctx, ln)
}

// A Linux terminal in line mode keeps 4095 bytes of a line and silently drops
// the rest. A line that reaches that length may have been cut, so it cannot be
// told from a whole one.
const maxTyped = 4094

func isTerminal(r io.Reader) bool {
	f, ok := r.(*os.File)
	if !ok {
		return false
	}
	_, err := unix.IoctlGetTermios(int(f.Fd()), unix.TCGETS)
	return err == nil
}

// lines reads what the user types. A line too long to send is refused whole,
// never split into several messages or sent cut short.
func lines(r io.Reader, out io.Writer) <-chan string {
	max := wire.MaxText
	if isTerminal(r) {
		max = maxTyped
	}
	ch := make(chan string)
	go func() {
		defer close(ch)
		br := bufio.NewReaderSize(r, wire.MaxText+2)
		long := false
		for {
			b, err := br.ReadSlice('\n')
			if errors.Is(err, bufio.ErrBufferFull) {
				long = true
				continue
			}
			n := len(b)
			if n > 0 && b[n-1] == '\n' {
				b = b[:n-1]
			}
			if long || len(b) > max {
				fmt.Fprintf(out, "*** not sent: longer than %d bytes. Send it in parts.\n", max)
				long = false
			} else if n > 0 {
				ch <- string(b)
			}
			if err != nil {
				return
			}
		}
	}()
	return ch
}
