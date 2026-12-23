// Package store keeps the only two things written to disk: this computer's
// identity key and the public keys of people already verified.
package store

import (
	"bufio"
	"bytes"
	"crypto/ecdh"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"syscall"
)

const (
	keyFile   = "identity.key"
	peersFile = "known_peers"
	lockFile  = "lock"
	maxFile   = 1 << 20
)

// ErrKeyChanged means a saved name already belongs to a different key.
var ErrKeyChanged = errors.New("a different key is already saved under that name")

var nameRE = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,31}$`)

// ValidName reports whether name can be used for a saved peer.
func ValidName(name string) bool { return nameRE.MatchString(name) }

// Store is a directory private to the current user.
type Store struct{ dir string }

// Open creates the directory if needed and refuses one others can write to.
func Open(dir string) (*Store, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	fi, err := os.Stat(dir)
	if err != nil {
		return nil, err
	}
	if fi.Mode().Perm()&0o022 != 0 {
		return nil, fmt.Errorf("%s can be written by others; run: chmod 700 %q", dir, dir)
	}
	if !ownedByUs(fi) {
		return nil, fmt.Errorf("%s belongs to another user", dir)
	}
	return &Store{dir}, nil
}

func ownedByUs(fi fs.FileInfo) bool {
	st, ok := fi.Sys().(*syscall.Stat_t)
	return ok && int(st.Uid) == os.Geteuid()
}

// readPrivate reads a file only if it is a plain file, ours, not a symbolic or
// hard link, and closed to everyone else.
func readPrivate(path string) ([]byte, error) {
	// O_NOFOLLOW refuses symlinks; O_NONBLOCK keeps a FIFO from hanging us.
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if errors.Is(err, syscall.ELOOP) {
		return nil, fmt.Errorf("refusing %s: it is a symbolic link", path)
	}
	if err != nil {
		return nil, err
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return nil, err
	}
	switch {
	case !fi.Mode().IsRegular():
		return nil, fmt.Errorf("refusing %s: not a regular file", path)
	case !ownedByUs(fi):
		return nil, fmt.Errorf("refusing %s: it belongs to another user", path)
	case fi.Sys().(*syscall.Stat_t).Nlink > 1:
		return nil, fmt.Errorf("refusing %s: it has more than one hard link", path)
	case fi.Mode().Perm()&0o077 != 0:
		return nil, fmt.Errorf("refusing %s: others can access it (mode %04o); run: chmod 600 %q", path, fi.Mode().Perm(), path)
	}
	b, err := io.ReadAll(io.LimitReader(f, maxFile+1))
	if err == nil && len(b) > maxFile {
		err = fmt.Errorf("refusing %s: too large", path)
	}
	return b, err
}

// Identity returns the private and public key, creating them on first use.
// An existing file is never overwritten, even if it is damaged.
func (s *Store) Identity() (priv, pub []byte, created bool, err error) {
	// Locked so that two first runs cannot see a half-written key.
	unlock, err := s.lock()
	if err != nil {
		return nil, nil, false, err
	}
	defer unlock()
	path := filepath.Join(s.dir, keyFile)
	b, err := readPrivate(path)
	if errors.Is(err, fs.ErrNotExist) {
		created, err = createKey(path)
		if err == nil {
			b, err = readPrivate(path)
		}
	}
	if err != nil {
		return nil, nil, false, err
	}
	priv, err = hex.DecodeString(strings.TrimSpace(string(b)))
	if err != nil || len(priv) != 32 {
		return nil, nil, false, fmt.Errorf("%s is damaged; it was not changed. Move it away to make a new key", path)
	}
	k, err := ecdh.X25519().NewPrivateKey(priv)
	if err != nil {
		return nil, nil, false, err
	}
	return priv, k.PublicKey().Bytes(), created, nil
}

func createKey(path string) (bool, error) {
	k, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return false, err
	}
	// O_EXCL: fails rather than replacing anything, including a dangling link.
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if errors.Is(err, fs.ErrExist) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	_, err = fmt.Fprintf(f, "%x\n", k.Bytes())
	if err == nil {
		err = f.Sync()
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	return err == nil, err
}

func (s *Store) peers() (map[string][]byte, error) {
	m := map[string][]byte{}
	path := filepath.Join(s.dir, peersFile)
	b, err := readPrivate(path)
	if errors.Is(err, fs.ErrNotExist) {
		return m, nil
	}
	if err != nil {
		return nil, err
	}
	sc := bufio.NewScanner(bytes.NewReader(b))
	for line := 1; sc.Scan(); line++ {
		name, key, ok := strings.Cut(sc.Text(), " ")
		k, err := hex.DecodeString(key)
		if !ok || !ValidName(name) || err != nil || len(k) != 32 || m[name] != nil {
			// Fail closed: skipping a line would silently forget a person.
			return nil, fmt.Errorf("%s line %d is damaged", path, line)
		}
		m[name] = k
	}
	return m, sc.Err()
}

// Lookup returns the key saved for name (nil if none) and any other names that
// already use key.
func (s *Store) Lookup(name string, key []byte) (saved []byte, others []string, err error) {
	m, err := s.peers()
	if err != nil {
		return nil, nil, err
	}
	for n, k := range m {
		if n != name && bytes.Equal(k, key) {
			others = append(others, n)
		}
	}
	sort.Strings(others)
	return m[name], others, nil
}

func (s *Store) lock() (unlock func(), err error) {
	f, err := os.OpenFile(filepath.Join(s.dir, lockFile), os.O_RDWR|os.O_CREATE|syscall.O_NOFOLLOW, 0o600)
	if err != nil {
		return nil, err
	}
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX); err != nil {
		f.Close()
		return nil, err
	}
	return func() { f.Close() }, nil
}

func (s *Store) update(change func(map[string][]byte) error) error {
	unlock, err := s.lock()
	if err != nil {
		return err
	}
	defer unlock()
	m, err := s.peers()
	if err != nil {
		return err
	}
	if err := change(m); err != nil {
		return err
	}
	names := make([]string, 0, len(m))
	for n := range m {
		names = append(names, n)
	}
	sort.Strings(names)
	tmp, err := os.CreateTemp(s.dir, peersFile+".*") // created 0600
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	for _, n := range names {
		if _, err := fmt.Fprintf(tmp, "%s %x\n", n, m[n]); err != nil {
			tmp.Close()
			return err
		}
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), filepath.Join(s.dir, peersFile))
}

// Trust saves key for name. It never replaces a different key.
func (s *Store) Trust(name string, key []byte) error {
	if !ValidName(name) || len(key) != 32 {
		return errors.New("invalid name or key")
	}
	return s.update(func(m map[string][]byte) error {
		if old := m[name]; old != nil && !bytes.Equal(old, key) {
			return ErrKeyChanged
		}
		m[name] = key
		return nil
	})
}

// Forget removes a saved peer.
func (s *Store) Forget(name string) error {
	return s.update(func(m map[string][]byte) error {
		if m[name] == nil {
			return fmt.Errorf("no saved peer named %q", name)
		}
		delete(m, name)
		return nil
	})
}
