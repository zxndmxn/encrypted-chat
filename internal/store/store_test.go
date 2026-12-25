package store

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"testing"
)

func open(t *testing.T) (*Store, string) {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "d")
	s, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	return s, dir
}

func TestIdentityIsStableAndPrivate(t *testing.T) {
	s, dir := open(t)
	_, pub, created, err := s.Identity()
	if err != nil || !created {
		t.Fatal(err, created)
	}
	_, again, created, err := s.Identity()
	if err != nil || created || !bytes.Equal(pub, again) {
		t.Fatal("key changed between runs", err)
	}
	fi, err := os.Stat(filepath.Join(dir, keyFile))
	if err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatal(fi.Mode(), err)
	}
}

func TestConcurrentFirstRunMakesOneKey(t *testing.T) {
	s, _ := open(t)
	var wg sync.WaitGroup
	got := make([][]byte, 8)
	for i := range got {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, pub, _, err := s.Identity()
			if err != nil {
				t.Error(err)
			}
			got[i] = pub
		}()
	}
	wg.Wait()
	for _, p := range got {
		if !bytes.Equal(p, got[0]) {
			t.Fatal("two different keys")
		}
	}
}

func TestUnsafeKeyFilesRefused(t *testing.T) {
	good := strings.Repeat("11", 32) + "\n"
	cases := map[string]func(path, other string) error{
		"symlink": func(p, o string) error {
			os.WriteFile(o, []byte(good), 0o600)
			return os.Symlink(o, p)
		},
		"dangling symlink": func(p, o string) error { return os.Symlink(o, p) },
		"hard link": func(p, o string) error {
			os.WriteFile(o, []byte(good), 0o600)
			return os.Link(o, p)
		},
		"group readable": func(p, o string) error {
			os.WriteFile(p, []byte(good), 0o600)
			return os.Chmod(p, 0o640)
		},
		"world readable": func(p, o string) error {
			os.WriteFile(p, []byte(good), 0o600)
			return os.Chmod(p, 0o604)
		},
		"fifo":      func(p, o string) error { return syscall.Mkfifo(p, 0o600) },
		"directory": func(p, o string) error { return os.Mkdir(p, 0o700) },
		"empty":     func(p, o string) error { return os.WriteFile(p, nil, 0o600) },
		"damaged":   func(p, o string) error { return os.WriteFile(p, []byte("junk"), 0o600) },
	}
	for name, make := range cases {
		t.Run(name, func(t *testing.T) {
			s, dir := open(t)
			p, o := filepath.Join(dir, keyFile), filepath.Join(dir, "other")
			if err := make(p, o); err != nil {
				t.Fatal(err)
			}
			before, _ := os.Lstat(p)
			if _, _, _, err := s.Identity(); err == nil {
				t.Fatal("accepted")
			}
			after, err := os.Lstat(p)
			if err != nil || !os.SameFile(before, after) || before.Size() != after.Size() || before.Mode() != after.Mode() {
				t.Fatal("the refused file was changed")
			}
			if name == "dangling symlink" {
				if _, err := os.Stat(o); err == nil {
					t.Fatal("wrote through the link")
				}
			}
		})
	}
}

func TestWritableDirRefused(t *testing.T) {
	dir := t.TempDir()
	os.Chmod(dir, 0o777)
	if _, err := Open(dir); err == nil {
		t.Fatal("accepted")
	}
}

func TestTrustNeverReplaces(t *testing.T) {
	s, dir := open(t)
	a, b := bytes.Repeat([]byte{1}, 32), bytes.Repeat([]byte{2}, 32)
	if err := s.Trust("alex", a); err != nil {
		t.Fatal(err)
	}
	if err := s.Trust("alex", b); !errors.Is(err, ErrKeyChanged) {
		t.Fatal("replaced", err)
	}
	if got, _, _ := s.Lookup("alex", b); !bytes.Equal(got, a) {
		t.Fatal("saved key changed")
	}
	if _, others, _ := s.Lookup("sam", a); len(others) != 1 || others[0] != "alex" {
		t.Fatal(others)
	}
	if err := s.Forget("alex"); err != nil {
		t.Fatal(err)
	}
	if err := s.Forget("alex"); err == nil {
		t.Fatal("forgot twice")
	}
	os.WriteFile(filepath.Join(dir, peersFile), []byte("alex nothex\n"), 0o600)
	if _, _, err := s.Lookup("alex", a); err == nil {
		t.Fatal("a damaged file must not read as 'unknown person'")
	}
}

func TestValidName(t *testing.T) {
	for _, n := range []string{"", "a b", "../x", "a\n", "-x", strings.Repeat("a", 33), "é"} {
		if ValidName(n) {
			t.Errorf("accepted %q", n)
		}
	}
}

// The saved keys decide who is trusted, so that file is held to the same rules
// as the private key.
func TestUnsafePeersFileRefused(t *testing.T) {
	line := "alex " + strings.Repeat("22", 32) + "\n"
	for name, make := range map[string]func(path, other string) error{
		"symlink": func(p, o string) error {
			os.WriteFile(o, []byte(line), 0o600)
			return os.Symlink(o, p)
		},
		"writable by others": func(p, o string) error {
			os.WriteFile(p, []byte(line), 0o600)
			return os.Chmod(p, 0o622)
		},
	} {
		s, dir := open(t)
		if err := make(filepath.Join(dir, peersFile), filepath.Join(dir, "other")); err != nil {
			t.Fatal(err)
		}
		if _, _, err := s.Lookup("alex", bytes.Repeat([]byte{1}, 32)); err == nil {
			t.Error(name, "was read")
		}
		if err := s.Trust("sam", bytes.Repeat([]byte{1}, 32)); err == nil {
			t.Error(name, "was rewritten")
		}
	}
}
