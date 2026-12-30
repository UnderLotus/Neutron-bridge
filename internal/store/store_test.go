package store

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"runtime"
	"sync"
	"testing"
)

func TestStoreRoundTripAndPermissions(t *testing.T) {
	dir := t.TempDir()
	s := New(dir)

	want := SessionRecord{
		UID:           "uid-1",
		AccessToken:   "acc-1",
		RefreshToken:  "ref-1",
		PrimaryKeyID:  "key-1",
		SaltedKeyPass: []byte("salted-pass-31-bytes-0123456789"),
	}
	pw, err := s.Save("alice", want)
	if err != nil {
		t.Fatalf("Save: %v", err)
	}

	if runtime.GOOS != "windows" {
		info, err := os.Stat(s.Path())
		if err != nil {
			t.Fatalf("Stat: %v", err)
		}
		if got := info.Mode().Perm(); got != 0o600 {
			t.Fatalf("permissions = %o, want 0600", got)
		}
	}

	raw, err := os.ReadFile(s.Path())
	if err != nil {
		t.Fatalf("ReadFile: %v", err)
	}
	for _, secret := range []string{"acc-1", "ref-1", "salted-pass-31-bytes"} {
		if bytes.Contains(raw, []byte(secret)) {
			t.Fatalf("sessions.json leaked plaintext secret %q", secret)
		}
	}

	got, key, err := s.Load("alice", pw)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if got.UID != want.UID || got.RefreshToken != want.RefreshToken || string(got.SaltedKeyPass) != string(want.SaltedKeyPass) {
		t.Fatalf("Load mismatch: got %+v, want %+v", got, want)
	}

	_, badPw, err := GenerateBridgeKey()
	if err != nil {
		t.Fatalf("GenerateBridgeKey: %v", err)
	}
	if _, _, err := s.Load("alice", badPw); !errors.Is(err, ErrBadPassword) {
		t.Fatalf("wrong password err = %v, want ErrBadPassword", err)
	}
	if _, _, err := s.Load("missing", pw); !errors.Is(err, ErrNotFound) {
		t.Fatalf("missing user err = %v, want ErrNotFound", err)
	}

	digest := KeyDigest(key)
	if !VerifyKeyDigest(pw, digest) {
		t.Fatalf("VerifyKeyDigest returned false for valid password")
	}
	if VerifyKeyDigest(badPw, digest) {
		t.Fatalf("VerifyKeyDigest returned true for invalid password")
	}

	removed, err := s.Remove("alice")
	if err != nil || !removed {
		t.Fatalf("Remove = (%v, %v), want (true, nil)", removed, err)
	}
	users, err := s.ListUsernames()
	if err != nil || len(users) != 0 {
		t.Fatalf("ListUsernames = (%v, %v), want empty", users, err)
	}
}

func TestStoreConcurrentTokenRotation(t *testing.T) {
	dir := t.TempDir()
	s := New(dir)

	pwAlice, err := s.Save("alice", SessionRecord{UID: "u-a", AccessToken: "a0", RefreshToken: "r0"})
	if err != nil {
		t.Fatal(err)
	}
	pwBob, err := s.Save("bob", SessionRecord{UID: "u-b", AccessToken: "b0", RefreshToken: "rb0"})
	if err != nil {
		t.Fatal(err)
	}
	keyA, _ := ParseBridgePassword(pwAlice)
	keyB, _ := ParseBridgePassword(pwBob)

	var wg sync.WaitGroup
	for i := 1; i <= 15; i++ {
		wg.Add(2)
		go func(n int) {
			defer wg.Done()
			if err := s.UpdateTokens("alice", keyA, "u-a", fmt.Sprintf("a%d", n), fmt.Sprintf("r%d", n)); err != nil {
				t.Errorf("alice UpdateTokens(%d): %v", n, err)
			}
		}(i)
		go func(n int) {
			defer wg.Done()
			if err := s.UpdateTokens("bob", keyB, "u-b", fmt.Sprintf("b%d", n), fmt.Sprintf("rb%d", n)); err != nil {
				t.Errorf("bob UpdateTokens(%d): %v", n, err)
			}
		}(i)
	}
	wg.Wait()

	if _, _, err := s.Load("alice", pwAlice); err != nil {
		t.Fatalf("alice Load after concurrent rotation: %v", err)
	}
	if _, _, err := s.Load("bob", pwBob); err != nil {
		t.Fatalf("bob Load after concurrent rotation: %v", err)
	}
}

func TestDirLockExclusive(t *testing.T) {
	dir := t.TempDir()
	l1, err := AcquireLock(dir)
	if err != nil {
		t.Fatalf("first AcquireLock: %v", err)
	}
	if _, err := AcquireLock(dir); !errors.Is(err, ErrLocked) {
		t.Fatalf("second AcquireLock err = %v, want ErrLocked", err)
	}
	if err := l1.Release(); err != nil {
		t.Fatalf("Release: %v", err)
	}
	l2, err := AcquireLock(dir)
	if err != nil {
		t.Fatalf("AcquireLock after release: %v", err)
	}
	_ = l2.Release()
}
