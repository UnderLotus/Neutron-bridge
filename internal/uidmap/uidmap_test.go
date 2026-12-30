package uidmap

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestUIDStabilityAndReturningMessage(t *testing.T) {
	dir := t.TempDir()
	frozen := func() time.Time { return time.Unix(1_700_000_000, 0) }

	s, err := OpenWithClock(dir, "Alice@Proton.me", frozen)
	if err != nil {
		t.Fatal(err)
	}

	uids, v1, err := s.AssignBatch("0", []string{"m1", "m2"})
	if err != nil {
		t.Fatal(err)
	}
	if uids[0] != 1 || uids[1] != 2 || v1 != 1_700_000_000 {
		t.Fatalf("got uids=%v v=%d, want [1 2] 1700000000", uids, v1)
	}
	if got := s.UIDNext("0"); got != 3 {
		t.Fatalf("UIDNext = %d, want 3", got)
	}

	s2, err := OpenWithClock(dir, "Alice@Proton.me", frozen)
	if err != nil {
		t.Fatal(err)
	}
	uids2, v2, err := s2.AssignBatch("0", []string{"m1", "m2", "m3"})
	if err != nil {
		t.Fatal(err)
	}
	if uids2[0] != 1 || uids2[1] != 2 || uids2[2] != 3 || v2 != v1 {
		t.Fatalf("reloaded got uids=%v v=%d, want [1 2 3] %d", uids2, v2, v1)
	}

	if err := s2.Forget("0", "m2"); err != nil {
		t.Fatal(err)
	}
	uids3, _, err := s2.AssignBatch("0", []string{"m2"})
	if err != nil {
		t.Fatal(err)
	}
	if uids3[0] != 4 {
		t.Fatalf("returning m2 got UID %d, want 4", uids3[0])
	}
}

func TestUIDValidityAdvancesWithFrozenClockAndRollback(t *testing.T) {
	dir := t.TempDir()
	now := time.Unix(1_700_000_000, 0)
	clock := func() time.Time { return now }

	s1, err := OpenWithClock(dir, "alice", clock)
	if err != nil {
		t.Fatal(err)
	}
	_, v1, err := s1.AssignBatch("0", []string{"m1"})
	if err != nil {
		t.Fatal(err)
	}

	if err := os.Remove(filepath.Join(dir, "uidmap-alice.json")); err != nil {
		t.Fatal(err)
	}
	now = time.Unix(1_600_000_000, 0)

	s2, err := OpenWithClock(dir, "alice", clock)
	if err != nil {
		t.Fatal(err)
	}
	uids, v2, err := s2.AssignBatch("0", []string{"m99"})
	if err != nil {
		t.Fatal(err)
	}
	if v2 <= v1 {
		t.Fatalf("UIDValidity did not advance after uidmap delete + clock rollback: v1=%d v2=%d", v1, v2)
	}
	if uids[0] != 1 {
		t.Fatalf("rebuilt folder UID = %d, want 1", uids[0])
	}

	v3, err := s2.ResetFolder("0")
	if err != nil {
		t.Fatal(err)
	}
	if v3 <= v2 {
		t.Fatalf("ResetFolder UIDValidity did not advance: v2=%d v3=%d", v2, v3)
	}
}

func TestFailedPersistDoesNotCommitInMemory(t *testing.T) {
	dir := t.TempDir()
	frozen := func() time.Time { return time.Unix(1_700_000_000, 0) }
	s, err := OpenWithClock(dir, "alice", frozen)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := s.AssignBatch("0", []string{"m1"}); err != nil {
		t.Fatal(err)
	}

	mapPath := filepath.Join(dir, "uidmap-alice.json")
	if err := os.Remove(mapPath); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(mapPath, 0o700); err != nil {
		t.Fatal(err)
	}

	if _, _, err := s.AssignBatch("0", []string{"m2"}); err == nil {
		t.Fatal("expected AssignBatch to fail when mapPath is blocked by directory")
	}
	if _, _, err := s.AssignBatch("0", []string{"m2"}); err == nil {
		t.Fatal("retry of failed AssignBatch falsely succeeded without persisting!")
	}
	if _, ok := s.Lookup("0", "m2"); ok {
		t.Fatal("failed AssignBatch leaked m2 into in-memory Lookup")
	}

	if err := s.Forget("0", "m1"); err == nil {
		t.Fatal("expected Forget to fail when mapPath is blocked")
	}
	if err := s.Forget("0", "m1"); err == nil {
		t.Fatal("retry of failed Forget falsely succeeded!")
	}
	if _, ok := s.Lookup("0", "m1"); !ok {
		t.Fatal("failed Forget removed m1 from in-memory Lookup")
	}

	if err := os.Remove(mapPath); err != nil {
		t.Fatal(err)
	}
	uids, _, err := s.AssignBatch("0", []string{"m2"})
	if err != nil || uids[0] != 2 {
		t.Fatalf("recovered AssignBatch = (%v, %v), want ([2], nil)", uids, err)
	}
	reopened, err := OpenWithClock(dir, "alice", frozen)
	if err != nil {
		t.Fatal(err)
	}
	if u, ok := reopened.Lookup("0", "m2"); !ok || u != 2 {
		t.Fatalf("reopened Lookup(m2) = (%d, %v), want (2, true)", u, ok)
	}
}

func TestApplyFolderChangesAtomicCommitOnDiskFailure(t *testing.T) {
	dir := t.TempDir()
	s, err := Open(dir, "alice")
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := s.AssignBatch("8", []string{"m1", "m2"}); err != nil {
		t.Fatal(err)
	}

	// Replace mapPath with a directory so atomic rename fails cross-platform (including Windows).
	mapPath := filepath.Join(dir, "uidmap-alice.json")
	savedBytes, err := os.ReadFile(mapPath)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(mapPath); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(mapPath, 0o700); err != nil {
		t.Fatal(err)
	}

	if _, _, err := s.ApplyFolderChanges("8", []string{"m1"}, []string{"m1", "m3"}, 2, nil); err == nil {
		t.Fatal("expected ApplyFolderChanges to fail when mapPath is a directory")
	}
	if u, ok := s.Lookup("8", "m1"); !ok || u != 1 {
		t.Fatalf("in-memory m1 after failed atomic commit = (%d, %v), want (1, true)", u, ok)
	}
	if _, ok := s.Lookup("8", "m3"); ok {
		t.Fatal("in-memory m3 should not exist after failed commit")
	}

	if err := os.Remove(mapPath); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(mapPath, savedBytes, 0o600); err != nil {
		t.Fatal(err)
	}
	uids, _, err := s.ApplyFolderChanges("8", []string{"m1"}, []string{"m1", "m3"}, 2, nil)
	if err != nil {
		t.Fatalf("ApplyFolderChanges after recovery: %v", err)
	}
	if len(uids) != 2 || uids[0] != 3 || uids[1] != 4 {
		t.Fatalf("assigned UIDs = %v, want [3 4]", uids)
	}
	reopened, err := Open(dir, "alice")
	if err != nil {
		t.Fatal(err)
	}
	if u1, _ := reopened.Lookup("8", "m1"); u1 != 3 {
		t.Fatalf("reopened m1 = %d, want 3", u1)
	}
	if u2, _ := reopened.Lookup("8", "m2"); u2 != 2 {
		t.Fatalf("reopened m2 = %d, want 2", u2)
	}
	if u3, _ := reopened.Lookup("8", "m3"); u3 != 4 {
		t.Fatalf("reopened m3 = %d, want 4", u3)
	}
}
