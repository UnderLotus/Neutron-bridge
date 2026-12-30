package uidmap

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/UnderLotus/Neutron-bridge/internal/store"
)

const currentVersion = 1

type FolderUIDs struct {
	UIDValidity uint32            `json:"uid_validity"`
	NextUID     uint32            `json:"next_uid"`
	MsgToUID    map[string]uint32 `json:"msg_to_uid"`
}

func (f *FolderUIDs) clone() *FolderUIDs {
	if f == nil {
		return nil
	}
	cp := &FolderUIDs{
		UIDValidity: f.UIDValidity,
		NextUID:     f.NextUID,
		MsgToUID:    make(map[string]uint32, len(f.MsgToUID)),
	}
	for k, v := range f.MsgToUID {
		cp.MsgToUID[k] = v
	}
	return cp
}

type mapFile struct {
	Version int                    `json:"version"`
	Folders map[string]*FolderUIDs `json:"folders"`
}

type validityFile struct {
	Version   int               `json:"version"`
	HighWater map[string]uint32 `json:"high_water"`
}

// Store keeps a separate durable UIDVALIDITY high-water mark so deleting uidmap
// never reuses an older UIDVALIDITY under clock rollback or same-second rebuilds.
// Invariant: persist mutations to disk before committing to in-memory state.
type Store struct {
	mu             sync.Mutex
	mapPath        string
	validityPath   string
	now            func() time.Time
	folders        map[string]*FolderUIDs
	highWater      map[string]uint32
	loadedFromDisk map[string]map[string]bool
}

func SanitizeName(name string) string {
	var sb strings.Builder
	for _, r := range strings.ToLower(strings.TrimSpace(name)) {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == '.' || r == '@' || r == '-' || r == '_' {
			sb.WriteRune(r)
		} else {
			sb.WriteByte('_')
		}
	}
	s := strings.TrimLeft(sb.String(), ".")
	if s == "" {
		return "default"
	}
	return s
}

func Open(dir, accountName string) (*Store, error) {
	return OpenWithClock(dir, accountName, time.Now)
}

func OpenWithClock(dir, accountName string, now func() time.Time) (*Store, error) {
	if now == nil {
		now = time.Now
	}
	s := &Store{
		now:            now,
		folders:        make(map[string]*FolderUIDs),
		highWater:      make(map[string]uint32),
		loadedFromDisk: make(map[string]map[string]bool),
	}
	if dir == "" {
		return s, nil
	}
	safe := SanitizeName(accountName)
	s.mapPath = filepath.Join(dir, "uidmap-"+safe+".json")
	s.validityPath = filepath.Join(dir, "uidvalidity-"+safe+".json")

	if err := s.load(); err != nil {
		return nil, err
	}
	return s, nil
}

func (s *Store) load() error {
	if data, err := os.ReadFile(s.validityPath); err == nil && len(strings.TrimSpace(string(data))) > 0 {
		var vf validityFile
		if err := json.Unmarshal(data, &vf); err != nil {
			return fmt.Errorf("parse %s: %w", s.validityPath, err)
		}
		if vf.HighWater != nil {
			s.highWater = vf.HighWater
		}
	} else if err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("read %s: %w", s.validityPath, err)
	}

	if data, err := os.ReadFile(s.mapPath); err == nil && len(strings.TrimSpace(string(data))) > 0 {
		var mf mapFile
		if err := json.Unmarshal(data, &mf); err != nil {
			return fmt.Errorf("parse %s: %w", s.mapPath, err)
		}
		if mf.Folders != nil {
			s.folders = mf.Folders
			for k, f := range s.folders {
				if f.MsgToUID == nil {
					f.MsgToUID = make(map[string]uint32)
				}
				if len(f.MsgToUID) > 0 {
					ids := make(map[string]bool, len(f.MsgToUID))
					for id := range f.MsgToUID {
						ids[id] = true
					}
					s.loadedFromDisk[k] = ids
				}
				if f.UIDValidity > s.highWater[k] {
					s.highWater[k] = f.UIDValidity
				}
			}
		}
	} else if err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("read %s: %w", s.mapPath, err)
	}
	return nil
}

func (s *Store) UIDValidity(folderKey string) (uint32, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	if f, ok := s.folders[folderKey]; ok && f.UIDValidity != 0 {
		return f.UIDValidity, nil
	}

	stagedFolders, stagedHW, f, dirtyVal, dirtyMap := s.stageFolderLocked(folderKey, false)
	if err := s.commitLocked(stagedFolders, stagedHW, dirtyVal, dirtyMap); err != nil {
		return 0, err
	}
	return f.UIDValidity, nil
}

func (s *Store) AssignBatch(folderKey string, msgIDs []string) (uids []uint32, uidValidity uint32, err error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	stagedFolders, stagedHW, f, dirtyVal, dirtyMap := s.stageFolderLocked(folderKey, false)
	uids = make([]uint32, len(msgIDs))
	for i, id := range msgIDs {
		if u, ok := f.MsgToUID[id]; ok {
			uids[i] = u
			continue
		}
		f.NextUID++
		if f.NextUID == 0 {
			f.NextUID = 1
		}
		f.MsgToUID[id] = f.NextUID
		uids[i] = f.NextUID
		dirtyMap = true
	}

	if err := s.commitLocked(stagedFolders, stagedHW, dirtyVal, dirtyMap); err != nil {
		return nil, 0, err
	}
	return uids, f.UIDValidity, nil
}

func (s *Store) Lookup(folderKey, msgID string) (uint32, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()

	f, ok := s.folders[folderKey]
	if !ok {
		return 0, false
	}
	u, ok := f.MsgToUID[msgID]
	return u, ok
}

func (s *Store) UIDNext(folderKey string) uint32 {
	s.mu.Lock()
	defer s.mu.Unlock()

	f, ok := s.folders[folderKey]
	if !ok {
		return 1
	}
	return f.NextUID + 1
}

func (s *Store) Forget(folderKey string, msgIDs ...string) error {
	if len(msgIDs) == 0 {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	existing, ok := s.folders[folderKey]
	if !ok {
		return nil
	}
	staged := existing.clone()
	dirty := false
	for _, id := range msgIDs {
		if _, exists := staged.MsgToUID[id]; exists {
			delete(staged.MsgToUID, id)
			dirty = true
		}
	}
	if !dirty {
		return nil
	}
	stagedFolders := s.cloneFoldersWithLocked(folderKey, staged)
	return s.commitLocked(stagedFolders, s.highWater, false, true)
}

// LoadedFromDiskIDs returns the subset of candidateIDs whose persisted UIDs were
// loaded from disk on Open and have not yet been verified by a cold folder load.
func (s *Store) LoadedFromDiskIDs(folderKey string, candidateIDs []string) []string {
	if len(candidateIDs) == 0 {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	diskIDs := s.loadedFromDisk[folderKey]
	if len(diskIDs) == 0 {
		return nil
	}
	var out []string
	for _, id := range candidateIDs {
		if diskIDs[id] {
			out = append(out, id)
		}
	}
	return out
}

// ForgetMatching removes each msgID only when its currently mapped UID matches
// expected[msgID], preventing an expunge of an old UID from erasing a newer reissue.
func (s *Store) ForgetMatching(folderKey string, expected map[string]uint32) error {
	if len(expected) == 0 {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	existing, ok := s.folders[folderKey]
	if !ok {
		return nil
	}
	staged := existing.clone()
	dirty := false
	for id, wantUID := range expected {
		if curUID, exists := staged.MsgToUID[id]; exists && curUID == wantUID {
			delete(staged.MsgToUID, id)
			dirty = true
		}
	}
	if !dirty {
		return nil
	}
	stagedFolders := s.cloneFoldersWithLocked(folderKey, staged)
	return s.commitLocked(stagedFolders, s.highWater, false, true)
}

// ForgetAcrossUnloaded removes msgIDs from every persisted folder NOT in loadedFolders
// in a single atomic commit so unloaded folders cannot reuse stale UIDs after an edit.
func (s *Store) ForgetAcrossUnloaded(loadedFolders map[string]bool, msgIDs ...string) error {
	if len(msgIDs) == 0 {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	dirty := false
	stagedFolders := make(map[string]*FolderUIDs, len(s.folders))
	for k, f := range s.folders {
		if loadedFolders[k] {
			stagedFolders[k] = f
			continue
		}
		var cp *FolderUIDs
		for _, id := range msgIDs {
			if _, exists := f.MsgToUID[id]; exists {
				if cp == nil {
					cp = f.clone()
				}
				delete(cp.MsgToUID, id)
				dirty = true
			}
		}
		if cp != nil {
			stagedFolders[k] = cp
		} else {
			stagedFolders[k] = f
		}
	}
	if !dirty {
		return nil
	}
	return s.commitLocked(stagedFolders, s.highWater, false, true)
}

// ApplyFolderChanges atomically applies removals, reissues, optional full-snapshot
// pruning (when presentSnapshot != nil), and monotonic UID assignment (> minUID)
// in a single durable disk commit before mutating in-memory state.
func (s *Store) ApplyFolderChanges(
	folderKey string,
	forgetIDs []string,
	assignIDs []string,
	minUID uint32,
	presentSnapshot map[string]bool,
) (uids []uint32, uidValidity uint32, err error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	stagedFolders, stagedHW, f, dirtyVal, dirtyMap := s.stageFolderLocked(folderKey, false)

	if presentSnapshot != nil {
		for id := range f.MsgToUID {
			if !presentSnapshot[id] {
				delete(f.MsgToUID, id)
				dirtyMap = true
			}
		}
	}
	for _, id := range forgetIDs {
		if _, exists := f.MsgToUID[id]; exists {
			delete(f.MsgToUID, id)
			dirtyMap = true
		}
	}

	if minUID > f.NextUID {
		f.NextUID = minUID
		dirtyMap = true
	}

	uids = make([]uint32, len(assignIDs))
	for i, id := range assignIDs {
		if u, ok := f.MsgToUID[id]; ok && u > minUID {
			uids[i] = u
			continue
		}
		f.NextUID++
		if f.NextUID == 0 {
			f.NextUID = 1
		}
		f.MsgToUID[id] = f.NextUID
		uids[i] = f.NextUID
		dirtyMap = true
	}

	if err := s.commitLocked(stagedFolders, stagedHW, dirtyVal, dirtyMap); err != nil {
		return nil, 0, err
	}
	if presentSnapshot != nil {
		delete(s.loadedFromDisk, folderKey)
	}
	return uids, f.UIDValidity, nil
}

// ReconcileAssign requires orderedIDs to be a complete folder snapshot; absent IDs are pruned.
func (s *Store) ReconcileAssign(folderKey string, orderedIDs []string) (uids []uint32, uidValidity uint32, err error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	stagedFolders, stagedHW, f, dirtyVal, dirtyMap := s.stageFolderLocked(folderKey, false)
	present := make(map[string]bool, len(orderedIDs))
	for _, id := range orderedIDs {
		present[id] = true
	}
	for id := range f.MsgToUID {
		if !present[id] {
			delete(f.MsgToUID, id)
			dirtyMap = true
		}
	}

	uids = make([]uint32, len(orderedIDs))
	for i, id := range orderedIDs {
		if u, ok := f.MsgToUID[id]; ok {
			uids[i] = u
			continue
		}
		f.NextUID++
		if f.NextUID == 0 {
			f.NextUID = 1
		}
		f.MsgToUID[id] = f.NextUID
		uids[i] = f.NextUID
		dirtyMap = true
	}

	if err := s.commitLocked(stagedFolders, stagedHW, dirtyVal, dirtyMap); err != nil {
		return nil, 0, err
	}
	delete(s.loadedFromDisk, folderKey)
	return uids, f.UIDValidity, nil
}

func (s *Store) ResetFolder(folderKey string) (uint32, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	stagedFolders, stagedHW, f, dirtyVal, dirtyMap := s.stageFolderLocked(folderKey, true)
	if err := s.commitLocked(stagedFolders, stagedHW, dirtyVal, dirtyMap); err != nil {
		return 0, err
	}
	return f.UIDValidity, nil
}

func (s *Store) stageFolderLocked(folderKey string, forceReset bool) (
	stagedFolders map[string]*FolderUIDs,
	stagedHW map[string]uint32,
	f *FolderUIDs,
	dirtyVal, dirtyMap bool,
) {
	if !forceReset {
		if existing, ok := s.folders[folderKey]; ok && existing.UIDValidity != 0 {
			f = existing.clone()
			stagedFolders = s.cloneFoldersWithLocked(folderKey, f)
			stagedHW = s.highWater
			return stagedFolders, stagedHW, f, false, false
		}
	}

	nextVal := s.nextValidityLocked(folderKey)
	f = &FolderUIDs{
		UIDValidity: nextVal,
		NextUID:     0,
		MsgToUID:    make(map[string]uint32),
	}
	if !forceReset {
		if existing, ok := s.folders[folderKey]; ok && existing != nil {
			f = existing.clone()
			f.UIDValidity = nextVal
		}
	}
	stagedFolders = s.cloneFoldersWithLocked(folderKey, f)
	stagedHW = make(map[string]uint32, len(s.highWater)+1)
	for k, v := range s.highWater {
		stagedHW[k] = v
	}
	stagedHW[folderKey] = nextVal
	return stagedFolders, stagedHW, f, true, true
}

func (s *Store) cloneFoldersWithLocked(folderKey string, updated *FolderUIDs) map[string]*FolderUIDs {
	out := make(map[string]*FolderUIDs, len(s.folders)+1)
	for k, v := range s.folders {
		out[k] = v
	}
	out[folderKey] = updated
	return out
}

func (s *Store) commitLocked(stagedFolders map[string]*FolderUIDs, stagedHW map[string]uint32, dirtyVal, dirtyMap bool) error {
	if dirtyVal {
		if err := s.writeValidityLocked(stagedHW); err != nil {
			return err
		}
	}
	if dirtyMap {
		if err := s.writeMapLocked(stagedFolders); err != nil {
			// If validity was already written to disk, keep the durable high-water
			// mark in memory so subsequent retries still advance monotonically.
			if dirtyVal {
				s.highWater = stagedHW
			}
			return err
		}
	}
	if dirtyVal {
		s.highWater = stagedHW
	}
	if dirtyMap {
		s.folders = stagedFolders
	}
	return nil
}

func (s *Store) nextValidityLocked(folderKey string) uint32 {
	ts := s.now().Unix()
	var candidate uint32 = 1
	if ts > 1 && ts <= int64(^uint32(0)) {
		candidate = uint32(ts)
	}
	prev := s.highWater[folderKey]
	if candidate <= prev {
		candidate = prev + 1
		if candidate == 0 {
			candidate = 1
		}
	}
	return candidate
}

func (s *Store) writeValidityLocked(hw map[string]uint32) error {
	if s.validityPath == "" {
		return nil
	}
	data, err := json.MarshalIndent(validityFile{
		Version:   currentVersion,
		HighWater: hw,
	}, "", "  ")
	if err != nil {
		return fmt.Errorf("encode uidvalidity: %w", err)
	}
	data = append(data, '\n')
	return store.WriteFileAtomic(s.validityPath, data, 0o600)
}

func (s *Store) writeMapLocked(folders map[string]*FolderUIDs) error {
	if s.mapPath == "" {
		return nil
	}
	data, err := json.MarshalIndent(mapFile{
		Version: currentVersion,
		Folders: folders,
	}, "", "  ")
	if err != nil {
		return fmt.Errorf("encode uidmap: %w", err)
	}
	data = append(data, '\n')
	return store.WriteFileAtomic(s.mapPath, data, 0o600)
}
