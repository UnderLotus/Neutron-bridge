package store

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"

	"golang.org/x/crypto/chacha20poly1305"
)

var (
	ErrNotFound    = errors.New("session not found")
	ErrBadPassword = errors.New("invalid bridge password")
)

type SessionRecord struct {
	UID           string `json:"uid"`
	AccessToken   string `json:"access_token"`
	RefreshToken  string `json:"refresh_token"`
	PrimaryKeyID  string `json:"primary_key_id"`
	SaltedKeyPass []byte `json:"salted_key_pass"`
}

func DefaultConfigDir() (string, error) {
	base, err := os.UserConfigDir()
	if err != nil {
		return "", fmt.Errorf("locate user config dir: %w", err)
	}
	return filepath.Join(base, "neutron-bridge"), nil
}

type Store struct {
	// mu is a leaf lock: never perform network I/O while holding it.
	mu   sync.Mutex
	path string
}

func New(dir string) *Store {
	return &Store{path: filepath.Join(dir, "sessions.json")}
}

func (s *Store) Path() string {
	return s.path
}

func GenerateBridgeKey() (key [chacha20poly1305.KeySize]byte, password string, err error) {
	if _, err = io.ReadFull(rand.Reader, key[:]); err != nil {
		return key, "", fmt.Errorf("generate bridge key: %w", err)
	}
	return key, base64.StdEncoding.EncodeToString(key[:]), nil
}

func ParseBridgePassword(password string) ([chacha20poly1305.KeySize]byte, error) {
	var key [chacha20poly1305.KeySize]byte
	raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(password))
	if err != nil || len(raw) != chacha20poly1305.KeySize {
		return key, ErrBadPassword
	}
	copy(key[:], raw)
	return key, nil
}

func KeyDigest(key [chacha20poly1305.KeySize]byte) [sha256.Size]byte {
	return sha256.Sum256(key[:])
}

func VerifyKeyDigest(password string, expectedDigest [sha256.Size]byte) bool {
	key, err := ParseBridgePassword(password)
	if err != nil {
		return false
	}
	actual := KeyDigest(key)
	ZeroBytes(key[:])
	return subtle.ConstantTimeCompare(actual[:], expectedDigest[:]) == 1
}

func ZeroBytes(b []byte) {
	for i := range b {
		b[i] = 0
	}
}

func (s *Store) Save(username string, rec SessionRecord) (string, error) {
	key, password, err := GenerateBridgeKey()
	if err != nil {
		return "", err
	}
	defer ZeroBytes(key[:])

	if err := s.SaveWithKey(username, rec, key); err != nil {
		return "", err
	}
	return password, nil
}

func (s *Store) SaveWithKey(username string, rec SessionRecord, key [chacha20poly1305.KeySize]byte) error {
	sealed, err := sealRecord(rec, key)
	if err != nil {
		return err
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	all, err := s.readAllLocked()
	if err != nil {
		return err
	}
	all[username] = sealed
	return s.writeAllLocked(all)
}

func (s *Store) Load(username, bridgePassword string) (SessionRecord, [chacha20poly1305.KeySize]byte, error) {
	key, err := ParseBridgePassword(bridgePassword)
	if err != nil {
		return SessionRecord{}, key, err
	}

	s.mu.Lock()
	all, err := s.readAllLocked()
	s.mu.Unlock()
	if err != nil {
		ZeroBytes(key[:])
		return SessionRecord{}, [chacha20poly1305.KeySize]byte{}, err
	}

	blob, ok := all[username]
	if !ok {
		ZeroBytes(key[:])
		return SessionRecord{}, [chacha20poly1305.KeySize]byte{}, ErrNotFound
	}

	rec, err := unsealRecord(blob, key)
	if err != nil {
		ZeroBytes(key[:])
		return SessionRecord{}, [chacha20poly1305.KeySize]byte{}, err
	}
	return rec, key, nil
}

// UpdateTokens must only acquire s.mu because go-proton-api invokes AddAuthHandler while holding authLock/hookLock.
func (s *Store) UpdateTokens(username string, key [chacha20poly1305.KeySize]byte, uid, accessToken, refreshToken string) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	all, err := s.readAllLocked()
	if err != nil {
		return err
	}
	blob, ok := all[username]
	if !ok {
		return ErrNotFound
	}
	rec, err := unsealRecord(blob, key)
	if err != nil {
		return err
	}
	if uid != "" {
		rec.UID = uid
	}
	if accessToken != "" {
		rec.AccessToken = accessToken
	}
	if refreshToken != "" {
		rec.RefreshToken = refreshToken
	}
	sealed, err := sealRecord(rec, key)
	ZeroBytes(rec.SaltedKeyPass)
	if err != nil {
		return err
	}
	all[username] = sealed
	return s.writeAllLocked(all)
}

func (s *Store) ListUsernames() ([]string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	all, err := s.readAllLocked()
	if err != nil {
		return nil, err
	}
	users := make([]string, 0, len(all))
	for u := range all {
		users = append(users, u)
	}
	sort.Strings(users)
	return users, nil
}

func (s *Store) Remove(username string) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	all, err := s.readAllLocked()
	if err != nil {
		return false, err
	}
	if _, ok := all[username]; !ok {
		return false, nil
	}
	delete(all, username)
	if err := s.writeAllLocked(all); err != nil {
		return false, err
	}
	return true, nil
}

func (s *Store) readAllLocked() (map[string]string, error) {
	data, err := os.ReadFile(s.path)
	if errors.Is(err, os.ErrNotExist) {
		return make(map[string]string), nil
	}
	if err != nil {
		return nil, fmt.Errorf("read sessions file: %w", err)
	}
	if len(strings.TrimSpace(string(data))) == 0 {
		return make(map[string]string), nil
	}
	out := make(map[string]string)
	if err := json.Unmarshal(data, &out); err != nil {
		return nil, fmt.Errorf("parse sessions file: %w", err)
	}
	return out, nil
}

func (s *Store) writeAllLocked(all map[string]string) error {
	data, err := json.MarshalIndent(all, "", "  ")
	if err != nil {
		return fmt.Errorf("encode sessions: %w", err)
	}
	data = append(data, '\n')
	return WriteFileAtomic(s.path, data, 0o600)
}

func sealRecord(rec SessionRecord, key [chacha20poly1305.KeySize]byte) (string, error) {
	aead, err := chacha20poly1305.NewX(key[:])
	if err != nil {
		return "", fmt.Errorf("init xchacha20poly1305: %w", err)
	}
	plain, err := json.Marshal(rec)
	if err != nil {
		return "", fmt.Errorf("marshal session: %w", err)
	}
	defer ZeroBytes(plain)

	nonce := make([]byte, chacha20poly1305.NonceSizeX)
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return "", fmt.Errorf("generate nonce: %w", err)
	}
	sealed := aead.Seal(nonce, nonce, plain, nil)
	return base64.StdEncoding.EncodeToString(sealed), nil
}

func unsealRecord(blob string, key [chacha20poly1305.KeySize]byte) (SessionRecord, error) {
	raw, err := base64.StdEncoding.DecodeString(blob)
	if err != nil || len(raw) <= chacha20poly1305.NonceSizeX {
		return SessionRecord{}, ErrBadPassword
	}
	aead, err := chacha20poly1305.NewX(key[:])
	if err != nil {
		return SessionRecord{}, fmt.Errorf("init xchacha20poly1305: %w", err)
	}
	nonce := raw[:chacha20poly1305.NonceSizeX]
	ct := raw[chacha20poly1305.NonceSizeX:]
	plain, err := aead.Open(nil, nonce, ct, nil)
	if err != nil {
		return SessionRecord{}, ErrBadPassword
	}
	defer ZeroBytes(plain)

	var rec SessionRecord
	if err := json.Unmarshal(plain, &rec); err != nil {
		return SessionRecord{}, fmt.Errorf("decode session record: %w", err)
	}
	return rec, nil
}
