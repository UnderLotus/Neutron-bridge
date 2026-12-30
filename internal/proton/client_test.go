package proton

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	goproton "github.com/ProtonMail/go-proton-api"
	"github.com/ProtonMail/gopenpgp/v2/crypto"

	"github.com/UnderLotus/Neutron-bridge/internal/bridge"
	"github.com/UnderLotus/Neutron-bridge/internal/store"
)

func generateTestUserKey(t *testing.T, passphrase []byte) string {
	t.Helper()
	key, err := crypto.GenerateKey("Alice", "alice@proton.me", "x25519", 0)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	locked, err := key.Lock(passphrase)
	if err != nil {
		t.Fatalf("Lock: %v", err)
	}
	armored, err := locked.Armor()
	if err != nil {
		t.Fatalf("Armor: %v", err)
	}
	return armored
}

func TestOpenSessionRefreshPersistsAndSaveFailureDegrades(t *testing.T) {
	saltedPass := []byte("test-salted-pass-31-bytes-01234")
	armoredKey := generateTestUserKey(t, saltedPass)

	var addrCalls atomic.Int32
	var corruptStorePath atomic.Pointer[string]

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/core/v4/users":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"Code": 1000,
				"User": map[string]any{
					"ID":   "user-1",
					"Name": "alice",
					"Keys": []map[string]any{{
						"ID":         "ukey-1",
						"PrivateKey": armoredKey,
						"Primary":    1,
						"Active":     1,
					}},
				},
			})
		case "/auth/v4/refresh":
			// Replace sessions.json with a directory so UpdateTokens fails deterministically across OSes.
			if p := corruptStorePath.Load(); p != nil && *p != "" {
				_ = os.Remove(*p)
				_ = os.Mkdir(*p, 0o700)
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"Code":         1000,
				"UID":          "uid-1",
				"AccessToken":  "acc-rotated-secret-999",
				"RefreshToken": "ref-rotated-secret-999",
			})
		case "/core/v4/addresses":
			if addrCalls.Add(1) == 1 {
				w.WriteHeader(http.StatusUnauthorized)
				_ = json.NewEncoder(w).Encode(map[string]any{"Code": 401, "Error": "Invalid access token"})
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"Code": 1000,
				"Addresses": []map[string]any{{
					"ID":      "addr-1",
					"Email":   "alice@proton.me",
					"Send":    1,
					"Receive": 1,
					"Status":  1,
					"Keys": []map[string]any{{
						"ID":         "akey-1",
						"PrivateKey": armoredKey,
						"Primary":    1,
						"Active":     1,
					}},
				}},
			})
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	dir := t.TempDir()
	s := store.New(dir)
	pw, err := s.Save("alice", store.SessionRecord{
		UID:           "uid-1",
		AccessToken:   "acc-old-secret-111",
		RefreshToken:  "ref-old-secret-111",
		PrimaryKeyID:  "ukey-1",
		SaltedKeyPass: saltedPass,
	})
	if err != nil {
		t.Fatal(err)
	}

	var debugBuf bytes.Buffer
	opts := Options{
		HostURL:       srv.URL,
		RateLimit:     1000,
		RateBurst:     1000,
		BaseTransport: srv.Client().Transport,
		Debug:         true,
		DebugLog:      &debugBuf,
	}
	sess, err := OpenSession(context.Background(), opts, s, "alice", pw)
	if err != nil {
		t.Fatalf("OpenSession: %v", err)
	}
	defer sess.Close()

	reloaded, _, err := s.Load("alice", pw)
	if err != nil {
		t.Fatalf("Reload after refresh: %v", err)
	}
	if reloaded.AccessToken != "acc-rotated-secret-999" || reloaded.RefreshToken != "ref-rotated-secret-999" {
		t.Fatalf("tokens not persisted: got (%q, %q)", reloaded.AccessToken, reloaded.RefreshToken)
	}
	logs := debugBuf.String()
	for _, secret := range []string{"acc-old-secret-111", "ref-old-secret-111", "acc-rotated-secret-999", "ref-rotated-secret-999", pw} {
		if strings.Contains(logs, secret) {
			t.Fatalf("--debug leaked secret %q in logs:\n%s", secret, logs)
		}
	}

	badDir := t.TempDir()
	badStore := store.New(badDir)
	pw2, err := badStore.Save("alice", store.SessionRecord{
		UID:           "uid-1",
		AccessToken:   "acc-old",
		RefreshToken:  "ref-old",
		PrimaryKeyID:  "ukey-1",
		SaltedKeyPass: saltedPass,
	})
	if err != nil {
		t.Fatal(err)
	}
	badPath := badStore.Path()
	corruptStorePath.Store(&badPath)
	addrCalls.Store(0)

	if _, err := OpenSession(context.Background(), opts, badStore, "alice", pw2); !errors.Is(err, ErrSessionDegraded) {
		t.Fatalf("expected ErrSessionDegraded on failed token save during GetAddresses, got: %v", err)
	}
}

func TestSelectPrimaryKeyDoesNotPanic(t *testing.T) {
	if _, ok := selectPrimaryKey(nil); ok {
		t.Fatal("expected ok=false for empty keys")
	}
	if _, ok := selectPrimaryKey(goproton.Keys{{ID: "k-inactive", Active: false}}); ok {
		t.Fatal("expected ok=false for inactive-only keys")
	}
	k, ok := selectPrimaryKey(goproton.Keys{
		{ID: "k-active", Active: true},
	})
	if !ok || k.ID != "k-active" {
		t.Fatalf("fallback active key = (%q, %v), want (k-active, true)", k.ID, ok)
	}
}

func TestGetMessageMetadataPageBoundsAlwaysStale(t *testing.T) {
	saltedPass := []byte("test-salted-pass-31-bytes-01234")
	armoredKey := generateTestUserKey(t, saltedPass)

	var pageCalls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/core/v4/users":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"Code": 1000,
				"User": map[string]any{
					"ID": "user-1", "Name": "alice",
					"Keys": []map[string]any{{"ID": "ukey-1", "PrivateKey": armoredKey, "Primary": 1, "Active": 1}},
				},
			})
		case "/core/v4/addresses":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"Code": 1000,
				"Addresses": []map[string]any{{
					"ID": "addr-1", "Email": "alice@proton.me", "Send": 1, "Receive": 1, "Status": 1,
					"Keys": []map[string]any{{"ID": "akey-1", "PrivateKey": armoredKey, "Primary": 1, "Active": 1}},
				}},
			})
		case "/mail/v4/messages":
			pageCalls.Add(1)
			_ = json.NewEncoder(w).Encode(map[string]any{"Code": 1000, "Messages": []any{}, "Stale": 1})
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	s := store.New(t.TempDir())
	pw, err := s.Save("alice", store.SessionRecord{
		UID: "uid-1", AccessToken: "acc-1", RefreshToken: "ref-1", PrimaryKeyID: "ukey-1", SaltedKeyPass: saltedPass,
	})
	if err != nil {
		t.Fatal(err)
	}
	sess, err := OpenSession(context.Background(), Options{
		HostURL: srv.URL, RateLimit: 1000, RateBurst: 1000, BaseTransport: srv.Client().Transport,
	}, s, "alice", pw)
	if err != nil {
		t.Fatalf("OpenSession: %v", err)
	}
	defer sess.Close()

	_, err = sess.GetMessageMetadataPage(context.Background(), 0, 10, goproton.MessageFilter{LabelID: "0"})
	if !errors.Is(err, ErrMetadataStaleLimit) {
		t.Fatalf("always-stale err = %v, want ErrMetadataStaleLimit", err)
	}
	if got := pageCalls.Load(); got != maxMetadataPageTries {
		t.Fatalf("always-stale made %d requests, want %d", got, maxMetadataPageTries)
	}
}

func TestBackendReconnectGuardsAndParallel401Coalescing(t *testing.T) {
	saltedPass := []byte("test-salted-pass-31-bytes-01234")
	armoredKey := generateTestUserKey(t, saltedPass)

	const (
		mode429 int32 = iota
		modeRevoked
		modeActive
	)
	var mode atomic.Int32
	var userHits atomic.Int32
	var refreshHits atomic.Int32
	var currentValidToken atomic.Pointer[string]
	initTok := "acc-v1"
	currentValidToken.Store(&initTok)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/core/v4/users":
			userHits.Add(1)
			switch mode.Load() {
			case mode429:
				w.Header().Set("Retry-After", "60")
				w.WriteHeader(http.StatusTooManyRequests)
				_ = json.NewEncoder(w).Encode(map[string]any{"Code": 429, "Error": "Slow down"})
				return
			case modeRevoked:
				w.WriteHeader(http.StatusUnauthorized)
				_ = json.NewEncoder(w).Encode(map[string]any{"Code": 401, "Error": "Expired"})
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"Code": 1000,
				"User": map[string]any{
					"ID": "user-1", "Name": "alice",
					"Keys": []map[string]any{{"ID": "ukey-1", "PrivateKey": armoredKey, "Primary": 1, "Active": 1}},
				},
			})
		case "/core/v4/addresses":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"Code": 1000,
				"Addresses": []map[string]any{{
					"ID": "addr-1", "Email": "alice@proton.me", "Send": 1, "Receive": 1, "Status": 1,
					"Keys": []map[string]any{{"ID": "akey-1", "PrivateKey": armoredKey, "Primary": 1, "Active": 1}},
				}},
			})
		case "/auth/v4/refresh":
			n := refreshHits.Add(1)
			if mode.Load() == modeRevoked {
				w.WriteHeader(http.StatusUnprocessableEntity)
				_ = json.NewEncoder(w).Encode(map[string]any{"Code": 10013, "Error": "Invalid refresh token"})
				return
			}
			nextAcc := "acc-v2"
			nextRef := "ref-v2"
			if n >= 2 {
				nextAcc = "acc-v3"
				nextRef = "ref-v3"
			}
			currentValidToken.Store(&nextAcc)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"Code": 1000, "UID": "uid-1", "AccessToken": nextAcc, "RefreshToken": nextRef,
				"TokenType": "Bearer", "Scopes": []string{"full"},
			})
		case "/core/v4/labels":
			want := "Bearer " + *currentValidToken.Load()
			if r.Header.Get("Authorization") != want {
				w.WriteHeader(http.StatusUnauthorized)
				_ = json.NewEncoder(w).Encode(map[string]any{"Code": 401, "Error": "Expired"})
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"Code": 1000, "Labels": []any{}})
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	s := store.New(t.TempDir())
	pw, err := s.Save("alice", store.SessionRecord{
		UID: "uid-1", AccessToken: "acc-old", RefreshToken: "ref-old", PrimaryKeyID: "ukey-1", SaltedKeyPass: saltedPass,
	})
	if err != nil {
		t.Fatal(err)
	}
	be := NewBackend(s, Options{
		HostURL: srv.URL, RateLimit: 1000, RateBurst: 1000, BaseTransport: srv.Client().Transport,
	})

	// 1. Failed open with 429 preserves cooldown across reconnects.
	mode.Store(mode429)
	ctxShort, cancel1 := context.WithTimeout(context.Background(), 80*time.Millisecond)
	defer cancel1()
	if _, err := be.OpenAccount(ctxShort, "alice", pw); err == nil {
		t.Fatal("expected first 429 open to fail")
	}
	hitsAfterFirst := userHits.Load()

	ctxShort2, cancel2 := context.WithTimeout(context.Background(), 80*time.Millisecond)
	defer cancel2()
	if _, err := be.OpenAccount(ctxShort2, "alice", pw); !errors.Is(err, ErrRateLimited) {
		t.Fatalf("second open err = %v, want ErrRateLimited", err)
	}
	if userHits.Load() != hitsAfterFirst {
		t.Fatalf("reconnect bypassed 429 cooldown: hits %d -> %d", hitsAfterFirst, userHits.Load())
	}

	// Reset cooldown on a fresh backend to test revocation latch + credential replacement.
	be2 := NewBackend(s, Options{
		HostURL: srv.URL, RateLimit: 1000, RateBurst: 1000, BaseTransport: srv.Client().Transport,
	})
	mode.Store(modeRevoked)
	userHits.Store(0)
	refreshHits.Store(0)

	// Wrong local password must never hit upstream or latch revocation.
	if _, err := be2.OpenAccount(context.Background(), "alice", "wrong-password"); !errors.Is(err, bridge.ErrUnauthorized) {
		t.Fatalf("wrong password err = %v, want ErrUnauthorized", err)
	}
	if userHits.Load() != 0 {
		t.Fatalf("wrong password hit upstream %d times", userHits.Load())
	}

	if _, err := be2.OpenAccount(context.Background(), "alice", pw); !errors.Is(err, ErrSessionRevoked) {
		t.Fatalf("revoked open err = %v, want ErrSessionRevoked", err)
	}
	revokedUserHits := userHits.Load()
	revokedRefreshHits := refreshHits.Load()

	if _, err := be2.OpenAccount(context.Background(), "alice", pw); !errors.Is(err, ErrSessionRevoked) {
		t.Fatalf("latched revoked open err = %v, want ErrSessionRevoked", err)
	}
	if userHits.Load() != revokedUserHits || refreshHits.Load() != revokedRefreshHits {
		t.Fatalf("latched revocation hit upstream again: user %d->%d refresh %d->%d",
			revokedUserHits, userHits.Load(), revokedRefreshHits, refreshHits.Load())
	}

	// Re-authenticating with new credentials clears the revocation latch.
	mode.Store(modeActive)
	refreshHits.Store(0)
	key, err := store.ParseBridgePassword(pw)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.SaveWithKey("alice", store.SessionRecord{
		UID: "uid-1", AccessToken: "acc-expired", RefreshToken: "ref-v1", PrimaryKeyID: "ukey-1", SaltedKeyPass: saltedPass,
	}, key); err != nil {
		t.Fatal(err)
	}

	acc, err := be2.OpenAccount(context.Background(), "alice", pw)
	if err != nil {
		t.Fatalf("OpenAccount after new credentials: %v", err)
	}
	defer acc.Close()

	// 2. Four concurrent requests all hitting 401 on acc-expired must coalesce into ONE refresh.
	var wg sync.WaitGroup
	errs := make(chan error, 4)
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, err := acc.Folders(context.Background())
			errs <- err
		}()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		if err != nil {
			t.Fatalf("parallel Folders after 401 failed: %v", err)
		}
	}
	if got := refreshHits.Load(); got != 1 {
		t.Fatalf("parallel 401s triggered %d refreshes, want 1", got)
	}

	// 3. Once acc-v2 genuinely expires and sees 401, a second refresh proceeds normally.
	nextWant := "acc-v3"
	currentValidToken.Store(&nextWant)
	if _, err := acc.Folders(context.Background()); err != nil {
		t.Fatalf("subsequent expiry Folders failed: %v", err)
	}
	if got := refreshHits.Load(); got != 2 {
		t.Fatalf("after real acc-v2 expiry refresh count = %d, want 2", got)
	}
}

func TestEventsSinceDeduplicatesPartialsAndHandlesMissingMessage(t *testing.T) {
	saltedPass := []byte("test-salted-pass-31-bytes-01234")
	armoredKey := generateTestUserKey(t, saltedPass)

	var m1Gets, m2Gets, m3Gets atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/core/v4/users":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"Code": 1000,
				"User": map[string]any{
					"ID": "user-1", "Name": "alice",
					"Keys": []map[string]any{{"ID": "ukey-1", "PrivateKey": armoredKey, "Primary": 1, "Active": 1}},
				},
			})
		case "/core/v4/addresses":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"Code": 1000,
				"Addresses": []map[string]any{{
					"ID": "addr-1", "Email": "alice@proton.me", "Send": 1, "Receive": 1, "Status": 1,
					"Keys": []map[string]any{{"ID": "akey-1", "PrivateKey": armoredKey, "Primary": 1, "Active": 1}},
				}},
			})
		case "/core/v4/events/ev-0":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"Code": 1000, "EventID": "ev-1", "More": 0,
				"Messages": []map[string]any{
					{"ID": "m1", "Action": 2, "Message": map[string]any{"ID": "m1"}},
					{"ID": "m1", "Action": 0}, // delete supersedes earlier partial update
					{"ID": "m2", "Action": 2, "Message": map[string]any{"ID": "m2"}},
					{"ID": "m2", "Action": 2, "Message": map[string]any{"ID": "m2"}},
					{"ID": "m3", "Action": 2, "Message": map[string]any{"ID": "m3"}},
				},
			})
		case "/mail/v4/messages/m1":
			m1Gets.Add(1)
			w.WriteHeader(http.StatusInternalServerError)
		case "/mail/v4/messages/m2":
			m2Gets.Add(1)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"Code":    1000,
				"Message": map[string]any{"ID": "m2", "LabelIDs": []string{"0", "5"}, "Subject": "ok"},
			})
		case "/mail/v4/messages/m3":
			m3Gets.Add(1)
			w.WriteHeader(http.StatusUnprocessableEntity)
			_ = json.NewEncoder(w).Encode(map[string]any{"Code": 2501, "Error": "Message does not exist"})
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	s := store.New(t.TempDir())
	pw, err := s.Save("alice", store.SessionRecord{
		UID: "uid-1", AccessToken: "acc-1", RefreshToken: "ref-1", PrimaryKeyID: "ukey-1", SaltedKeyPass: saltedPass,
	})
	if err != nil {
		t.Fatal(err)
	}
	be := NewBackend(s, Options{HostURL: srv.URL, RateLimit: 1000, RateBurst: 1000, BaseTransport: srv.Client().Transport})
	acc, err := be.OpenAccount(context.Background(), "alice", pw)
	if err != nil {
		t.Fatal(err)
	}
	defer acc.Close()

	batch, err := acc.EventsSince(context.Background(), "ev-0")
	if err != nil {
		t.Fatalf("EventsSince: %v", err)
	}
	if m1Gets.Load() != 0 || m2Gets.Load() != 1 || m3Gets.Load() != 1 {
		t.Fatalf("GetMessage counts = (m1=%d, m2=%d, m3=%d), want (0, 1, 1)", m1Gets.Load(), m2Gets.Load(), m3Gets.Load())
	}
	if len(batch.Messages) != 3 {
		t.Fatalf("len(batch.Messages) = %d, want 3", len(batch.Messages))
	}
	if batch.Messages[0].ID != "m1" || batch.Messages[0].Action != bridge.EventDelete {
		t.Fatalf("m1 event = %+v, want EventDelete", batch.Messages[0])
	}
	if batch.Messages[1].ID != "m2" || batch.Messages[1].Meta == nil || batch.Messages[1].Meta.Subject != "ok" {
		t.Fatalf("m2 event = %+v, want hydrated update", batch.Messages[1])
	}
	if batch.Messages[2].ID != "m3" || batch.Messages[2].Action != bridge.EventDelete {
		t.Fatalf("missing m3 event = %+v, want EventDelete", batch.Messages[2])
	}
}

func TestParallel401RejectedRefreshCoalescesToSingleUpstreamPost(t *testing.T) {
	saltedPass := []byte("test-salted-pass-31-bytes-01234")
	armoredKey := generateTestUserKey(t, saltedPass)

	var label401s atomic.Int32
	allSaw401 := make(chan struct{})
	var refreshHits atomic.Int32

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/core/v4/users":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"Code": 1000,
				"User": map[string]any{
					"ID": "user-1", "Name": "alice",
					"Keys": []map[string]any{{"ID": "ukey-1", "PrivateKey": armoredKey, "Primary": 1, "Active": 1}},
				},
			})
		case "/core/v4/addresses":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"Code": 1000,
				"Addresses": []map[string]any{{
					"ID": "addr-1", "Email": "alice@proton.me", "Send": 1, "Receive": 1, "Status": 1,
					"Keys": []map[string]any{{"ID": "akey-1", "PrivateKey": armoredKey, "Primary": 1, "Active": 1}},
				}},
			})
		case "/core/v4/labels":
			if label401s.Add(1) == 4 {
				close(allSaw401)
			}
			<-allSaw401
			w.WriteHeader(http.StatusUnauthorized)
			_ = json.NewEncoder(w).Encode(map[string]any{"Code": 401, "Error": "Expired"})
		case "/auth/v4/refresh":
			refreshHits.Add(1)
			w.WriteHeader(http.StatusUnprocessableEntity)
			_ = json.NewEncoder(w).Encode(map[string]any{"Code": 10013, "Error": "Revoked refresh token"})
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	s := store.New(t.TempDir())
	pw, err := s.Save("alice", store.SessionRecord{
		UID: "uid-1", AccessToken: "acc-1", RefreshToken: "ref-revoked", PrimaryKeyID: "ukey-1", SaltedKeyPass: saltedPass,
	})
	if err != nil {
		t.Fatal(err)
	}
	be := NewBackend(s, Options{HostURL: srv.URL, RateLimit: 1000, RateBurst: 1000, BaseTransport: srv.Client().Transport})
	acc, err := be.OpenAccount(context.Background(), "alice", pw)
	if err != nil {
		t.Fatal(err)
	}
	defer acc.Close()

	var wg sync.WaitGroup
	errs := make(chan error, 4)
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, err := acc.Folders(context.Background())
			errs <- err
		}()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		if err == nil {
			t.Fatal("expected error after revoked refresh")
		}
	}
	if got := refreshHits.Load(); got != 1 {
		t.Fatalf("parallel 401s against 422 refresh made %d upstream POSTs, want 1", got)
	}
}
