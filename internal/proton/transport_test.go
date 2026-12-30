package proton

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestSafeTransportShared429CooldownQueuedRequestAndCancel(t *testing.T) {
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if hits.Add(1) == 1 {
			w.Header().Set("Retry-After", "120")
			w.WriteHeader(http.StatusTooManyRequests)
			return
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	var mu sync.Mutex
	now := time.Unix(1_700_000_000, 0)
	var slept []time.Duration
	var debugBuf bytes.Buffer

	trFast := NewSafeTransport(TransportConfig{
		Base:      srv.Client().Transport,
		RateLimit: 1000,
		RateBurst: 1000,
		DebugLog:  &debugBuf,
		Now: func() time.Time {
			mu.Lock()
			defer mu.Unlock()
			return now
		},
		Sleep: func(ctx context.Context, d time.Duration) error {
			mu.Lock()
			slept = append(slept, d)
			now = now.Add(d)
			mu.Unlock()
			return ctx.Err()
		},
	})

	req, _ := http.NewRequest(http.MethodGet, srv.URL+"/mail/v4/messages", nil)
	req.Header.Set("Authorization", "Bearer super-secret-access-token")
	req.Header.Set("X-Pm-Uid", "super-secret-uid")
	resp, err := trFast.RoundTrip(req)
	if err != nil {
		t.Fatalf("GET RoundTrip: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d, want 200", resp.StatusCode)
	}
	if len(slept) == 0 || slept[0] != 120*time.Second {
		t.Fatalf("slept = %v, want first sleep 120s", slept)
	}
	logs := debugBuf.String()
	if !strings.Contains(logs, "/mail/v4/messages") {
		t.Fatalf("expected path in debug log, got %q", logs)
	}
	for _, secret := range []string{"super-secret-access-token", "super-secret-uid"} {
		if strings.Contains(logs, secret) {
			t.Fatalf("debug log leaked secret %q: %s", secret, logs)
		}
	}

	// Request B blocks in limiter.Wait while A gets 429; B must re-check cooldown after acquiring its token.
	var secondServerHits atomic.Int32
	aInHandler := make(chan struct{})
	releaseA2 := make(chan struct{})
	srv2 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if secondServerHits.Add(1) == 1 {
			close(aInHandler)
			<-releaseA2
			w.Header().Set("Retry-After", "120")
			w.WriteHeader(http.StatusTooManyRequests)
			return
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer srv2.Close()

	trSame := NewSafeTransport(TransportConfig{
		Base:       srv2.Client().Transport,
		RateLimit:  20,
		RateBurst:  1,
		MaxRetries: -1, // disable auto-retry on A
	})

	aDone := make(chan error, 1)
	go func() {
		rA, _ := http.NewRequest(http.MethodGet, srv2.URL+"/a", nil)
		respA, err := trSame.RoundTrip(rA)
		if respA != nil {
			_ = respA.Body.Close()
		}
		aDone <- err
	}()

	<-aInHandler
	ctxB, cancelB := context.WithTimeout(context.Background(), 150*time.Millisecond)
	defer cancelB()
	bDone := make(chan error, 1)
	go func() {
		rB, _ := http.NewRequestWithContext(ctxB, http.MethodGet, srv2.URL+"/b", nil)
		respB, err := trSame.RoundTrip(rB)
		if respB != nil {
			_ = respB.Body.Close()
		}
		bDone <- err
	}()

	time.Sleep(15 * time.Millisecond)
	close(releaseA2)
	if err := <-aDone; err != nil {
		t.Fatalf("request A err: %v", err)
	}

	errB := <-bDone
	if !errors.Is(errB, context.DeadlineExceeded) {
		t.Fatalf("queued request B err = %v, want context.DeadlineExceeded while respecting 120s cooldown", errB)
	}
	if got := secondServerHits.Load(); got != 1 {
		t.Fatalf("server saw %d hits, want 1 (queued request B bypassed 429 cooldown!)", got)
	}

	// Verify consecutive 429s without Retry-After escalate and explicit waits > 15m are honored.
	trEsc := NewSafeTransport(TransportConfig{
		RateLimit: 1000,
		RateBurst: 1000,
		Now:       func() time.Time { return time.Unix(1_700_000_000, 0) },
	})
	trEsc.record429(defaultRetryAfter, false)
	if got := trEsc.CooldownRemaining(); got != 10*time.Second {
		t.Fatalf("1st fallback 429 = %v, want 10s", got)
	}
	trEsc.record429(defaultRetryAfter, false)
	if got := trEsc.CooldownRemaining(); got != 30*time.Second {
		t.Fatalf("2nd fallback 429 = %v, want 30s", got)
	}
	trEsc.record429(30*time.Minute, true)
	if got := trEsc.CooldownRemaining(); got != 30*time.Minute {
		t.Fatalf("explicit 30m Retry-After = %v, want 30m", got)
	}
}

func TestSafeTransportNoReplayOnLostPOST(t *testing.T) {
	var postCount atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost {
			postCount.Add(1)
			if hj, ok := w.(http.Hijacker); ok {
				if conn, _, err := hj.Hijack(); err == nil {
					_ = conn.Close()
					return
				}
			}
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	tr := NewSafeTransport(TransportConfig{
		Base:      srv.Client().Transport,
		RateLimit: 1000,
		RateBurst: 1000,
		Sleep:     func(context.Context, time.Duration) error { return nil },
	})

	body := []byte(`{"Packages":[]}`)
	req, _ := http.NewRequest(http.MethodPost, srv.URL+"/mail/v4/messages/draft-1", bytes.NewReader(body))
	req.GetBody = func() (io.ReadCloser, error) { return io.NopCloser(bytes.NewReader(body)), nil }

	if _, err := tr.RoundTrip(req); err == nil {
		t.Fatal("expected error on dropped POST connection")
	}
	if got := postCount.Load(); got != 1 {
		t.Fatalf("POST received %d times, want exactly 1 (must never blindly replay POST)", got)
	}
}

func TestIsIdempotentRequest(t *testing.T) {
	cases := []struct {
		method string
		url    string
		want   bool
	}{
		{http.MethodGet, "https://mail.proton.me/api/mail/v4/messages", true},
		{http.MethodPut, "https://mail.proton.me/api/mail/v4/messages/read", true},
		{http.MethodPut, "http://127.0.0.1:8080/mail/v4/messages/label", true},
		{http.MethodPut, "https://mail.proton.me/api/mail/v4/messages/delete", false},
		{http.MethodPost, "https://mail.proton.me/api/mail/v4/messages/123", false},
		{http.MethodPost, "https://mail.proton.me/api/auth/v4/refresh", false},
	}
	for _, tc := range cases {
		req, _ := http.NewRequest(tc.method, tc.url, nil)
		if got := IsIdempotentRequest(req); got != tc.want {
			t.Errorf("IsIdempotentRequest(%s %s) = %v, want %v", tc.method, tc.url, got, tc.want)
		}
	}
}
