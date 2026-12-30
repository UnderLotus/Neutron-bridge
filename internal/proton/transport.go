package proton

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/time/rate"
)

const (
	DefaultRateLimit      = 2.0
	DefaultRateBurst      = 5
	defaultRetryAfter     = 10 * time.Second
	maxFallbackRetryAfter = 5 * time.Minute
	maxExplicitRetryAfter = 24 * time.Hour
	defaultMaxSafeRetries = 3
)

var (
	ErrMetadataStaleLimit = errors.New("proton metadata page exceeded stale retry limit")
	ErrRateLimited        = errors.New("proton rate-limit cooldown exceeds request deadline")
)

type requestBudgetKey struct{}

type requestBudget struct {
	remaining atomic.Int32
	limitErr  error
}

func withRequestBudget(ctx context.Context, maxRequests int, limitErr error) context.Context {
	b := &requestBudget{limitErr: limitErr}
	b.remaining.Store(int32(maxRequests))
	return context.WithValue(ctx, requestBudgetKey{}, b)
}

type cachedRefresh struct {
	uid          string
	accessToken  string
	refreshToken string
	statusCode   int
	respBody     []byte
	dateHeader   string
	accessSaw401 bool
}

type TransportConfig struct {
	Base       http.RoundTripper
	RateLimit  float64
	RateBurst  int
	MaxRetries int // < 0 disables retries; 0 uses defaultMaxSafeRetries
	DebugLog   io.Writer
	Now        func() time.Time
	Sleep      func(ctx context.Context, d time.Duration) error
}

type SafeTransport struct {
	base       http.RoundTripper
	limiter    *rate.Limiter
	maxRetries int
	debugLog   io.Writer
	now        func() time.Time
	sleep      func(ctx context.Context, d time.Duration) error

	mu             sync.Mutex
	cooldownUntil  time.Time
	consecutive429 int
	lastRefresh    *cachedRefresh
}

func NewSafeTransport(cfg TransportConfig) *SafeTransport {
	base := cfg.Base
	if base == nil {
		base = http.DefaultTransport
	}
	rps := cfg.RateLimit
	if rps <= 0 {
		rps = DefaultRateLimit
	}
	burst := cfg.RateBurst
	if burst <= 0 {
		burst = DefaultRateBurst
	}
	retries := cfg.MaxRetries
	if retries == 0 {
		retries = defaultMaxSafeRetries
	} else if retries < 0 {
		retries = 0
	}
	now := cfg.Now
	if now == nil {
		now = time.Now
	}
	sleep := cfg.Sleep
	if sleep == nil {
		sleep = sleepContext
	}
	return &SafeTransport{
		base:       base,
		limiter:    rate.NewLimiter(rate.Limit(rps), burst),
		maxRetries: retries,
		debugLog:   cfg.DebugLog,
		now:        now,
		sleep:      sleep,
	}
}

func (t *SafeTransport) ResetRefreshCache() {
	t.mu.Lock()
	t.lastRefresh = nil
	t.mu.Unlock()
}

func IsIdempotentRequest(req *http.Request) bool {
	if req.Body != nil && req.Body != http.NoBody && req.GetBody == nil {
		return false
	}
	switch req.Method {
	case http.MethodGet, http.MethodHead:
		return true
	case http.MethodPut:
		// DefaultHostURL includes /api whereas custom/test HostURLs may omit it.
		p := strings.TrimPrefix(req.URL.Path, "/api")
		return p == "/mail/v4/messages/read" ||
			p == "/mail/v4/messages/unread" ||
			p == "/mail/v4/messages/label" ||
			p == "/mail/v4/messages/unlabel"
	default:
		return false
	}
}

func isAuthRefreshPath(path string) bool {
	return strings.TrimPrefix(path, "/api") == "/auth/v4/refresh"
}

func (t *SafeTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	isRefresh := req.Method == http.MethodPost && isAuthRefreshPath(req.URL.Path)
	if !isRefresh {
		if b, ok := req.Context().Value(requestBudgetKey{}).(*requestBudget); ok && b != nil {
			if b.remaining.Add(-1) < 0 {
				t.debugf("metadata page hit stale retry limit")
				return nil, b.limitErr
			}
		}
	}

	// go-proton-api serializes concurrent 401 refreshes under authLock without
	// rechecking whether another waiter already rotated or rejected the token.
	// Coalesce both successful rotations (until the new access token sees a 401)
	// and confirmed 400/422 revocations for the same refresh token.
	if isRefresh {
		reqUID, reqRef, err := readRefreshRequest(req)
		if err != nil {
			return nil, err
		}
		if synthetic := t.tryCoalesceRefresh(req, reqUID, reqRef); synthetic != nil {
			t.debugf("auth refresh coalesced locally (status=%d)", synthetic.StatusCode)
			return synthetic, nil
		}
		resp, err := t.roundTripWithRetries(req, false, true, reqUID, reqRef)
		return resp, err
	}

	return t.roundTripWithRetries(req, IsIdempotentRequest(req), false, "", "")
}

func (t *SafeTransport) roundTripWithRetries(req *http.Request, idempotent, isRefresh bool, reqUID, reqRef string) (*http.Response, error) {
	maxAttempts := 1
	if idempotent {
		maxAttempts += t.maxRetries
	}

	var lastErr error
	for attempt := 0; attempt < maxAttempts; attempt++ {
		if err := t.waitPermit(req.Context()); err != nil {
			return nil, err
		}

		attemptReq := req
		if attempt > 0 {
			attemptReq = req.Clone(req.Context())
			if req.Body != nil && req.Body != http.NoBody {
				body, err := req.GetBody()
				if err != nil {
					return nil, err
				}
				attemptReq.Body = body
			}
		}

		start := t.now()
		resp, err := t.base.RoundTrip(attemptReq)
		if err != nil {
			t.logAttempt(req.Method, req.URL.Path, 0, t.now().Sub(start), err)
			lastErr = err
			if !idempotent || errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
				return nil, err
			}
			if attempt+1 < maxAttempts {
				backoff := time.Duration(1<<attempt) * 500 * time.Millisecond
				if sleepErr := t.sleep(req.Context(), backoff); sleepErr != nil {
					return nil, sleepErr
				}
				continue
			}
			return nil, err
		}

		t.logAttempt(req.Method, req.URL.Path, resp.StatusCode, t.now().Sub(start), nil)

		if resp.StatusCode == http.StatusTooManyRequests {
			delay, explicit := parseRetryAfter(resp.Header.Get("Retry-After"), t.now())
			t.record429(delay, explicit)
			if !idempotent || attempt+1 >= maxAttempts {
				return resp, nil
			}
			_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
			_ = resp.Body.Close()
			continue
		}

		t.resetConsecutive429()

		if resp.StatusCode == http.StatusUnauthorized && !isRefresh {
			t.markAccessToken401(req.Header.Get("Authorization"))
		}
		if isRefresh {
			if resp.StatusCode == http.StatusOK {
				t.captureRefreshResponse(resp)
			} else if resp.StatusCode == http.StatusBadRequest || resp.StatusCode == http.StatusUnprocessableEntity {
				t.captureRevokedRefresh(reqUID, reqRef, resp)
			}
		}

		return resp, nil
	}
	return nil, lastErr
}

func readRefreshRequest(req *http.Request) (uid, refreshToken string, err error) {
	if req.Body == nil || req.Body == http.NoBody {
		return "", "", nil
	}
	raw, err := io.ReadAll(io.LimitReader(req.Body, 64<<10))
	_ = req.Body.Close()
	if err != nil {
		return "", "", err
	}
	req.Body = io.NopCloser(bytes.NewReader(raw))
	req.GetBody = func() (io.ReadCloser, error) {
		return io.NopCloser(bytes.NewReader(raw)), nil
	}

	var payload struct {
		UID          string `json:"UID"`
		RefreshToken string `json:"RefreshToken"`
	}
	if err := json.Unmarshal(raw, &payload); err != nil {
		return "", "", nil
	}
	uid = payload.UID
	if uid == "" {
		uid = req.Header.Get("X-Pm-Uid")
	}
	return uid, payload.RefreshToken, nil
}

func (t *SafeTransport) tryCoalesceRefresh(req *http.Request, uid, refreshToken string) *http.Response {
	if refreshToken == "" {
		return nil
	}

	t.mu.Lock()
	cached := t.lastRefresh
	var (
		bodyCopy   []byte
		dateHdr    string
		statusCode int
	)
	if cached != nil && cached.refreshToken == refreshToken && (uid == "" || cached.uid == uid) {
		if cached.statusCode == http.StatusOK && !cached.accessSaw401 {
			bodyCopy = append([]byte(nil), cached.respBody...)
			dateHdr = cached.dateHeader
			statusCode = cached.statusCode
		} else if cached.statusCode == http.StatusBadRequest || cached.statusCode == http.StatusUnprocessableEntity {
			bodyCopy = append([]byte(nil), cached.respBody...)
			dateHdr = cached.dateHeader
			statusCode = cached.statusCode
		}
	}
	t.mu.Unlock()

	if statusCode == 0 {
		return nil
	}
	if dateHdr == "" {
		dateHdr = t.now().UTC().Format(http.TimeFormat)
	}
	hdr := make(http.Header)
	hdr.Set("Content-Type", "application/json")
	hdr.Set("Date", dateHdr)
	return &http.Response{
		StatusCode:    statusCode,
		Status:        fmt.Sprintf("%d %s", statusCode, http.StatusText(statusCode)),
		Proto:         "HTTP/1.1",
		ProtoMajor:    1,
		ProtoMinor:    1,
		Header:        hdr,
		Body:          io.NopCloser(bytes.NewReader(bodyCopy)),
		ContentLength: int64(len(bodyCopy)),
		Request:       req,
	}
}

func (t *SafeTransport) captureRefreshResponse(resp *http.Response) {
	if resp.Body == nil {
		return
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
	_ = resp.Body.Close()
	resp.Body = io.NopCloser(bytes.NewReader(raw))
	if err != nil {
		return
	}
	var payload struct {
		UID          string `json:"UID"`
		AccessToken  string `json:"AccessToken"`
		RefreshToken string `json:"RefreshToken"`
	}
	if err := json.Unmarshal(raw, &payload); err != nil || payload.AccessToken == "" || payload.RefreshToken == "" {
		return
	}
	t.mu.Lock()
	t.lastRefresh = &cachedRefresh{
		uid:          payload.UID,
		accessToken:  payload.AccessToken,
		refreshToken: payload.RefreshToken,
		statusCode:   http.StatusOK,
		respBody:     raw,
		dateHeader:   resp.Header.Get("Date"),
	}
	t.mu.Unlock()
}

func (t *SafeTransport) captureRevokedRefresh(uid, refreshToken string, resp *http.Response) {
	if refreshToken == "" || resp.Body == nil {
		return
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
	_ = resp.Body.Close()
	resp.Body = io.NopCloser(bytes.NewReader(raw))
	if err != nil {
		return
	}
	t.mu.Lock()
	t.lastRefresh = &cachedRefresh{
		uid:          uid,
		refreshToken: refreshToken,
		statusCode:   resp.StatusCode,
		respBody:     raw,
		dateHeader:   resp.Header.Get("Date"),
	}
	t.mu.Unlock()
}

func (t *SafeTransport) markAccessToken401(authHeader string) {
	const prefix = "Bearer "
	if !strings.HasPrefix(authHeader, prefix) {
		return
	}
	tok := strings.TrimSpace(strings.TrimPrefix(authHeader, prefix))
	if tok == "" {
		return
	}
	t.mu.Lock()
	if t.lastRefresh != nil && t.lastRefresh.accessToken == tok {
		t.lastRefresh.accessSaw401 = true
	}
	t.mu.Unlock()
}

func (t *SafeTransport) waitPermit(ctx context.Context) error {
	for {
		if err := t.waitCooldown(ctx); err != nil {
			return err
		}
		if err := t.limiter.Wait(ctx); err != nil {
			return err
		}
		// Re-check cooldown in case a sibling request set a new 429 cooldown
		// while we were waiting in limiter.Wait.
		if t.CooldownRemaining() <= 0 {
			return nil
		}
	}
}

func (t *SafeTransport) debugf(format string, args ...any) {
	if t == nil || t.debugLog == nil {
		return
	}
	fmt.Fprintf(t.debugLog, "[proton] "+format+"\n", args...)
}

func (t *SafeTransport) logAttempt(method, path string, status int, dur time.Duration, err error) {
	if t.debugLog == nil {
		return
	}
	if err != nil {
		fmt.Fprintf(t.debugLog, "[proton] %s %s -> error (%s)\n", method, path, dur.Round(time.Millisecond))
		return
	}
	fmt.Fprintf(t.debugLog, "[proton] %s %s -> %d (%s)\n", method, path, status, dur.Round(time.Millisecond))
}

func (t *SafeTransport) CooldownRemaining() time.Duration {
	t.mu.Lock()
	until := t.cooldownUntil
	t.mu.Unlock()
	rem := until.Sub(t.now())
	if rem < 0 {
		return 0
	}
	return rem
}

func (t *SafeTransport) record429(d time.Duration, explicit bool) {
	t.mu.Lock()
	t.consecutive429++
	streak := t.consecutive429
	if !explicit {
		switch streak {
		case 1:
			d = defaultRetryAfter
		case 2:
			d = 30 * time.Second
		case 3:
			d = time.Minute
		case 4:
			d = 2 * time.Minute
		default:
			d = maxFallbackRetryAfter
		}
	} else if d > maxExplicitRetryAfter {
		d = maxExplicitRetryAfter
	}
	if d > 0 {
		target := t.now().Add(d)
		if target.After(t.cooldownUntil) {
			t.cooldownUntil = target
		}
	}
	t.mu.Unlock()
	t.debugf("429 cooldown set: %s (explicit=%v streak=%d)", d.Round(time.Second), explicit, streak)
}

func (t *SafeTransport) resetConsecutive429() {
	t.mu.Lock()
	t.consecutive429 = 0
	t.mu.Unlock()
}

func (t *SafeTransport) waitCooldown(ctx context.Context) error {
	for {
		rem := t.CooldownRemaining()
		if rem <= 0 {
			return nil
		}
		if deadline, ok := ctx.Deadline(); ok && t.now().Add(rem).After(deadline) {
			return fmt.Errorf("%w: %w (%s remaining)", ErrRateLimited, context.DeadlineExceeded, rem.Round(time.Second))
		}
		if err := t.sleep(ctx, rem); err != nil {
			return err
		}
	}
}

func parseRetryAfter(val string, now time.Time) (time.Duration, bool) {
	val = strings.TrimSpace(val)
	if val == "" {
		return defaultRetryAfter, false
	}
	if secs, err := strconv.Atoi(val); err == nil {
		if secs <= 0 {
			return defaultRetryAfter, false
		}
		return time.Duration(secs) * time.Second, true
	}
	if ts, err := http.ParseTime(val); err == nil {
		d := ts.Sub(now)
		if d <= 0 {
			return defaultRetryAfter, false
		}
		return d, true
	}
	return defaultRetryAfter, false
}

func sleepContext(ctx context.Context, d time.Duration) error {
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}
