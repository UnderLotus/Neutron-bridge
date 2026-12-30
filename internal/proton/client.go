package proton

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"sync"
	"sync/atomic"
	"time"

	"github.com/ProtonMail/gluon/async"
	goproton "github.com/ProtonMail/go-proton-api"
	"github.com/ProtonMail/gopenpgp/v2/crypto"
	"golang.org/x/crypto/chacha20poly1305"

	"github.com/UnderLotus/Neutron-bridge/internal/store"
)

const (
	DefaultAppVersion    = "other"
	DefaultMaxInFlight   = 4
	DefaultMaxMessageCap = 25 << 20

	metadataPageTimeout  = 30 * time.Second
	maxMetadataPageTries = 6 // 1 initial + up to 4 stale retries + 1 possible 401 retry
)

var (
	// ErrSessionDegraded indicates token rotation failed to persist to disk;
	// normal operation must stop so a single-use refresh token is not lost.
	ErrSessionDegraded = errors.New("session persistence failed; re-authenticate with `neutron-bridge auth`")
	ErrSessionRevoked  = errors.New("proton session revoked; re-authenticate with `neutron-bridge auth`")
	ErrSessionClosed   = errors.New("proton session closed")
)

type Options struct {
	HostURL       string
	AppVersion    string
	RateLimit     float64
	RateBurst     int
	MaxInFlight   int
	MaxMessageCap int64
	BaseTransport http.RoundTripper
	Debug         bool
	DebugLog      io.Writer
}

func NewManager(opts Options) (*goproton.Manager, *SafeTransport) {
	return newManagerWithTransport(opts, nil)
}

func newManagerWithTransport(opts Options, tr *SafeTransport) (*goproton.Manager, *SafeTransport) {
	if tr == nil {
		var debugOut io.Writer
		if opts.Debug {
			debugOut = opts.DebugLog
			if debugOut == nil {
				debugOut = os.Stderr
			}
		}
		tr = NewSafeTransport(TransportConfig{
			Base:      opts.BaseTransport,
			RateLimit: opts.RateLimit,
			RateBurst: opts.RateBurst,
			DebugLog:  debugOut,
		})
	}
	appVer := opts.AppVersion
	if appVer == "" {
		appVer = DefaultAppVersion
	}
	mOpts := []goproton.Option{
		goproton.WithTransport(tr),
		goproton.WithAppVersion(appVer),
		// Disable Resty's blind retry loop so only SafeTransport retries idempotent requests.
		goproton.WithRetryCount(0),
	}
	if opts.HostURL != "" {
		mOpts = append(mOpts, goproton.WithHostURL(opts.HostURL))
	}
	return goproton.New(mOpts...), tr
}

type AuthPrompts struct {
	LoginPassword   func() ([]byte, error)
	MailboxPassword func() ([]byte, error)
	TOTP            PromptFunc
	HV              func(ctx context.Context, details *goproton.APIHVDetails) (*goproton.APIHVDetails, error)
}

func Authenticate(ctx context.Context, opts Options, username string, prompts AuthPrompts) (store.SessionRecord, error) {
	if prompts.LoginPassword == nil {
		return store.SessionRecord{}, fmt.Errorf("missing login password prompt")
	}
	loginPass, err := prompts.LoginPassword()
	if err != nil {
		return store.SessionRecord{}, err
	}
	defer store.ZeroBytes(loginPass)

	mgr, _ := NewManager(opts)
	defer mgr.Close()

	client, auth, err := mgr.NewClientWithLogin(ctx, username, loginPass)
	if err != nil {
		var apiErr *goproton.APIError
		if errors.As(err, &apiErr) && apiErr.IsHVError() {
			if prompts.HV == nil {
				return store.SessionRecord{}, fmt.Errorf("human verification required: %w", err)
			}
			details, hvErr := apiErr.GetHVDetails()
			if hvErr != nil {
				return store.SessionRecord{}, fmt.Errorf("parse human verification details: %w", hvErr)
			}
			solved, hvErr := prompts.HV(ctx, details)
			if hvErr != nil {
				return store.SessionRecord{}, hvErr
			}
			client, auth, err = mgr.NewClientWithLoginWithHVToken(ctx, username, loginPass, solved)
		}
	}
	if err != nil {
		return store.SessionRecord{}, fmt.Errorf("proton login failed: %w", err)
	}
	defer client.Close()

	// Capture any mid-auth token rotation (e.g., if a post-login call triggers refresh).
	var authMu sync.Mutex
	latestUID := auth.UID
	latestAccess := auth.AccessToken
	latestRefresh := auth.RefreshToken
	client.AddAuthHandler(func(a goproton.Auth) {
		authMu.Lock()
		if a.UID != "" {
			latestUID = a.UID
		}
		if a.AccessToken != "" {
			latestAccess = a.AccessToken
		}
		if a.RefreshToken != "" {
			latestRefresh = a.RefreshToken
		}
		authMu.Unlock()
	})

	if auth.TwoFA.Enabled != 0 {
		if auth.TwoFA.Enabled&goproton.HasTOTP == 0 {
			return store.SessionRecord{}, fmt.Errorf("2FA enabled without TOTP (FIDO2/hardware keys are not yet supported)")
		}
		if prompts.TOTP == nil {
			return store.SessionRecord{}, fmt.Errorf("TOTP 2FA required")
		}
		code, err := prompts.TOTP("2FA TOTP code: ")
		if err != nil {
			return store.SessionRecord{}, err
		}
		if err := client.Auth2FA(ctx, goproton.Auth2FAReq{TwoFactorCode: code}); err != nil {
			return store.SessionRecord{}, fmt.Errorf("2FA verification failed: %w", err)
		}
	}

	var mailboxPass []byte
	if auth.PasswordMode == goproton.TwoPasswordMode {
		if prompts.MailboxPassword == nil {
			return store.SessionRecord{}, fmt.Errorf("two-password mode requires mailbox password prompt")
		}
		mailboxPass, err = prompts.MailboxPassword()
		if err != nil {
			return store.SessionRecord{}, err
		}
		defer store.ZeroBytes(mailboxPass)
	} else {
		mailboxPass = loginPass
	}

	user, err := client.GetUser(ctx)
	if err != nil {
		return store.SessionRecord{}, fmt.Errorf("fetch user: %w", err)
	}
	addrs, err := client.GetAddresses(ctx)
	if err != nil {
		return store.SessionRecord{}, fmt.Errorf("fetch addresses: %w", err)
	}
	salts, err := client.GetSalts(ctx)
	if err != nil {
		return store.SessionRecord{}, fmt.Errorf("fetch key salts: %w", err)
	}

	primaryKey, ok := selectPrimaryKey(user.Keys)
	if !ok {
		return store.SessionRecord{}, fmt.Errorf("account has no active primary user key")
	}
	saltedKeyPass, err := salts.SaltForKey(mailboxPass, primaryKey.ID)
	if err != nil {
		return store.SessionRecord{}, fmt.Errorf("derive salted key password: %w", err)
	}

	// Verify unlock immediately so wrong mailbox password fails fast before saving.
	userKR, addrKRs, err := goproton.Unlock(user, addrs, saltedKeyPass, async.NoopPanicHandler{})
	if err != nil {
		store.ZeroBytes(saltedKeyPass)
		return store.SessionRecord{}, fmt.Errorf("unlock PGP keys: %w", err)
	}
	userKR.ClearPrivateParams()
	for _, kr := range addrKRs {
		kr.ClearPrivateParams()
	}

	authMu.Lock()
	uid, acc, ref := latestUID, latestAccess, latestRefresh
	authMu.Unlock()

	return store.SessionRecord{
		UID:           uid,
		AccessToken:   acc,
		RefreshToken:  ref,
		PrimaryKeyID:  primaryKey.ID,
		SaltedKeyPass: saltedKeyPass,
	}, nil
}

// selectPrimaryKey finds the primary key without calling SDK Keys.Primary(), which panics if absent.
func selectPrimaryKey(keys goproton.Keys) (goproton.Key, bool) {
	for _, k := range keys {
		if k.Primary && k.ID != "" {
			return k, true
		}
	}
	for _, k := range keys {
		if k.Active && k.ID != "" {
			return k, true
		}
	}
	return goproton.Key{}, false
}

type Session struct {
	username      string
	mgr           *goproton.Manager
	transport     *SafeTransport
	client        *goproton.Client
	user          goproton.User
	addresses     []goproton.Address
	userKR        *crypto.KeyRing
	addrKRs       map[string]*crypto.KeyRing
	bridgeKey     [chacha20poly1305.KeySize]byte
	inFlightSem   chan struct{}
	maxMessageCap int64

	baseCtx    context.Context
	cancelBase context.CancelFunc
	opMu       sync.RWMutex
	closed     bool

	degradedOnce sync.Once
	degradedCh   chan struct{}
	degradedErr  atomic.Pointer[error]
	closeOnce    sync.Once
}

type sessionGuard struct {
	transport *SafeTransport

	mu          sync.Mutex
	revoked     bool
	revokedHash [sha256.Size]byte
	lastHash    [sha256.Size]byte
}

func credentialDigest(uid, refreshToken string) [sha256.Size]byte {
	return sha256.Sum256([]byte(uid + "\x00" + refreshToken))
}

func (g *sessionGuard) isRevoked(hash [sha256.Size]byte) bool {
	if g == nil {
		return false
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.revoked && g.revokedHash == hash
}

func (g *sessionGuard) markRevoked(hash [sha256.Size]byte) {
	if g == nil {
		return
	}
	g.mu.Lock()
	g.revoked = true
	g.revokedHash = hash
	g.mu.Unlock()
}

func (g *sessionGuard) prepareForCredentials(hash [sha256.Size]byte) {
	if g == nil {
		return
	}
	g.mu.Lock()
	changed := g.lastHash != hash
	g.lastHash = hash
	if changed {
		g.revoked = false
		g.revokedHash = [sha256.Size]byte{}
	}
	g.mu.Unlock()
	if changed && g.transport != nil {
		g.transport.ResetRefreshCache()
	}
}

func OpenSession(ctx context.Context, opts Options, sessStore *store.Store, username, bridgePassword string) (*Session, error) {
	return openSessionWithGuard(ctx, opts, sessStore, username, bridgePassword, nil)
}

func openSessionWithGuard(ctx context.Context, opts Options, sessStore *store.Store, username, bridgePassword string, guard *sessionGuard) (*Session, error) {
	rec, key, err := sessStore.Load(username, bridgePassword)
	if err != nil {
		return nil, err
	}
	defer store.ZeroBytes(rec.SaltedKeyPass)

	credHash := credentialDigest(rec.UID, rec.RefreshToken)
	if guard != nil {
		if guard.isRevoked(credHash) {
			return nil, ErrSessionRevoked
		}
		guard.prepareForCredentials(credHash)
	}

	var sharedTr *SafeTransport
	if guard != nil {
		sharedTr = guard.transport
	}
	mgr, tr := newManagerWithTransport(opts, sharedTr)
	client := mgr.NewClient(rec.UID, rec.AccessToken, rec.RefreshToken)

	maxInFlight := opts.MaxInFlight
	if maxInFlight <= 0 {
		maxInFlight = DefaultMaxInFlight
	}
	maxCap := opts.MaxMessageCap
	if maxCap <= 0 {
		maxCap = DefaultMaxMessageCap
	}

	baseCtx, cancelBase := context.WithCancel(context.Background())
	s := &Session{
		username:      username,
		mgr:           mgr,
		transport:     tr,
		client:        client,
		bridgeKey:     key,
		inFlightSem:   make(chan struct{}, maxInFlight),
		maxMessageCap: maxCap,
		baseCtx:       baseCtx,
		cancelBase:    cancelBase,
		degradedCh:    make(chan struct{}),
	}

	var (
		authSaveMu  sync.Mutex
		lastUID     = rec.UID
		lastAcc     = rec.AccessToken
		lastRef     = rec.RefreshToken
		currentHash = credHash
	)

	// Register handlers BEFORE any API call.
	// IMPORTANT: go-proton-api invokes AuthHandler while holding client's internal
	// authLock and hookLock. This callback MUST ONLY acquire leaf locks
	// and NEVER re-enter client or wait on hub/account locks.
	client.AddAuthHandler(func(a goproton.Auth) {
		authSaveMu.Lock()
		same := a.UID == lastUID && a.AccessToken == lastAcc && a.RefreshToken == lastRef
		if !same {
			lastUID, lastAcc, lastRef = a.UID, a.AccessToken, a.RefreshToken
			currentHash = credentialDigest(a.UID, a.RefreshToken)
		}
		authSaveMu.Unlock()
		if same {
			return
		}
		if err := sessStore.UpdateTokens(username, s.bridgeKey, a.UID, a.AccessToken, a.RefreshToken); err != nil {
			s.markDegraded(fmt.Errorf("%w: %v", ErrSessionDegraded, err))
			return
		}
		s.transport.debugf("session tokens rotated and persisted")
	})
	client.AddDeauthHandler(func() {
		authSaveMu.Lock()
		h := currentHash
		authSaveMu.Unlock()
		guard.markRevoked(h)
		s.transport.debugf("session revoked by Proton (deauth)")
		s.markDegraded(ErrSessionRevoked)
	})

	user, err := client.GetUser(ctx)
	if err := s.checkResult(err, "restore session (GetUser)"); err != nil {
		s.Close()
		return nil, err
	}

	addrs, err := client.GetAddresses(ctx)
	if err := s.checkResult(err, "fetch addresses"); err != nil {
		s.Close()
		return nil, err
	}

	userKR, addrKRs, err := goproton.Unlock(user, addrs, rec.SaltedKeyPass, async.NoopPanicHandler{})
	if err != nil {
		s.Close()
		return nil, fmt.Errorf("unlock PGP keys (if you changed keys, re-run `neutron-bridge auth %s`): %w", username, err)
	}

	s.user = user
	s.addresses = addrs
	s.userKR = userKR
	s.addrKRs = addrKRs
	return s, nil
}

func (s *Session) markDegraded(err error) {
	s.degradedOnce.Do(func() {
		e := err
		s.degradedErr.Store(&e)
		close(s.degradedCh)
	})
}

// checkResult enforces fail-closed degradation: even if an SDK retry succeeded after
// a failed refresh-token save, the session surfaces the degradation error immediately.
func (s *Session) checkResult(err error, op string) error {
	if dErr := s.DegradedErr(); dErr != nil {
		return dErr
	}
	if err != nil {
		return fmt.Errorf("%s: %w", op, err)
	}
	return nil
}

// beginOp acquires a shared read lock so Close() drains all active callers before
// clearing key material or closing the SDK client.
func (s *Session) beginOp(ctx context.Context) (context.Context, func(), error) {
	if err := s.DegradedErr(); err != nil {
		return nil, nil, err
	}
	s.opMu.RLock()
	if s.closed {
		s.opMu.RUnlock()
		return nil, nil, ErrSessionClosed
	}
	opCtx, cancel := context.WithCancel(ctx)
	stop := context.AfterFunc(s.baseCtx, cancel)
	release := func() {
		stop()
		cancel()
		s.opMu.RUnlock()
	}
	return opCtx, release, nil
}

func (s *Session) Degraded() <-chan struct{} {
	return s.degradedCh
}

func (s *Session) DegradedErr() error {
	p := s.degradedErr.Load()
	if p == nil {
		return nil
	}
	return *p
}

func (s *Session) User() goproton.User { return s.user }

func (s *Session) Addresses() []goproton.Address { return s.addresses }

func (s *Session) GetLabels(ctx context.Context, types ...goproton.LabelType) ([]goproton.Label, error) {
	opCtx, release, err := s.beginOp(ctx)
	if err != nil {
		return nil, err
	}
	defer release()

	labels, err := s.client.GetLabels(opCtx, types...)
	if err := s.checkResult(err, "GetLabels"); err != nil {
		return nil, err
	}
	return labels, nil
}

func (s *Session) GetMessageMetadataPage(ctx context.Context, page, pageSize int, filter goproton.MessageFilter) ([]goproton.MessageMetadata, error) {
	opCtx, release, err := s.beginOp(ctx)
	if err != nil {
		return nil, err
	}
	defer release()
	return s.getMessageMetadataPageLocked(opCtx, page, pageSize, filter)
}

// getMessageMetadataPageLocked requires caller to already hold beginOp (opMu.RLock)
// so nested lookups never re-enter opMu.RLock and deadlock against Close's opMu.Lock.
func (s *Session) getMessageMetadataPageLocked(opCtx context.Context, page, pageSize int, filter goproton.MessageFilter) ([]goproton.MessageMetadata, error) {
	// Pinned go-proton-api loops indefinitely while a response reports Stale=1.
	// Bound both wall time and stale-attempt count per page.
	pageCtx, cancel := context.WithTimeout(opCtx, metadataPageTimeout)
	defer cancel()
	pageCtx = withRequestBudget(pageCtx, maxMetadataPageTries, ErrMetadataStaleLimit)

	metas, err := s.client.GetMessageMetadataPage(pageCtx, page, pageSize, filter)
	if err := s.checkResult(err, "GetMessageMetadataPage"); err != nil {
		return nil, err
	}
	return metas, nil
}

// ExactKeyRingForAddress never falls back to another address key; required for outbound signing/encryption.
func (s *Session) ExactKeyRingForAddress(addrID string) (*crypto.KeyRing, bool) {
	kr, ok := s.addrKRs[addrID]
	return kr, ok
}

func (s *Session) KeyRingForAddress(addrID string) (*crypto.KeyRing, bool) {
	if kr, ok := s.addrKRs[addrID]; ok {
		return kr, true
	}
	for _, kr := range s.addrKRs {
		return kr, true
	}
	return nil, false
}

func (s *Session) FetchRawRFC822(ctx context.Context, msgID string) ([]byte, error) {
	opCtx, release, err := s.beginOp(ctx)
	if err != nil {
		return nil, err
	}
	defer release()

	select {
	case s.inFlightSem <- struct{}{}:
		defer func() { <-s.inFlightSem }()
	case <-opCtx.Done():
		return nil, opCtx.Err()
	}

	msg, err := s.client.GetMessage(opCtx, msgID)
	if err := s.checkResult(err, "GetMessage"); err != nil {
		return nil, err
	}
	kr, ok := s.KeyRingForAddress(msg.AddressID)
	if !ok {
		return nil, fmt.Errorf("no unlocked keyring for message %s (address %s)", msgID, msg.AddressID)
	}

	var totalBytes int64 = int64(len(msg.Body)) + int64(len(msg.Header))
	if totalBytes > s.maxMessageCap {
		return nil, fmt.Errorf("message %s exceeds max size cap (%d bytes)", msgID, s.maxMessageCap)
	}

	attData := make(map[string][]byte, len(msg.Attachments))
	for _, att := range msg.Attachments {
		if totalBytes+att.Size > s.maxMessageCap {
			return nil, fmt.Errorf("message %s with attachments exceeds max size cap (%d bytes)", msgID, s.maxMessageCap)
		}
		var buf bytes.Buffer
		err := s.client.GetAttachmentInto(opCtx, att.ID, &limitedWriter{w: &buf, remaining: s.maxMessageCap - totalBytes})
		if err := s.checkResult(err, "GetAttachmentInto"); err != nil {
			return nil, err
		}
		attData[att.ID] = buf.Bytes()
		totalBytes += int64(buf.Len())
	}

	return goproton.BuildRFC822(kr, msg, attData)
}

func (s *Session) Close() error {
	s.closeOnce.Do(func() {
		s.cancelBase()
		s.opMu.Lock()
		s.closed = true
		s.opMu.Unlock()

		if s.userKR != nil {
			s.userKR.ClearPrivateParams()
		}
		for _, kr := range s.addrKRs {
			kr.ClearPrivateParams()
		}
		store.ZeroBytes(s.bridgeKey[:])
		if s.client != nil {
			s.client.Close()
		}
		if s.mgr != nil {
			s.mgr.Close()
		}
	})
	return nil
}

type limitedWriter struct {
	w         io.Writer
	remaining int64
}

func (lw *limitedWriter) ReadFrom(r io.Reader) (int64, error) {
	lr := &io.LimitedReader{R: r, N: lw.remaining + 1}
	n, err := io.Copy(lw.w, lr)
	if n > lw.remaining {
		return n, fmt.Errorf("attachment exceeded size limit")
	}
	lw.remaining -= n
	return n, err
}
