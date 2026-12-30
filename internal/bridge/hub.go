package bridge

import (
	"cmp"
	"context"
	"fmt"
	"io"
	"math/rand/v2"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/emersion/go-imap/v2"
	"golang.org/x/sync/singleflight"

	"github.com/UnderLotus/Neutron-bridge/internal/uidmap"
)

const (
	defaultPollInterval = 120 * time.Second
	defaultPollJitter   = 15 * time.Second
	listPageSize        = 150
	maxFolderMessages   = 50_000
	maxScanRetries      = 2
)

type HubOptions struct {
	ConfigDir      string // empty uses an in-memory UID map
	BodyCacheBytes int64
	MaxMessageCap  int64
	PollInterval   time.Duration
	PollJitter     time.Duration
	Now            func() time.Time
	DebugLog       io.Writer
}

// AccountHub owns one shared ActiveAccount per authenticated username across both
// IMAP and SMTP listeners so single-use refresh tokens are never contested.
type AccountHub struct {
	backend Backend
	opts    HubOptions

	mu          sync.Mutex
	accounts    map[string]*ActiveAccount
	byAccountID map[string]*ActiveAccount
	openingIDs  map[string]bool
	openSF      singleflight.Group
	closed      bool
}

func NewAccountHub(backend Backend, opts HubOptions) *AccountHub {
	if opts.PollInterval <= 0 {
		opts.PollInterval = defaultPollInterval
	}
	if opts.PollJitter < 0 {
		opts.PollJitter = 0
	}
	if opts.PollJitter == 0 && opts.PollInterval == defaultPollInterval {
		opts.PollJitter = defaultPollJitter
	}
	if opts.Now == nil {
		opts.Now = time.Now
	}
	return &AccountHub{
		backend:     backend,
		opts:        opts,
		accounts:    make(map[string]*ActiveAccount),
		byAccountID: make(map[string]*ActiveAccount),
		openingIDs:  make(map[string]bool),
	}
}

// Login coalesces concurrent first-opens via singleflight while verifying every caller's password.
func (h *AccountHub) Login(ctx context.Context, username, password string) (*ActiveAccount, error) {
	key := strings.ToLower(strings.TrimSpace(username))
	if key == "" || password == "" {
		return nil, ErrUnauthorized
	}

	h.mu.Lock()
	if h.closed {
		h.mu.Unlock()
		return nil, ErrAccountClosed
	}
	if existing, ok := h.accounts[key]; ok {
		h.mu.Unlock()
		if !existing.acc.VerifyPassword(password) {
			return nil, ErrUnauthorized
		}
		if err := existing.acc.DegradedErr(); err != nil {
			return nil, err
		}
		return existing, nil
	}
	h.mu.Unlock()

	v, err, _ := h.openSF.Do(key, func() (any, error) {
		h.mu.Lock()
		if h.closed {
			h.mu.Unlock()
			return nil, ErrAccountClosed
		}
		if existing, ok := h.accounts[key]; ok {
			h.mu.Unlock()
			return existing, nil
		}
		h.mu.Unlock()

		acc, err := h.backend.OpenAccount(ctx, username, password)
		if err != nil {
			return nil, err
		}
		accID := acc.AccountID()

		h.mu.Lock()
		if h.closed {
			h.mu.Unlock()
			_ = acc.Close()
			return nil, ErrAccountClosed
		}
		if _, dup := h.byAccountID[accID]; dup || h.openingIDs[accID] {
			h.mu.Unlock()
			_ = acc.Close()
			return nil, fmt.Errorf("%w (%s)", ErrAccountAlreadyOpen, accID)
		}
		h.openingIDs[accID] = true
		h.mu.Unlock()

		uids, err := uidmap.OpenWithClock(h.opts.ConfigDir, accID, h.opts.Now)
		if err != nil {
			h.mu.Lock()
			delete(h.openingIDs, accID)
			h.mu.Unlock()
			_ = acc.Close()
			return nil, err
		}
		active := newActiveAccount(acc, uids, h.opts)
		h.mu.Lock()
		delete(h.openingIDs, accID)
		if h.closed {
			h.mu.Unlock()
			_ = active.Close()
			return nil, ErrAccountClosed
		}
		h.accounts[key] = active
		h.byAccountID[accID] = active
		h.mu.Unlock()
		return active, nil
	})
	if err != nil {
		return nil, err
	}
	active := v.(*ActiveAccount)
	if !active.acc.VerifyPassword(password) {
		return nil, ErrUnauthorized
	}
	if err := active.acc.DegradedErr(); err != nil {
		return nil, err
	}
	return active, nil
}

func (h *AccountHub) Close() error {
	h.mu.Lock()
	h.closed = true
	accs := make([]*ActiveAccount, 0, len(h.accounts))
	for _, a := range h.accounts {
		accs = append(accs, a)
	}
	h.accounts = make(map[string]*ActiveAccount)
	h.byAccountID = make(map[string]*ActiveAccount)
	h.mu.Unlock()

	var firstErr error
	for _, a := range accs {
		if err := a.Close(); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	return firstErr
}

// FolderMsg entries in FolderState.msgs are strictly sorted by UID ascending.
type FolderMsg struct {
	UID     imap.UID
	Meta    MessageMeta
	Deleted bool
}

// Lock ordering: hub.mu -> account.eventMu -> folder.loadMu -> account.mu -> folder.mu -> uidmap.mu.
type FolderState struct {
	LabelID string

	loadMu         sync.Mutex
	mu             sync.Mutex
	loaded         bool
	complete       bool
	uidSorted      bool
	validity       uint32
	msgs           []FolderMsg
	view           *MailboxView
	oversizedUntil time.Time
}

func (f *FolderState) UIDsSortedLocked() bool {
	return f.uidSorted
}

func (f *FolderState) appendLocked(m FolderMsg) {
	if len(f.msgs) > 0 && m.UID <= f.msgs[len(f.msgs)-1].UID {
		f.uidSorted = false
	}
	f.msgs = append(f.msgs, m)
	f.view.QueueNumMessages(uint32(len(f.msgs)))
}

type ActiveAccount struct {
	acc       Account
	uids      *uidmap.Store
	bodyCache *BodyCache
	sentLog   *SentLog
	opts      HubOptions

	// eventMu serializes event-cursor progression with cold-load publication so a
	// concurrent poll can never advance the cursor past an unloaded folder.
	eventMu     sync.Mutex
	eventCursor string

	mu         sync.Mutex
	folders    map[string]*FolderState
	folderDefs []Folder
	pollerOn   bool
	clients    int
	lastPollAt time.Time

	pollWake   chan struct{}
	pollCtx    context.Context
	pollCancel context.CancelFunc
	pollWG     sync.WaitGroup
	closeOnce  sync.Once
}

func newActiveAccount(acc Account, uids *uidmap.Store, opts HubOptions) *ActiveAccount {
	if opts.MaxMessageCap <= 0 {
		opts.MaxMessageCap = DefaultMaxMessageCap
	}
	pollCtx, pollCancel := context.WithCancel(context.Background())
	return &ActiveAccount{
		acc:        acc,
		uids:       uids,
		bodyCache:  NewBodyCache(opts.BodyCacheBytes),
		sentLog:    NewSentLog(opts.Now),
		opts:       opts,
		folders:    make(map[string]*FolderState),
		pollWake:   make(chan struct{}, 1),
		pollCtx:    pollCtx,
		pollCancel: pollCancel,
	}
}

func (a *ActiveAccount) now() time.Time {
	if a.opts.Now != nil {
		return a.opts.Now()
	}
	return time.Now()
}

func (a *ActiveAccount) debugf(format string, args ...any) {
	if a.opts.DebugLog == nil {
		return
	}
	fmt.Fprintf(a.opts.DebugLog, "[bridge] "+format+"\n", args...)
}

func (a *ActiveAccount) AttachClient() {
	a.mu.Lock()
	a.clients++
	n := a.clients
	wake := n == 1
	a.mu.Unlock()
	if wake {
		a.debugf("poller resumed (clients=%d)", n)
		select {
		case a.pollWake <- struct{}{}:
		default:
		}
	}
}

func (a *ActiveAccount) DetachClient() {
	a.mu.Lock()
	if a.clients > 0 {
		a.clients--
	}
	n := a.clients
	a.mu.Unlock()
	if n == 0 {
		a.debugf("poller paused (0 clients)")
	}
}

func (a *ActiveAccount) hasClients() bool {
	a.mu.Lock()
	n := a.clients
	a.mu.Unlock()
	return n > 0
}

func (a *ActiveAccount) Account() Account      { return a.acc }
func (a *ActiveAccount) UIDs() *uidmap.Store   { return a.uids }
func (a *ActiveAccount) BodyCache() *BodyCache { return a.bodyCache }
func (a *ActiveAccount) SentLog() *SentLog     { return a.sentLog }
func (a *ActiveAccount) Username() string      { return a.acc.Username() }
func (a *ActiveAccount) DegradedErr() error    { return a.acc.DegradedErr() }

func (a *ActiveAccount) Folders(ctx context.Context) ([]Folder, error) {
	if err := a.acc.DegradedErr(); err != nil {
		return nil, err
	}
	defs, err := a.acc.Folders(ctx)
	if err != nil {
		return nil, err
	}
	a.mu.Lock()
	a.folderDefs = defs
	a.mu.Unlock()
	return defs, nil
}

func (a *ActiveAccount) FindFolder(ctx context.Context, mailbox string) (Folder, bool, error) {
	a.mu.Lock()
	defs := slices.Clone(a.folderDefs)
	a.mu.Unlock()
	if len(defs) == 0 {
		var err error
		defs, err = a.Folders(ctx)
		if err != nil {
			return Folder{}, false, err
		}
	}
	for _, f := range defs {
		if f.Name == mailbox || (strings.EqualFold(mailbox, "INBOX") && strings.EqualFold(f.Name, "INBOX")) {
			return f, true, nil
		}
	}
	defs, err := a.Folders(ctx)
	if err != nil {
		return Folder{}, false, err
	}
	for _, f := range defs {
		if f.Name == mailbox || (strings.EqualFold(mailbox, "INBOX") && strings.EqualFold(f.Name, "INBOX")) {
			return f, true, nil
		}
	}
	return Folder{}, false, nil
}

func (a *ActiveAccount) FolderState(labelID string) *FolderState {
	a.mu.Lock()
	defer a.mu.Unlock()
	fs, ok := a.folders[labelID]
	if !ok {
		fs = &FolderState{LabelID: labelID}
		a.folders[labelID] = fs
	}
	return fs
}

func (a *ActiveAccount) EnsurePoller(ctx context.Context) error {
	a.mu.Lock()
	if a.pollerOn {
		a.mu.Unlock()
		return nil
	}
	a.mu.Unlock()

	a.eventMu.Lock()
	if a.eventCursor == "" {
		latest, err := a.acc.LatestEventID(ctx)
		if err != nil {
			a.eventMu.Unlock()
			return err
		}
		a.eventCursor = latest
	}
	a.eventMu.Unlock()

	a.mu.Lock()
	if a.pollerOn {
		a.mu.Unlock()
		return nil
	}
	a.pollerOn = true
	if a.lastPollAt.IsZero() {
		a.lastPollAt = a.now()
	}
	a.pollWG.Add(1)
	go a.pollLoop()
	a.mu.Unlock()
	return nil
}

func (a *ActiveAccount) pollLoop() {
	defer a.pollWG.Done()
	const maxBackoff = 15 * time.Minute
	failStreak := 0

	for {
		for !a.hasClients() {
			select {
			case <-a.pollCtx.Done():
				return
			case <-a.pollWake:
			}
		}

		wait := a.nextPollWait(failStreak, maxBackoff)
		if wait > 0 {
			timer := time.NewTimer(wait)
			select {
			case <-a.pollCtx.Done():
				timer.Stop()
				return
			case <-timer.C:
			}
		}
		if !a.hasClients() {
			continue
		}
		if a.acc.DegradedErr() != nil {
			return
		}
		if err := a.PollEventsOnce(a.pollCtx); err != nil {
			failStreak++
			a.debugf("poll failed (streak=%d)", failStreak)
		} else {
			failStreak = 0
		}
	}
}

func (a *ActiveAccount) nextPollWait(failStreak int, maxBackoff time.Duration) time.Duration {
	base := a.opts.PollInterval
	if base <= 0 {
		base = 45 * time.Second
	}
	if failStreak > 0 {
		shift := failStreak
		if shift > 5 {
			shift = 5
		}
		wait := base << shift
		if wait > maxBackoff {
			wait = maxBackoff
		}
		if a.opts.PollJitter > 0 {
			wait += time.Duration(rand.Int64N(int64(a.opts.PollJitter)))
		}
		return wait
	}

	a.mu.Lock()
	last := a.lastPollAt
	a.mu.Unlock()
	if !last.IsZero() {
		elapsed := a.now().Sub(last)
		if elapsed >= base {
			return 0
		}
		base -= elapsed
	}
	if a.opts.PollJitter > 0 {
		base += time.Duration(rand.Int64N(int64(a.opts.PollJitter)))
	}
	return base
}

func (a *ActiveAccount) PollEventsOnce(ctx context.Context) error {
	a.eventMu.Lock()
	defer a.eventMu.Unlock()
	err := a.pollEventsLocked(ctx, false)
	if err == nil {
		a.mu.Lock()
		a.lastPollAt = a.now()
		a.mu.Unlock()
	}
	return err
}

// PollEventsDrained drains pending events and fails closed with ErrEventsIncomplete
// if the event stream still reports More or stalls before catching up.
func (a *ActiveAccount) PollEventsDrained(ctx context.Context) error {
	a.eventMu.Lock()
	defer a.eventMu.Unlock()
	err := a.pollEventsLocked(ctx, true)
	if err == nil {
		a.mu.Lock()
		a.lastPollAt = a.now()
		a.mu.Unlock()
	}
	return err
}

// WithEventLock serializes destructive operations against event publication and reloads.
func (a *ActiveAccount) WithEventLock(fn func() error) error {
	a.eventMu.Lock()
	defer a.eventMu.Unlock()
	return fn()
}

func (a *ActiveAccount) pollEventsLocked(ctx context.Context, requireComplete bool) error {
	if err := a.acc.DegradedErr(); err != nil {
		return err
	}
	if a.eventCursor == "" {
		latest, err := a.acc.LatestEventID(ctx)
		if err != nil {
			return err
		}
		a.eventCursor = latest
	}

	// go-proton-api GetEvent already batches up to 50 event pages internally.
	const maxBatches = 5
	for i := 0; i < maxBatches; i++ {
		prevCursor := a.eventCursor
		batch, err := a.acc.EventsSince(ctx, prevCursor)
		if err != nil {
			return err
		}
		if batch.RefreshMail {
			if err := a.refreshAllLoadedFoldersLocked(ctx); err != nil {
				return err
			}
		} else if len(batch.Messages) > 0 {
			if err := a.ApplyEvents(batch.Messages, nil); err != nil {
				return err
			}
		}
		if batch.NextEventID != "" {
			a.eventCursor = batch.NextEventID
		}
		if !batch.More {
			return nil
		}
		if batch.NextEventID == "" || batch.NextEventID == prevCursor {
			if requireComplete {
				return ErrEventsIncomplete
			}
			return nil
		}
	}
	if requireComplete {
		return ErrEventsIncomplete
	}
	return nil
}

func (a *ActiveAccount) refreshAllLoadedFoldersLocked(ctx context.Context) error {
	a.mu.Lock()
	loaded := make([]*FolderState, 0, len(a.folders))
	for _, f := range a.folders {
		f.mu.Lock()
		isLoaded := f.loaded
		f.mu.Unlock()
		if isLoaded {
			loaded = append(loaded, f)
		}
	}
	a.mu.Unlock()

	a.bodyCache.Clear()
	for _, f := range loaded {
		if err := a.reloadFolderLocked(ctx, f.LabelID, true, true); err != nil {
			return err
		}
	}
	return nil
}

func (a *ActiveAccount) EnsureFolderLoaded(ctx context.Context, labelID string) (*FolderState, error) {
	fs := a.FolderState(labelID)
	fs.mu.Lock()
	ready := fs.loaded && fs.complete
	fs.mu.Unlock()
	if ready {
		return fs, nil
	}
	if err := a.reloadFolder(ctx, labelID, false); err != nil {
		return nil, err
	}
	return fs, nil
}

// ReloadFolder forces an event-cursor fenced reload of labelID.
// Partial listings (page error, 50k cap, mid-load refresh, or unstable multi-page
// offset shift) NEVER emit EXPUNGE or overwrite a prior complete view.
func (a *ActiveAccount) ReloadFolder(ctx context.Context, labelID string) error {
	return a.reloadFolder(ctx, labelID, true)
}

func (a *ActiveAccount) reloadFolder(ctx context.Context, labelID string, force bool) error {
	a.eventMu.Lock()
	defer a.eventMu.Unlock()
	return a.reloadFolderLocked(ctx, labelID, force, false)
}

// reloadFolderLocked requires caller to hold a.eventMu so eventCursor cannot outrun
// cold folder publication.
func (a *ActiveAccount) reloadFolderLocked(ctx context.Context, labelID string, force, fromRefresh bool) error {
	if err := a.acc.DegradedErr(); err != nil {
		return err
	}
	fs := a.FolderState(labelID)
	fs.loadMu.Lock()
	defer fs.loadMu.Unlock()

	fs.mu.Lock()
	ready := fs.loaded && fs.complete
	oversized := !fs.oversizedUntil.IsZero() && a.now().Before(fs.oversizedUntil)
	fs.mu.Unlock()
	if oversized {
		a.debugf("reload folder label=%s skipped: oversized cooldown active", labelID)
		return fmt.Errorf("folder %s exceeds %d message safety cap; refusing incomplete view", labelID, maxFolderMessages)
	}
	if !force && ready {
		return nil
	}

	var (
		byID         map[string]MessageMeta
		reconciledTo string
	)
	reloadStart := a.now()
	totalPages := 0

	for attempt := 0; attempt <= maxScanRetries; attempt++ {
		fenceCursor, err := a.acc.LatestEventID(ctx)
		if err != nil {
			return fmt.Errorf("fence LatestEventID: %w", err)
		}

		byID = make(map[string]MessageMeta)
		pagesFetched := 0
		for page := 0; ; page++ {
			total, metas, err := a.acc.ListMetadataPage(ctx, labelID, page, listPageSize)
			if err != nil {
				return fmt.Errorf("list folder %s page %d: %w", labelID, page, err)
			}
			pagesFetched++
			totalPages++
			for _, m := range metas {
				byID[m.ID] = cloneMeta(m)
			}
			if len(byID) > maxFolderMessages {
				fs.mu.Lock()
				fs.oversizedUntil = a.now().Add(5 * time.Minute)
				fs.mu.Unlock()
				a.debugf("reload folder label=%s aborted: exceeded %d cap", labelID, maxFolderMessages)
				return fmt.Errorf("folder %s exceeds %d message safety cap; refusing incomplete view", labelID, maxFolderMessages)
			}
			if len(metas) == 0 || len(metas) < listPageSize || (total >= 0 && len(byID) >= total) {
				break
			}
		}

		cursor := fenceCursor
		sawRefresh := false
		sawRemovalDuringMultiPage := false
		moreRemaining := false
		for i := 0; i < 5; i++ {
			prevCursor := cursor
			batch, err := a.acc.EventsSince(ctx, prevCursor)
			if err != nil {
				return fmt.Errorf("reconcile fenced events: %w", err)
			}
			if batch.RefreshMail {
				sawRefresh = true
				break
			}
			for _, ev := range batch.Messages {
				switch ev.Action {
				case EventDelete:
					if pagesFetched > 1 {
						sawRemovalDuringMultiPage = true
					}
					delete(byID, ev.ID)
				case EventCreate:
					if ev.Meta != nil && ev.Meta.HasLabel(labelID) {
						byID[ev.ID] = cloneMeta(*ev.Meta)
					}
				case EventUpdate:
					if ev.Meta == nil {
						if pagesFetched > 1 {
							sawRemovalDuringMultiPage = true
						}
						continue
					}
					if ev.Meta.HasLabel(labelID) {
						byID[ev.ID] = cloneMeta(*ev.Meta)
					} else {
						if pagesFetched > 1 {
							sawRemovalDuringMultiPage = true
						}
						delete(byID, ev.ID)
					}
				}
			}
			if batch.NextEventID != "" {
				cursor = batch.NextEventID
			}
			if !batch.More {
				moreRemaining = false
				break
			}
			moreRemaining = true
			if batch.NextEventID == "" || batch.NextEventID == prevCursor {
				break
			}
		}

		if moreRemaining {
			return fmt.Errorf("folder %s event reconciliation exceeded batch limit; refusing incomplete view", labelID)
		}

		// If a multi-page offset scan observed a removal or refresh mid-flight,
		// offset pagination could have skipped an item on a later page: retry scan.
		if sawRefresh || sawRemovalDuringMultiPage {
			if attempt < maxScanRetries {
				a.debugf("reload folder label=%s retrying scan (attempt=%d refresh=%v removal=%v)", labelID, attempt+1, sawRefresh, sawRemovalDuringMultiPage)
				continue
			}
			return fmt.Errorf("folder %s changed during multi-page scan; refusing incomplete view", labelID)
		}

		reconciledTo = cursor
		a.debugf("reload folder label=%s complete: msgs=%d pages=%d dur=%s", labelID, len(byID), totalPages, a.now().Sub(reloadStart).Round(time.Millisecond))
		break
	}

	// Sort ascending by (Time, ID) so new UIDs follow chronological arrival order.
	sorted := make([]MessageMeta, 0, len(byID))
	for _, m := range byID {
		sorted = append(sorted, m)
	}
	slices.SortFunc(sorted, func(x, y MessageMeta) int {
		if x.Time.Before(y.Time) {
			return -1
		}
		if x.Time.After(y.Time) {
			return 1
		}
		return strings.Compare(x.ID, y.ID)
	})

	msgIDs := make([]string, len(sorted))
	for i, m := range sorted {
		msgIDs[i] = m.ID
	}

	// Commit under folder.mu while still holding eventMu so no poll can slip between
	// reconciledTo and publication.
	fs.mu.Lock()
	if !fs.loaded {
		presentSet := make(map[string]bool, len(msgIDs))
		var draftCandidates []string
		for _, m := range sorted {
			presentSet[m.ID] = true
			if labelID == LabelDrafts || m.Draft {
				draftCandidates = append(draftCandidates, m.ID)
			}
		}
		// Reissue persisted draft UIDs loaded from disk on cold load so offline draft
		// edits cannot reuse an older UID, while keeping non-draft UIDs stable.
		unverifiedDrafts := a.uids.LoadedFromDiskIDs(labelID, draftCandidates)
		uids, validity, err := a.uids.ApplyFolderChanges(labelID, unverifiedDrafts, msgIDs, 0, presentSet)
		if err != nil {
			fs.mu.Unlock()
			return fmt.Errorf("persist uids for %s: %w", labelID, err)
		}
		for _, id := range unverifiedDrafts {
			a.bodyCache.Delete(id)
		}
		nextList := make([]FolderMsg, len(sorted))
		for i, m := range sorted {
			nextList[i] = FolderMsg{
				UID:  imap.UID(uids[i]),
				Meta: cloneMeta(m),
			}
		}
		slices.SortFunc(nextList, func(x, y FolderMsg) int {
			return cmp.Compare(x.UID, y.UID)
		})
		fs.validity = validity
		fs.msgs = nextList
		fs.uidSorted = true
		fs.view = NewMailboxView(uint32(len(nextList)))
		fs.loaded = true
		fs.complete = true
		fs.mu.Unlock()
		if a.eventCursor == "" {
			a.eventCursor = reconciledTo
		}
		return nil
	}

	presentMeta := make(map[string]MessageMeta, len(sorted))
	presentSet := make(map[string]bool, len(sorted))
	for _, m := range sorted {
		presentMeta[m.ID] = m
		presentSet[m.ID] = true
	}

	var maxSurvivingUID imap.UID
	var forgetIDs []string
	reissueSet := make(map[string]bool)
	existingSet := make(map[string]bool, len(fs.msgs))
	for _, m := range fs.msgs {
		existingSet[m.Meta.ID] = true
		newMeta, ok := presentMeta[m.Meta.ID]
		if !ok {
			forgetIDs = append(forgetIDs, m.Meta.ID)
			continue
		}
		isDraft := labelID == LabelDrafts || m.Meta.Draft || newMeta.Draft
		if isDraft && (fromRefresh || draftContentChanged(m.Meta, newMeta)) {
			reissueSet[m.Meta.ID] = true
			forgetIDs = append(forgetIDs, m.Meta.ID)
			continue
		}
		if m.UID > maxSurvivingUID {
			maxSurvivingUID = m.UID
		}
	}

	var assignIDs []string
	var assignMetas []MessageMeta
	for _, m := range sorted {
		if !existingSet[m.ID] || reissueSet[m.ID] {
			assignIDs = append(assignIDs, m.ID)
			assignMetas = append(assignMetas, m)
		}
	}

	assignedUIDs, validity, err := a.uids.ApplyFolderChanges(labelID, forgetIDs, assignIDs, uint32(maxSurvivingUID), presentSet)
	if err != nil {
		fs.mu.Unlock()
		return fmt.Errorf("persist uids for %s: %w", labelID, err)
	}

	for _, id := range forgetIDs {
		a.bodyCache.Delete(id)
	}

	// Expunge removed and reissued entries highest seqNum first so lower seqNums remain valid.
	for i := len(fs.msgs) - 1; i >= 0; i-- {
		id := fs.msgs[i].Meta.ID
		if !presentSet[id] || reissueSet[id] {
			seqNum := uint32(i + 1)
			fs.msgs = append(fs.msgs[:i], fs.msgs[i+1:]...)
			fs.view.QueueExpunge(seqNum)
		}
	}

	for i := range fs.msgs {
		id := fs.msgs[i].Meta.ID
		if nm, ok := presentMeta[id]; ok {
			oldFlags := fs.msgs[i].Meta.Flags(fs.msgs[i].Deleted)
			fs.msgs[i].Meta = cloneMeta(nm)
			newFlags := fs.msgs[i].Meta.Flags(fs.msgs[i].Deleted)
			if !slices.Equal(oldFlags, newFlags) {
				fs.view.QueueMessageFlags(uint32(i+1), fs.msgs[i].UID, newFlags, nil)
			}
		}
	}

	additions := make([]FolderMsg, len(assignMetas))
	for i, m := range assignMetas {
		additions[i] = FolderMsg{
			UID:  imap.UID(assignedUIDs[i]),
			Meta: cloneMeta(m),
		}
	}
	slices.SortFunc(additions, func(x, y FolderMsg) int {
		return cmp.Compare(x.UID, y.UID)
	})
	for _, add := range additions {
		fs.appendLocked(add)
	}
	fs.validity = validity
	fs.complete = true
	fs.mu.Unlock()
	return nil
}

func draftContentChanged(oldMeta, newMeta MessageMeta) bool {
	return !oldMeta.Time.Equal(newMeta.Time) ||
		oldMeta.Size != newMeta.Size ||
		oldMeta.Subject != newMeta.Subject ||
		oldMeta.NumAttachments != newMeta.NumAttachments
}

// ResolveOrReserveDestUIDs serializes folder-loaded checks with UID reservation under
// folder.loadMu so a concurrent SELECT cannot interleave with APPENDUID/COPYUID.
func (a *ActiveAccount) ResolveOrReserveDestUIDs(labelID string, ids []string) ([]uint32, uint32, bool, error) {
	if len(ids) == 0 {
		return nil, 0, false, nil
	}
	fs := a.FolderState(labelID)
	fs.loadMu.Lock()
	defer fs.loadMu.Unlock()

	fs.mu.Lock()
	loaded := fs.loaded
	fs.mu.Unlock()

	if loaded {
		val, err := a.uids.UIDValidity(labelID)
		if err != nil {
			return nil, 0, false, err
		}
		out := make([]uint32, len(ids))
		for i, id := range ids {
			u, ok := a.uids.Lookup(labelID, id)
			if !ok {
				return nil, 0, false, nil
			}
			out[i] = u
		}
		return out, val, true, nil
	}

	uids, val, err := a.uids.AssignBatch(labelID, ids)
	if err != nil {
		return nil, 0, false, err
	}
	return uids, val, true, nil
}

func (a *ActiveAccount) IsFolderLoaded(labelID string) bool {
	a.mu.Lock()
	fs, ok := a.folders[labelID]
	a.mu.Unlock()
	if !ok {
		return false
	}
	fs.mu.Lock()
	loaded := fs.loaded
	fs.mu.Unlock()
	return loaded
}

func (a *ActiveAccount) ApplyEvents(events []MessageEvent, source *SessionView) error {
	if len(events) == 0 {
		return nil
	}
	var invalidateIDs []string
	seenInv := make(map[string]bool)
	for _, ev := range events {
		if ev.Action == EventDelete || (ev.Action == EventUpdate && ev.ContentChanged) {
			a.bodyCache.Delete(ev.ID)
			if !seenInv[ev.ID] {
				seenInv[ev.ID] = true
				invalidateIDs = append(invalidateIDs, ev.ID)
			}
		}
	}

	a.mu.Lock()
	folders := make([]*FolderState, 0, len(a.folders))
	for _, f := range a.folders {
		folders = append(folders, f)
	}
	a.mu.Unlock()

	loadedLabels := make(map[string]bool, len(folders))
	for _, fs := range folders {
		fs.mu.Lock()
		isLoaded := fs.loaded && fs.view != nil
		fs.mu.Unlock()
		if isLoaded {
			loadedLabels[fs.LabelID] = true
		}
	}

	// Invalidate persisted UIDs in unloaded folders before advancing the event cursor
	// so cold-loading those folders later never reuses a pre-edit UID.
	if len(invalidateIDs) > 0 {
		if err := a.uids.ForgetAcrossUnloaded(loadedLabels, invalidateIDs...); err != nil {
			return err
		}
	}

	for _, fs := range folders {
		if err := a.applyEventsToFolder(fs, events, source); err != nil {
			return err
		}
	}
	return nil
}

func (a *ActiveAccount) applyEventsToFolder(fs *FolderState, events []MessageEvent, source *SessionView) error {
	fs.mu.Lock()
	defer fs.mu.Unlock()

	if !fs.loaded || fs.view == nil {
		return nil
	}

	type actionKind int
	const (
		actNone actionKind = iota
		actRemove
		actUpsert
	)
	type effect struct {
		kind    actionKind
		meta    MessageMeta
		reissue bool
	}
	effects := make(map[string]effect)
	order := make([]string, 0, len(events))
	for _, ev := range events {
		prev, seen := effects[ev.ID]
		if !seen {
			order = append(order, ev.ID)
		}
		switch ev.Action {
		case EventDelete:
			effects[ev.ID] = effect{kind: actRemove}
		case EventCreate:
			if ev.Meta == nil {
				continue
			}
			if ev.Meta.HasLabel(fs.LabelID) {
				effects[ev.ID] = effect{kind: actUpsert, meta: cloneMeta(*ev.Meta)}
			} else {
				effects[ev.ID] = effect{kind: actRemove}
			}
		case EventUpdate:
			if ev.Meta == nil {
				continue
			}
			if ev.Meta.HasLabel(fs.LabelID) {
				effects[ev.ID] = effect{
					kind:    actUpsert,
					meta:    cloneMeta(*ev.Meta),
					reissue: prev.reissue || ev.ContentChanged,
				}
			} else {
				effects[ev.ID] = effect{kind: actRemove}
			}
		}
	}

	var toForget []string
	var maxSurvivingUID imap.UID
	existingSet := make(map[string]bool, len(fs.msgs))
	for _, m := range fs.msgs {
		existingSet[m.Meta.ID] = true
		eff, ok := effects[m.Meta.ID]
		if ok && (eff.kind == actRemove || (eff.kind == actUpsert && eff.reissue)) {
			toForget = append(toForget, m.Meta.ID)
			continue
		}
		if m.UID > maxSurvivingUID {
			maxSurvivingUID = m.UID
		}
	}

	var newIDs []string
	var newMetas []MessageMeta
	for _, id := range order {
		eff := effects[id]
		if eff.kind == actUpsert && (!existingSet[id] || eff.reissue) {
			newIDs = append(newIDs, id)
			newMetas = append(newMetas, eff.meta)
		}
	}

	var pending []FolderMsg
	if len(toForget) > 0 || len(newIDs) > 0 {
		newUIDs, _, err := a.uids.ApplyFolderChanges(fs.LabelID, toForget, newIDs, uint32(maxSurvivingUID), nil)
		if err != nil {
			return err
		}
		if len(newMetas) > 0 {
			pending = make([]FolderMsg, len(newMetas))
			for i, meta := range newMetas {
				pending[i] = FolderMsg{
					UID:  imap.UID(newUIDs[i]),
					Meta: cloneMeta(meta),
				}
			}
		}
	}

	// Expunge highest seqNum first so lower seqNums remain valid.
	for i := len(fs.msgs) - 1; i >= 0; i-- {
		eff, ok := effects[fs.msgs[i].Meta.ID]
		if ok && (eff.kind == actRemove || (eff.kind == actUpsert && eff.reissue)) {
			seqNum := uint32(i + 1)
			fs.msgs = append(fs.msgs[:i], fs.msgs[i+1:]...)
			fs.view.QueueExpunge(seqNum)
		}
	}

	for i := range fs.msgs {
		eff, ok := effects[fs.msgs[i].Meta.ID]
		if !ok || eff.kind != actUpsert {
			continue
		}
		oldFlags := fs.msgs[i].Meta.Flags(fs.msgs[i].Deleted)
		fs.msgs[i].Meta = cloneMeta(eff.meta)
		newFlags := fs.msgs[i].Meta.Flags(fs.msgs[i].Deleted)
		if !slices.Equal(oldFlags, newFlags) {
			fs.view.QueueMessageFlags(uint32(i+1), fs.msgs[i].UID, newFlags, source)
		}
	}

	slices.SortFunc(pending, func(x, y FolderMsg) int {
		return cmp.Compare(x.UID, y.UID)
	})
	for _, m := range pending {
		fs.appendLocked(m)
	}
	return nil
}

func (a *ActiveAccount) FetchMessage(ctx context.Context, msgID string) (*MessageContent, error) {
	if err := a.acc.DegradedErr(); err != nil {
		return nil, err
	}
	return a.bodyCache.GetOrLoadMessage(ctx, msgID, func(loadCtx context.Context) (*MessageContent, error) {
		return a.acc.FetchMessage(loadCtx, msgID)
	})
}

func (a *ActiveAccount) FetchAttachmentEncoded(ctx context.Context, mc *MessageContent, att AttachmentInfo) ([]byte, error) {
	if err := a.acc.DegradedErr(); err != nil {
		return nil, err
	}
	return a.bodyCache.GetOrLoadAttachment(ctx, mc.ID, att.ID, func(loadCtx context.Context) ([]byte, error) {
		raw, err := a.acc.FetchAttachment(loadCtx, mc.ID, mc.AddressID, att)
		if err != nil {
			return nil, err
		}
		return EncodeAttachmentBody(att.MIMEType, raw), nil
	})
}

func (a *ActiveAccount) AssembleRelated(ctx context.Context, mc *MessageContent) ([]byte, error) {
	if err := a.checkRawBudget(mc, mc.InlineAtts); err != nil {
		return nil, err
	}
	running := int64(len(mc.HeaderBytes) + len(mc.TextEncodedBody))
	inlineEnc := make([][]byte, len(mc.InlineAtts))
	for i, att := range mc.InlineAtts {
		enc, err := a.FetchAttachmentEncoded(ctx, mc, att)
		if err != nil {
			return nil, err
		}
		actual := DecodedAttachmentSize(att.MIMEType, enc)
		if actual > a.opts.MaxMessageCap-running {
			return nil, fmt.Errorf("message %s with inline attachments: %w (%d bytes)", mc.ID, ErrMessageTooLarge, a.opts.MaxMessageCap)
		}
		running += actual
		inlineEnc[i] = enc
	}
	return AssembleRelatedBody(mc, inlineEnc), nil
}

func (a *ActiveAccount) AssembleFullRFC822(ctx context.Context, mc *MessageContent) ([]byte, error) {
	if mc.FullRFC822 != nil {
		return mc.FullRFC822, nil
	}
	allAtts := make([]AttachmentInfo, 0, len(mc.InlineAtts)+len(mc.RegularAtts))
	allAtts = append(allAtts, mc.InlineAtts...)
	allAtts = append(allAtts, mc.RegularAtts...)
	if err := a.checkRawBudget(mc, allAtts); err != nil {
		return nil, err
	}

	running := int64(len(mc.HeaderBytes) + len(mc.TextEncodedBody))
	inlineEnc := make([][]byte, len(mc.InlineAtts))
	for i, att := range mc.InlineAtts {
		enc, err := a.FetchAttachmentEncoded(ctx, mc, att)
		if err != nil {
			return nil, err
		}
		actual := DecodedAttachmentSize(att.MIMEType, enc)
		if actual > a.opts.MaxMessageCap-running {
			return nil, fmt.Errorf("message %s with attachments: %w (%d bytes)", mc.ID, ErrMessageTooLarge, a.opts.MaxMessageCap)
		}
		running += actual
		inlineEnc[i] = enc
	}
	regEnc := make([][]byte, len(mc.RegularAtts))
	for i, att := range mc.RegularAtts {
		enc, err := a.FetchAttachmentEncoded(ctx, mc, att)
		if err != nil {
			return nil, err
		}
		actual := DecodedAttachmentSize(att.MIMEType, enc)
		if actual > a.opts.MaxMessageCap-running {
			return nil, fmt.Errorf("message %s with attachments: %w (%d bytes)", mc.ID, ErrMessageTooLarge, a.opts.MaxMessageCap)
		}
		running += actual
		regEnc[i] = enc
	}
	return AssembleFullRFC822(mc, inlineEnc, regEnc)
}

func (a *ActiveAccount) checkRawBudget(mc *MessageContent, atts []AttachmentInfo) error {
	total := int64(len(mc.HeaderBytes) + len(mc.TextEncodedBody))
	if total > a.opts.MaxMessageCap {
		return fmt.Errorf("message %s: %w (%d bytes)", mc.ID, ErrMessageTooLarge, a.opts.MaxMessageCap)
	}
	for _, att := range atts {
		if att.Size < 0 || att.Size > a.opts.MaxMessageCap-total {
			return fmt.Errorf("message %s with attachments: %w (%d bytes)", mc.ID, ErrMessageTooLarge, a.opts.MaxMessageCap)
		}
		total += att.Size
	}
	return nil
}

func (a *ActiveAccount) FetchRawRFC822(ctx context.Context, msgID string) ([]byte, error) {
	mc, err := a.FetchMessage(ctx, msgID)
	if err != nil {
		return nil, err
	}
	return a.AssembleFullRFC822(ctx, mc)
}

func (f *FolderState) WithLock(fn func(validity uint32, msgs []FolderMsg, view *MailboxView)) {
	f.mu.Lock()
	defer f.mu.Unlock()
	fn(f.validity, f.msgs, f.view)
}

func (f *FolderState) WithLockMut(fn func(validity uint32, msgs *[]FolderMsg, view *MailboxView) error) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	return fn(f.validity, &f.msgs, f.view)
}

func (a *ActiveAccount) Close() error {
	var err error
	a.closeOnce.Do(func() {
		a.pollCancel()
		a.pollWG.Wait()
		err = a.acc.Close()
	})
	return err
}
