package bridge

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/mail"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	gomail "github.com/emersion/go-message/mail"
)

const (
	DemoUsername = "demo@neutron.local"
	DemoPassword = "demo"
)

type memMessage struct {
	meta    MessageMeta
	raw     []byte
	lazy    *MessageContent
	atts    map[string][]byte
	attErrs map[string]error
}

type MemoryBackend struct {
	mu       sync.Mutex
	accounts map[string]*MemoryAccount
}

func NewMemoryBackend() *MemoryBackend {
	return &MemoryBackend{accounts: make(map[string]*MemoryAccount)}
}

func NewDemoBackend() *MemoryBackend {
	b := NewMemoryBackend()
	acc := NewMemoryAccount(DemoUsername, DemoPassword)
	now := time.Now().UTC().Truncate(time.Second)

	acc.AddRawMessage(
		"msg-1",
		[]string{LabelInbox, LabelAllMail},
		true,
		now.Add(-2*time.Hour),
		"From: Ada Lovelace <ada@example.org>\r\n"+
			"To: Demo User <demo@neutron.local>\r\n"+
			"Subject: Welcome to Neutron-bridge\r\n"+
			"Date: "+now.Add(-2*time.Hour).Format(time.RFC1123Z)+"\r\n"+
			"Message-ID: <welcome-1@example.org>\r\n"+
			"Content-Type: text/plain; charset=utf-8\r\n"+
			"\r\n"+
			"Hello from Neutron-bridge demo mode!\r\n",
	)
	acc.AddRawMessage(
		"msg-2",
		[]string{LabelInbox, LabelAllMail},
		false,
		now.Add(-1*time.Hour),
		"From: Grace Hopper <grace@example.org>\r\n"+
			"To: Demo User <demo@neutron.local>\r\n"+
			"Subject: Re: Welcome to Neutron-bridge\r\n"+
			"In-Reply-To: <welcome-1@example.org>\r\n"+
			"References: <welcome-1@example.org>\r\n"+
			"Date: "+now.Add(-1*time.Hour).Format(time.RFC1123Z)+"\r\n"+
			"Message-ID: <reply-2@example.org>\r\n"+
			"Content-Type: text/plain; charset=utf-8\r\n"+
			"\r\n"+
			"Threading headers are preserved for Godwit and Thunderbird.\r\n",
	)
	b.AddAccount(acc)
	return b
}

func (b *MemoryBackend) AddAccount(acc *MemoryAccount) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.accounts[strings.ToLower(acc.username)] = acc
}

func (b *MemoryBackend) ListUsernames() ([]string, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	out := make([]string, 0, len(b.accounts))
	for _, a := range b.accounts {
		out = append(out, a.username)
	}
	slices.Sort(out)
	return out, nil
}

func (b *MemoryBackend) OpenAccount(_ context.Context, username, password string) (Account, error) {
	b.mu.Lock()
	acc, ok := b.accounts[strings.ToLower(strings.TrimSpace(username))]
	b.mu.Unlock()
	if !ok || !acc.VerifyPassword(password) {
		return nil, ErrUnauthorized
	}
	return acc, nil
}

type MemoryAccount struct {
	mu          sync.Mutex
	username    string
	accountID   string
	password    string
	addresses   []Address
	folders     []Folder
	messages       map[string]*memMessage
	events         []MessageEvent
	nextID         int
	fetchCounts    map[string]int
	attFetchCounts map[string]map[string]int

	failPageMu sync.Mutex
	failPage   map[int]error
	onPage     func(labelID string, page int)
	onGetMeta  func(ids []string)
	onSetRead  func(ids []string)
	forceMore  atomic.Bool
	closed     atomic.Bool
}

func NewMemoryAccount(username, password string) *MemoryAccount {
	return &MemoryAccount{
		username:  username,
		accountID: "mem-" + strings.ToLower(username),
		password:  password,
		addresses: []Address{{
			ID:          "addr-1",
			Email:       username,
			DisplayName: "Demo User",
			CanSend:     true,
			CanReceive:  true,
			Active:      true,
		}},
		folders:        SystemFolders(),
		messages:       make(map[string]*memMessage),
		fetchCounts:    make(map[string]int),
		attFetchCounts: make(map[string]map[string]int),
		failPage:       make(map[int]error),
	}
}

func (a *MemoryAccount) AddCustomFolder(f Folder) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.folders = append(a.folders, f)
}

func (a *MemoryAccount) SetFailPageOnce(page int, err error) {
	a.failPageMu.Lock()
	a.failPage[page] = err
	a.failPageMu.Unlock()
}

func (a *MemoryAccount) SetOnPage(fn func(labelID string, page int)) {
	a.failPageMu.Lock()
	a.onPage = fn
	a.failPageMu.Unlock()
}

func (a *MemoryAccount) SetOnGetMessagesMetadata(fn func(ids []string)) {
	a.failPageMu.Lock()
	a.onGetMeta = fn
	a.failPageMu.Unlock()
}

func (a *MemoryAccount) SetOnSetRead(fn func(ids []string)) {
	a.failPageMu.Lock()
	a.onSetRead = fn
	a.failPageMu.Unlock()
}

func (a *MemoryAccount) SetForceEventMore(more bool) {
	a.forceMore.Store(more)
}

func (a *MemoryAccount) FetchCount(msgID string) int {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.fetchCounts[msgID]
}

func (a *MemoryAccount) AttachmentFetchCount(msgID, attID string) int {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.attFetchCounts[msgID][attID]
}

func (a *MemoryAccount) TotalAttachmentFetchCount(msgID string) int {
	a.mu.Lock()
	defer a.mu.Unlock()
	var sum int
	for _, n := range a.attFetchCounts[msgID] {
		sum += n
	}
	return sum
}

func (a *MemoryAccount) AddLazyMessage(meta MessageMeta, mc *MessageContent, attPayloads map[string][]byte, attErrs map[string]error) MessageMeta {
	a.mu.Lock()
	defer a.mu.Unlock()
	if meta.ID == "" {
		a.nextID++
		meta.ID = fmt.Sprintf("mem-msg-%d", a.nextID)
	}
	if meta.AddressID == "" {
		meta.AddressID = "addr-1"
	}
	mc.ID = meta.ID
	mc.AddressID = meta.AddressID
	meta.NumAttachments = len(mc.InlineAtts) + len(mc.RegularAtts)
	copiedAtts := make(map[string][]byte, len(attPayloads))
	for k, v := range attPayloads {
		copiedAtts[k] = bytes.Clone(v)
	}
	copiedErrs := make(map[string]error, len(attErrs))
	for k, v := range attErrs {
		copiedErrs[k] = v
	}
	a.messages[meta.ID] = &memMessage{
		meta:    cloneMeta(meta),
		lazy:    mc,
		atts:    copiedAtts,
		attErrs: copiedErrs,
	}
	mCopy := cloneMeta(meta)
	a.events = append(a.events, MessageEvent{ID: meta.ID, Action: EventCreate, Meta: &mCopy})
	return meta
}

func (a *MemoryAccount) AddRawMessage(id string, labels []string, unread bool, ts time.Time, raw string) MessageMeta {
	a.mu.Lock()
	defer a.mu.Unlock()
	if id == "" {
		a.nextID++
		id = fmt.Sprintf("mem-msg-%d", a.nextID)
	}
	meta := parseMetaFromRaw(id, "addr-1", labels, unread, ts, []byte(raw))
	a.messages[id] = &memMessage{meta: meta, raw: []byte(raw)}
	mCopy := cloneMeta(meta)
	a.events = append(a.events, MessageEvent{ID: id, Action: EventCreate, Meta: &mCopy})
	return meta
}

func (a *MemoryAccount) DeleteExternal(id string) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if _, ok := a.messages[id]; ok {
		delete(a.messages, id)
		a.events = append(a.events, MessageEvent{ID: id, Action: EventDelete})
	}
}

func (a *MemoryAccount) SetLabelsExternal(id string, labels []string) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if m, ok := a.messages[id]; ok {
		m.meta.LabelIDs = slices.Clone(labels)
		m.meta.Draft = slices.Contains(labels, LabelDrafts)
		cp := cloneMeta(m.meta)
		a.events = append(a.events, MessageEvent{ID: id, Action: EventUpdate, Meta: &cp})
	}
}

func (a *MemoryAccount) UpdateExternalContent(id, newRaw string, ts time.Time) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if m, ok := a.messages[id]; ok {
		meta := parseMetaFromRaw(id, m.meta.AddressID, m.meta.LabelIDs, m.meta.Unread, ts, []byte(newRaw))
		meta.Draft = m.meta.Draft
		m.meta = meta
		m.raw = []byte(newRaw)
		m.lazy = nil
		cp := cloneMeta(meta)
		a.events = append(a.events, MessageEvent{ID: id, Action: EventUpdate, Meta: &cp, ContentChanged: true})
	}
}

func (a *MemoryAccount) HasMessage(id string) bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	_, ok := a.messages[id]
	return ok
}

func (a *MemoryAccount) Username() string  { return a.username }
func (a *MemoryAccount) AccountID() string { return a.accountID }
func (a *MemoryAccount) VerifyPassword(pw string) bool {
	return subtle.ConstantTimeCompare([]byte(pw), []byte(a.password)) == 1
}
func (a *MemoryAccount) DegradedErr() error { return nil }
func (a *MemoryAccount) Close() error {
	a.closed.Store(true)
	return nil
}

func (a *MemoryAccount) Addresses(_ context.Context) ([]Address, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	return slices.Clone(a.addresses), nil
}

func (a *MemoryAccount) Folders(_ context.Context) ([]Folder, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	return slices.Clone(a.folders), nil
}

func (a *MemoryAccount) ListMetadataPage(_ context.Context, labelID string, page, pageSize int) (int, []MessageMeta, error) {
	a.failPageMu.Lock()
	onPage := a.onPage
	var injectErr error
	if err, ok := a.failPage[page]; ok {
		injectErr = err
		delete(a.failPage, page)
	}
	a.failPageMu.Unlock()

	if onPage != nil {
		onPage(labelID, page)
	}
	if injectErr != nil {
		return 0, nil, injectErr
	}

	a.mu.Lock()
	defer a.mu.Unlock()

	var matching []MessageMeta
	for _, m := range a.messages {
		if m.meta.HasLabel(labelID) {
			matching = append(matching, cloneMeta(m.meta))
		}
	}
	// Match Proton Desc=1 order (newest first).
	slices.SortFunc(matching, func(x, y MessageMeta) int {
		if x.Time.After(y.Time) {
			return -1
		}
		if x.Time.Before(y.Time) {
			return 1
		}
		return strings.Compare(y.ID, x.ID)
	})
	total := len(matching)
	start := page * pageSize
	if start >= total {
		return total, nil, nil
	}
	end := min(start+pageSize, total)
	return total, matching[start:end], nil
}

func (a *MemoryAccount) GetMessagesMetadata(_ context.Context, msgIDs []string) ([]MessageMeta, error) {
	a.failPageMu.Lock()
	onGet := a.onGetMeta
	a.failPageMu.Unlock()
	if onGet != nil {
		onGet(msgIDs)
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	out := make([]MessageMeta, 0, len(msgIDs))
	for _, id := range msgIDs {
		if m, ok := a.messages[id]; ok {
			out = append(out, cloneMeta(m.meta))
		}
	}
	return out, nil
}

func (a *MemoryAccount) FetchMessage(_ context.Context, msgID string) (*MessageContent, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.fetchCounts[msgID]++
	m, ok := a.messages[msgID]
	if !ok {
		return nil, fmt.Errorf("message %q not found", msgID)
	}
	if m.lazy != nil {
		return m.lazy, nil
	}
	return &MessageContent{
		ID:         msgID,
		AddressID:  m.meta.AddressID,
		FullRFC822: bytes.Clone(m.raw),
	}, nil
}

func (a *MemoryAccount) FetchAttachment(_ context.Context, msgID, _ string, att AttachmentInfo) ([]byte, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.attFetchCounts[msgID] == nil {
		a.attFetchCounts[msgID] = make(map[string]int)
	}
	a.attFetchCounts[msgID][att.ID]++
	m, ok := a.messages[msgID]
	if !ok {
		return nil, fmt.Errorf("message %q not found", msgID)
	}
	if err, ok := m.attErrs[att.ID]; ok {
		return nil, err
	}
	data, ok := m.atts[att.ID]
	if !ok {
		return nil, fmt.Errorf("attachment %q on message %q not found", att.ID, msgID)
	}
	return bytes.Clone(data), nil
}

func (a *MemoryAccount) SetRead(_ context.Context, msgIDs []string, read bool) error {
	a.failPageMu.Lock()
	onSet := a.onSetRead
	a.failPageMu.Unlock()
	if onSet != nil {
		onSet(msgIDs)
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	for _, id := range msgIDs {
		if m, ok := a.messages[id]; ok {
			m.meta.Unread = !read
			cp := cloneMeta(m.meta)
			a.events = append(a.events, MessageEvent{ID: id, Action: EventUpdate, Meta: &cp})
		}
	}
	return nil
}

func (a *MemoryAccount) LabelMessages(_ context.Context, labelID string, msgIDs []string) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	isExclusive := a.isExclusiveLocked(labelID)
	for _, id := range msgIDs {
		m, ok := a.messages[id]
		if !ok {
			continue
		}
		if isExclusive {
			// Proton exclusive folders replace other exclusive folders (keeping non-exclusive labels like All Mail/Starred).
			kept := make([]string, 0, len(m.meta.LabelIDs)+1)
			for _, l := range m.meta.LabelIDs {
				if !a.isExclusiveLocked(l) {
					kept = append(kept, l)
				}
			}
			m.meta.LabelIDs = kept
		}
		if !m.meta.HasLabel(labelID) {
			m.meta.LabelIDs = append(m.meta.LabelIDs, labelID)
		}
		if labelID == LabelStarred {
			m.meta.Starred = true
		}
		cp := cloneMeta(m.meta)
		a.events = append(a.events, MessageEvent{ID: id, Action: EventUpdate, Meta: &cp})
	}
	return nil
}

func (a *MemoryAccount) UnlabelMessages(_ context.Context, labelID string, msgIDs []string) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	for _, id := range msgIDs {
		m, ok := a.messages[id]
		if !ok {
			continue
		}
		m.meta.LabelIDs = slices.DeleteFunc(m.meta.LabelIDs, func(l string) bool { return l == labelID })
		if labelID == LabelStarred {
			m.meta.Starred = false
		}
		cp := cloneMeta(m.meta)
		a.events = append(a.events, MessageEvent{ID: id, Action: EventUpdate, Meta: &cp})
	}
	return nil
}

func (a *MemoryAccount) DeleteMessages(_ context.Context, msgIDs []string) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	for _, id := range msgIDs {
		if _, ok := a.messages[id]; ok {
			delete(a.messages, id)
			a.events = append(a.events, MessageEvent{ID: id, Action: EventDelete})
		}
	}
	return nil
}

func (a *MemoryAccount) ImportMessage(_ context.Context, addrID, labelID string, unread bool, raw []byte) (string, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.nextID++
	id := fmt.Sprintf("mem-import-%d", a.nextID)
	labels := []string{labelID, LabelAllMail}
	meta := parseMetaFromRaw(id, addrID, labels, unread, time.Now().UTC(), raw)
	a.messages[id] = &memMessage{meta: meta, raw: bytes.Clone(raw)}
	cp := cloneMeta(meta)
	a.events = append(a.events, MessageEvent{ID: id, Action: EventCreate, Meta: &cp})
	return id, nil
}

func (a *MemoryAccount) LatestEventID(_ context.Context) (string, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	return strconv.Itoa(len(a.events)), nil
}

func (a *MemoryAccount) EventsSince(_ context.Context, eventID string) (EventBatch, error) {
	idx, err := strconv.Atoi(eventID)
	if err != nil || idx < 0 {
		return EventBatch{}, fmt.Errorf("invalid event cursor %q", eventID)
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if idx > len(a.events) {
		idx = len(a.events)
	}
	out := make([]MessageEvent, 0, len(a.events)-idx)
	for _, ev := range a.events[idx:] {
		c := ev
		if ev.Meta != nil {
			m := cloneMeta(*ev.Meta)
			c.Meta = &m
		}
		out = append(out, c)
	}
	return EventBatch{
		NextEventID: strconv.Itoa(len(a.events)),
		More:        a.forceMore.Load(),
		Messages:    out,
	}, nil
}

func (a *MemoryAccount) SendMessage(_ context.Context, req SendRequest) (SendResult, error) {
	a.mu.Lock()
	addrs := slices.Clone(a.addresses)
	a.mu.Unlock()

	parsed, err := ParseAndValidateOutgoing(req, addrs)
	if err != nil {
		return SendResult{}, err
	}

	a.mu.Lock()
	defer a.mu.Unlock()
	a.nextID++
	id := fmt.Sprintf("mem-sent-%d", a.nextID)
	now := time.Now().UTC()

	labels := []string{LabelSent, LabelAllMail}
	for _, rcpt := range parsed.AllRecipients {
		if strings.EqualFold(rcpt, a.username) {
			labels = append(labels, LabelInbox)
			break
		}
	}
	meta := parseMetaFromRaw(id, parsed.SenderAddr.ID, labels, false, now, req.RawMIME)
	a.messages[id] = &memMessage{meta: meta, raw: bytes.Clone(req.RawMIME)}
	cp := cloneMeta(meta)
	a.events = append(a.events, MessageEvent{ID: id, Action: EventCreate, Meta: &cp})

	return SendResult{
		SentMessageID:     id,
		MessageIDHeader:   parsed.MessageID,
		Recipients:        parsed.AllRecipients,
		AttachmentDigests: parsed.AttachmentDigests,
		ContentHash:       parsed.ContentHash,
	}, nil
}

func (a *MemoryAccount) isExclusiveLocked(labelID string) bool {
	for _, f := range a.folders {
		if f.LabelID == labelID {
			return f.Exclusive
		}
	}
	return false
}

func cloneMeta(m MessageMeta) MessageMeta {
	cp := m
	if m.Sender != nil {
		s := *m.Sender
		cp.Sender = &s
	}
	cp.ToList = slices.Clone(m.ToList)
	cp.CCList = slices.Clone(m.CCList)
	cp.BCCList = slices.Clone(m.BCCList)
	cp.ReplyTos = slices.Clone(m.ReplyTos)
	cp.LabelIDs = slices.Clone(m.LabelIDs)
	return cp
}

func parseMetaFromRaw(id, addrID string, labels []string, unread bool, fallbackTime time.Time, raw []byte) MessageMeta {
	meta := MessageMeta{
		ID:        id,
		AddressID: addrID,
		LabelIDs:  slices.Clone(labels),
		Unread:    unread,
		Time:      fallbackTime,
		Size:      int64(len(raw)),
		Starred:   slices.Contains(labels, LabelStarred),
		Draft:     slices.Contains(labels, LabelDrafts),
	}
	msg, err := mail.ReadMessage(bytes.NewReader(raw))
	if err != nil {
		return meta
	}
	meta.Subject = msg.Header.Get("Subject")
	meta.ExternalID = strings.TrimSpace(msg.Header.Get("Message-ID"))
	if dt, err := msg.Header.Date(); err == nil {
		meta.Time = dt
	}
	if from, err := msg.Header.AddressList("From"); err == nil && len(from) > 0 {
		meta.Sender = &MessageAddress{Name: from[0].Name, Address: from[0].Address}
	}
	if to, err := msg.Header.AddressList("To"); err == nil {
		for _, addr := range to {
			meta.ToList = append(meta.ToList, MessageAddress{Name: addr.Name, Address: addr.Address})
		}
	}
	if cc, err := msg.Header.AddressList("Cc"); err == nil {
		for _, addr := range cc {
			meta.CCList = append(meta.CCList, MessageAddress{Name: addr.Name, Address: addr.Address})
		}
	}
	return meta
}

func ExtractAttachmentDigests(raw []byte) []string {
	return extractAttachmentDigests(raw)
}

func extractAttachmentDigests(raw []byte) []string {
	mr, err := gomail.CreateReader(bytes.NewReader(raw))
	if err != nil {
		return nil
	}
	var digests []string
	for {
		p, err := mr.NextPart()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			break
		}
		switch h := p.Header.(type) {
		case *gomail.AttachmentHeader:
			hsum := sha256.New()
			_, _ = io.Copy(hsum, p.Body)
			digests = append(digests, hex.EncodeToString(hsum.Sum(nil)))
		case *gomail.InlineHeader:
			ct, _, _ := h.ContentType()
			ct = strings.ToLower(strings.TrimSpace(ct))
			if ct != "" && ct != "text/plain" && ct != "text/html" {
				hsum := sha256.New()
				_, _ = io.Copy(hsum, p.Body)
				digests = append(digests, hex.EncodeToString(hsum.Sum(nil)))
			}
		}
	}
	slices.Sort(digests)
	return digests
}
