package bridge

import (
	"container/list"
	"context"
	"fmt"
	"slices"
	"strings"
	"sync"
	"time"

	"golang.org/x/sync/singleflight"
)

const (
	DefaultBodyCacheBytes = 128 << 20
	defaultSentLogTTL     = 15 * time.Minute
)

type cacheClass uint8

const (
	classMsg cacheClass = iota
	classAtt
)

type cacheEntry struct {
	key   string
	msgID string
	class cacheClass
	size  int64
	touch uint64
	val   any
}

// BodyCache is a single byte-budgeted LRU that guarantees at least 20% capacity
// for messages (capping attachments at 80%) while letting messages and attachments
// share the remaining 80% by recency so neither class starves the other.
type BodyCache struct {
	mu          sync.Mutex
	maxBytes    int64
	attMaxBytes int64
	msgBytes    int64
	attBytes    int64
	touchSeq    uint64
	epoch       uint64
	gen         map[string]uint64
	msgLL       *list.List
	attLL       *list.List
	items       map[string]*list.Element
	byMsg       map[string]map[string]struct{}
	sf          singleflight.Group
}

func NewBodyCache(maxBytes int64) *BodyCache {
	if maxBytes <= 0 {
		maxBytes = DefaultBodyCacheBytes
	}
	msgReserve := maxBytes / 5
	return &BodyCache{
		maxBytes:    maxBytes,
		attMaxBytes: maxBytes - msgReserve,
		gen:         make(map[string]uint64),
		msgLL:       list.New(),
		attLL:       list.New(),
		items:       make(map[string]*list.Element),
		byMsg:       make(map[string]map[string]struct{}),
	}
}

func msgCacheKey(msgID string) string        { return "msg:" + msgID }
func attCacheKey(msgID, attID string) string { return "att:" + msgID + ":" + attID }

func (c *BodyCache) listFor(class cacheClass) *list.List {
	if class == classAtt {
		return c.attLL
	}
	return c.msgLL
}

func (c *BodyCache) getAny(key string) (any, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	el, ok := c.items[key]
	if !ok {
		return nil, false
	}
	ent := el.Value.(*cacheEntry)
	c.touchSeq++
	ent.touch = c.touchSeq
	c.listFor(ent.class).MoveToFront(el)
	return ent.val, true
}

func (c *BodyCache) putAny(key, msgID string, class cacheClass, val any, size int64, checkGen bool, expectedEpoch, expectedGen uint64) {
	if size < 0 {
		size = 0
	}
	limit := c.maxBytes
	if class == classAtt {
		limit = c.attMaxBytes
	}

	c.mu.Lock()
	defer c.mu.Unlock()

	if checkGen && (c.epoch != expectedEpoch || c.gen[msgID] != expectedGen) {
		return
	}

	if size > limit {
		if el, ok := c.items[key]; ok {
			c.removeEntryLocked(el, el.Value.(*cacheEntry))
		}
		return
	}

	c.touchSeq++
	if el, ok := c.items[key]; ok {
		old := el.Value.(*cacheEntry)
		if old.class == class {
			c.addBytesLocked(old.class, size-old.size)
			if old.msgID != msgID {
				c.unlinkMsgLocked(old.msgID, key)
				c.linkMsgLocked(msgID, key)
				old.msgID = msgID
			}
			old.val = val
			old.size = size
			old.touch = c.touchSeq
			c.listFor(class).MoveToFront(el)
		} else {
			c.removeEntryLocked(el, old)
			c.insertEntryLocked(&cacheEntry{
				key:   key,
				msgID: msgID,
				class: class,
				size:  size,
				touch: c.touchSeq,
				val:   val,
			})
		}
	} else {
		c.insertEntryLocked(&cacheEntry{
			key:   key,
			msgID: msgID,
			class: class,
			size:  size,
			touch: c.touchSeq,
			val:   val,
		})
	}

	for c.attBytes > c.attMaxBytes {
		back := c.attLL.Back()
		if back == nil {
			break
		}
		c.removeEntryLocked(back, back.Value.(*cacheEntry))
	}
	for c.msgBytes+c.attBytes > c.maxBytes {
		msgBack := c.msgLL.Back()
		attBack := c.attLL.Back()
		switch {
		case msgBack == nil && attBack == nil:
			return
		case attBack == nil:
			c.removeEntryLocked(msgBack, msgBack.Value.(*cacheEntry))
		case msgBack == nil:
			c.removeEntryLocked(attBack, attBack.Value.(*cacheEntry))
		default:
			mEnt := msgBack.Value.(*cacheEntry)
			aEnt := attBack.Value.(*cacheEntry)
			if mEnt.touch <= aEnt.touch {
				c.removeEntryLocked(msgBack, mEnt)
			} else {
				c.removeEntryLocked(attBack, aEnt)
			}
		}
	}
}

func (c *BodyCache) insertEntryLocked(ent *cacheEntry) {
	el := c.listFor(ent.class).PushFront(ent)
	c.items[ent.key] = el
	c.linkMsgLocked(ent.msgID, ent.key)
	c.addBytesLocked(ent.class, ent.size)
}

func (c *BodyCache) addBytesLocked(class cacheClass, delta int64) {
	if class == classAtt {
		c.attBytes += delta
	} else {
		c.msgBytes += delta
	}
}

func (c *BodyCache) linkMsgLocked(msgID, key string) {
	if msgID == "" {
		return
	}
	set, ok := c.byMsg[msgID]
	if !ok {
		set = make(map[string]struct{})
		c.byMsg[msgID] = set
	}
	set[key] = struct{}{}
}

func (c *BodyCache) unlinkMsgLocked(msgID, key string) {
	if msgID == "" {
		return
	}
	if set, ok := c.byMsg[msgID]; ok {
		delete(set, key)
		if len(set) == 0 {
			delete(c.byMsg, msgID)
		}
	}
}

func (c *BodyCache) removeEntryLocked(el *list.Element, ent *cacheEntry) {
	delete(c.items, ent.key)
	c.unlinkMsgLocked(ent.msgID, ent.key)
	c.listFor(ent.class).Remove(el)
	c.addBytesLocked(ent.class, -ent.size)
}

func (c *BodyCache) getOrLoadAny(ctx context.Context, key, msgID string, class cacheClass, load func(context.Context) (any, int64, error)) (any, error) {
	c.mu.Lock()
	if el, ok := c.items[key]; ok {
		ent := el.Value.(*cacheEntry)
		c.touchSeq++
		ent.touch = c.touchSeq
		c.listFor(ent.class).MoveToFront(el)
		val := ent.val
		c.mu.Unlock()
		return val, nil
	}
	startEpoch := c.epoch
	startGen := c.gen[msgID]
	c.mu.Unlock()

	sfKey := fmt.Sprintf("%s#%d:%d", key, startEpoch, startGen)
	ch := c.sf.DoChan(sfKey, func() (any, error) {
		c.mu.Lock()
		if c.epoch == startEpoch && c.gen[msgID] == startGen {
			if el, ok := c.items[key]; ok {
				ent := el.Value.(*cacheEntry)
				c.touchSeq++
				ent.touch = c.touchSeq
				c.listFor(ent.class).MoveToFront(el)
				val := ent.val
				c.mu.Unlock()
				return val, nil
			}
		}
		c.mu.Unlock()

		val, size, err := load(ctx)
		if err != nil {
			return nil, err
		}
		c.putAny(key, msgID, class, val, size, true, startEpoch, startGen)
		return val, nil
	})
	select {
	case <-ctx.Done():
		return nil, ctx.Err()
	case res := <-ch:
		if res.Err != nil {
			return nil, res.Err
		}
		return res.Val, nil
	}
}

func (c *BodyCache) Get(key string) ([]byte, bool) {
	val, ok := c.getAny(key)
	if !ok {
		return nil, false
	}
	b, ok := val.([]byte)
	return b, ok
}

func (c *BodyCache) SizeOf(msgID string) (int64, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if el, ok := c.items[msgCacheKey(msgID)]; ok {
		if mc, ok := el.Value.(*cacheEntry).val.(*MessageContent); ok && mc.FullRFC822 != nil {
			return int64(len(mc.FullRFC822)), true
		}
		return 0, false
	}
	if el, ok := c.items[msgID]; ok {
		if b, ok := el.Value.(*cacheEntry).val.([]byte); ok {
			return int64(len(b)), true
		}
	}
	return 0, false
}

func (c *BodyCache) Put(key string, data []byte) {
	c.putAny(key, key, classMsg, data, int64(len(data)), false, 0, 0)
}

func (c *BodyCache) Clear() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.epoch++
	c.msgLL.Init()
	c.attLL.Init()
	c.items = make(map[string]*list.Element)
	c.byMsg = make(map[string]map[string]struct{})
	c.msgBytes = 0
	c.attBytes = 0
}

func (c *BodyCache) Delete(msgID string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.gen[msgID]++
	if el, ok := c.items[msgID]; ok {
		c.removeEntryLocked(el, el.Value.(*cacheEntry))
	}
	if keys, ok := c.byMsg[msgID]; ok {
		toRemove := make([]string, 0, len(keys))
		for k := range keys {
			toRemove = append(toRemove, k)
		}
		for _, k := range toRemove {
			if el, ok := c.items[k]; ok {
				c.removeEntryLocked(el, el.Value.(*cacheEntry))
			}
		}
	}
}

func (c *BodyCache) GetOrLoad(ctx context.Context, key string, load func(context.Context) ([]byte, error)) ([]byte, error) {
	val, err := c.getOrLoadAny(ctx, key, key, classMsg, func(loadCtx context.Context) (any, int64, error) {
		b, err := load(loadCtx)
		if err != nil {
			return nil, 0, err
		}
		return b, int64(len(b)), nil
	})
	if err != nil {
		return nil, err
	}
	return val.([]byte), nil
}

func (c *BodyCache) GetMessage(msgID string) (*MessageContent, bool) {
	val, ok := c.getAny(msgCacheKey(msgID))
	if !ok {
		return nil, false
	}
	mc, ok := val.(*MessageContent)
	return mc, ok
}

func (c *BodyCache) GetOrLoadMessage(ctx context.Context, msgID string, load func(context.Context) (*MessageContent, error)) (*MessageContent, error) {
	val, err := c.getOrLoadAny(ctx, msgCacheKey(msgID), msgID, classMsg, func(loadCtx context.Context) (any, int64, error) {
		mc, err := load(loadCtx)
		if err != nil {
			return nil, 0, err
		}
		return mc, mc.ByteSize(), nil
	})
	if err != nil {
		return nil, err
	}
	return val.(*MessageContent), nil
}

func (c *BodyCache) GetAttachment(msgID, attID string) ([]byte, bool) {
	val, ok := c.getAny(attCacheKey(msgID, attID))
	if !ok {
		return nil, false
	}
	b, ok := val.([]byte)
	return b, ok
}

func (c *BodyCache) GetOrLoadAttachment(ctx context.Context, msgID, attID string, load func(context.Context) ([]byte, error)) ([]byte, error) {
	val, err := c.getOrLoadAny(ctx, attCacheKey(msgID, attID), msgID, classAtt, func(loadCtx context.Context) (any, int64, error) {
		b, err := load(loadCtx)
		if err != nil {
			return nil, 0, err
		}
		return b, int64(len(b)), nil
	})
	if err != nil {
		return nil, err
	}
	return val.([]byte), nil
}

type SentEntry struct {
	SentMessageID     string
	MessageIDHeader   string
	Recipients        []string
	AttachmentDigests []string
	ContentHash       string
	At                time.Time
}

// SentLog tracks confirmed recent SMTP sends so immediate client `APPEND Sent` calls
// can be deduplicated without losing modified copies or fabricating UIDs.
type SentLog struct {
	mu      sync.Mutex
	ttl     time.Duration
	now     func() time.Time
	entries []SentEntry
}

func NewSentLog(now func() time.Time) *SentLog {
	if now == nil {
		now = time.Now
	}
	return &SentLog{
		ttl: defaultSentLogTTL,
		now: now,
	}
}

func (l *SentLog) Record(res SendResult) {
	if res.SentMessageID == "" || res.ContentHash == "" {
		return
	}
	e := SentEntry{
		SentMessageID:     res.SentMessageID,
		MessageIDHeader:   normalizeMsgID(res.MessageIDHeader),
		Recipients:        normalizeRecipients(res.Recipients),
		AttachmentDigests: normalizeStrings(res.AttachmentDigests),
		ContentHash:       res.ContentHash,
		At:                l.now(),
	}
	l.mu.Lock()
	l.pruneLocked()
	l.entries = append(l.entries, e)
	l.mu.Unlock()
}

func (l *SentLog) Match(msgIDHeader string, recipients, attachmentDigests []string, contentHash string) (string, bool) {
	normID := normalizeMsgID(msgIDHeader)
	normRcpts := normalizeRecipients(recipients)
	normAtts := normalizeStrings(attachmentDigests)
	if contentHash == "" || len(normRcpts) == 0 {
		return "", false
	}

	l.mu.Lock()
	defer l.mu.Unlock()
	l.pruneLocked()

	matchedID := ""
	for _, e := range l.entries {
		if e.ContentHash != contentHash {
			continue
		}
		if e.MessageIDHeader != normID {
			continue
		}
		if !slices.Equal(e.Recipients, normRcpts) || !slices.Equal(e.AttachmentDigests, normAtts) {
			continue
		}
		if matchedID != "" && matchedID != e.SentMessageID {
			// Ambiguous match across distinct sends: refuse to suppress.
			return "", false
		}
		matchedID = e.SentMessageID
	}
	if matchedID == "" {
		return "", false
	}
	return matchedID, true
}

func normalizeRecipients(in []string) []string {
	if len(in) == 0 {
		return nil
	}
	out := make([]string, 0, len(in))
	for _, s := range in {
		if norm := normalizeAddressDomainOnly(s); norm != "" {
			out = append(out, norm)
		}
	}
	slices.Sort(out)
	return slices.Compact(out)
}

func (l *SentLog) pruneLocked() {
	cutoff := l.now().Add(-l.ttl)
	n := 0
	for _, e := range l.entries {
		if !e.At.Before(cutoff) {
			l.entries[n] = e
			n++
		}
	}
	l.entries = l.entries[:n]
}

func normalizeMsgID(s string) string {
	s = strings.TrimSpace(s)
	s = strings.TrimPrefix(s, "<")
	s = strings.TrimSuffix(s, ">")
	return strings.ToLower(strings.TrimSpace(s))
}

func normalizeStrings(in []string) []string {
	if len(in) == 0 {
		return nil
	}
	out := make([]string, 0, len(in))
	for _, s := range in {
		s = strings.ToLower(strings.TrimSpace(s))
		if s != "" {
			out = append(out, s)
		}
	}
	slices.Sort(out)
	return slices.Compact(out)
}
