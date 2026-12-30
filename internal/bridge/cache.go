package bridge

import (
	"container/list"
	"context"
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

type cacheEntry struct {
	key   string
	msgID string
	size  int64
	val   any
}

type BodyCache struct {
	mu       sync.Mutex
	maxBytes int64
	curBytes int64
	ll       *list.List
	items    map[string]*list.Element
	byMsg    map[string]map[string]struct{}
	sf       singleflight.Group
}

func NewBodyCache(maxBytes int64) *BodyCache {
	if maxBytes <= 0 {
		maxBytes = DefaultBodyCacheBytes
	}
	return &BodyCache{
		maxBytes: maxBytes,
		ll:       list.New(),
		items:    make(map[string]*list.Element),
		byMsg:    make(map[string]map[string]struct{}),
	}
}

func msgCacheKey(msgID string) string           { return "msg:" + msgID }
func attCacheKey(msgID, attID string) string    { return "att:" + msgID + ":" + attID }

func (c *BodyCache) getAny(key string) (any, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	el, ok := c.items[key]
	if !ok {
		return nil, false
	}
	c.ll.MoveToFront(el)
	return el.Value.(*cacheEntry).val, true
}

func (c *BodyCache) putAny(key, msgID string, val any, size int64) {
	if size < 0 {
		size = 0
	}
	if size > c.maxBytes {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()

	if el, ok := c.items[key]; ok {
		old := el.Value.(*cacheEntry)
		c.curBytes -= old.size
		if old.msgID != msgID {
			c.unlinkMsgLocked(old.msgID, key)
			c.linkMsgLocked(msgID, key)
			old.msgID = msgID
		}
		old.val = val
		old.size = size
		c.curBytes += size
		c.ll.MoveToFront(el)
	} else {
		el := c.ll.PushFront(&cacheEntry{key: key, msgID: msgID, size: size, val: val})
		c.items[key] = el
		c.linkMsgLocked(msgID, key)
		c.curBytes += size
	}
	for c.curBytes > c.maxBytes {
		back := c.ll.Back()
		if back == nil {
			break
		}
		ent := back.Value.(*cacheEntry)
		c.removeEntryLocked(back, ent)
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
	c.ll.Remove(el)
	c.curBytes -= ent.size
}

func (c *BodyCache) getOrLoadAny(ctx context.Context, key, msgID string, load func(context.Context) (any, int64, error)) (any, error) {
	if val, ok := c.getAny(key); ok {
		return val, nil
	}
	ch := c.sf.DoChan(key, func() (any, error) {
		if val, ok := c.getAny(key); ok {
			return val, nil
		}
		val, size, err := load(ctx)
		if err != nil {
			return nil, err
		}
		c.putAny(key, msgID, val, size)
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
	c.putAny(key, key, data, int64(len(data)))
}

func (c *BodyCache) Delete(msgID string) {
	c.mu.Lock()
	defer c.mu.Unlock()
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
	val, err := c.getOrLoadAny(ctx, key, key, func(loadCtx context.Context) (any, int64, error) {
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
	val, err := c.getOrLoadAny(ctx, msgCacheKey(msgID), msgID, func(loadCtx context.Context) (any, int64, error) {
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
	val, err := c.getOrLoadAny(ctx, attCacheKey(msgID, attID), msgID, func(loadCtx context.Context) (any, int64, error) {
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
