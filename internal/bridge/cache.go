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
	key  string
	data []byte
}

type BodyCache struct {
	mu       sync.Mutex
	maxBytes int64
	curBytes int64
	ll       *list.List
	items    map[string]*list.Element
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
	}
}

func (c *BodyCache) Get(key string) ([]byte, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	el, ok := c.items[key]
	if !ok {
		return nil, false
	}
	c.ll.MoveToFront(el)
	return el.Value.(*cacheEntry).data, true
}

func (c *BodyCache) SizeOf(key string) (int64, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	el, ok := c.items[key]
	if !ok {
		return 0, false
	}
	return int64(len(el.Value.(*cacheEntry).data)), true
}

func (c *BodyCache) Put(key string, data []byte) {
	size := int64(len(data))
	if size > c.maxBytes {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()

	if el, ok := c.items[key]; ok {
		old := el.Value.(*cacheEntry)
		c.curBytes -= int64(len(old.data))
		old.data = data
		c.curBytes += size
		c.ll.MoveToFront(el)
	} else {
		el := c.ll.PushFront(&cacheEntry{key: key, data: data})
		c.items[key] = el
		c.curBytes += size
	}
	for c.curBytes > c.maxBytes {
		back := c.ll.Back()
		if back == nil {
			break
		}
		ent := back.Value.(*cacheEntry)
		delete(c.items, ent.key)
		c.ll.Remove(back)
		c.curBytes -= int64(len(ent.data))
	}
}

func (c *BodyCache) Delete(key string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if el, ok := c.items[key]; ok {
		ent := el.Value.(*cacheEntry)
		delete(c.items, key)
		c.ll.Remove(el)
		c.curBytes -= int64(len(ent.data))
	}
}

func (c *BodyCache) GetOrLoad(ctx context.Context, key string, load func(context.Context) ([]byte, error)) ([]byte, error) {
	if data, ok := c.Get(key); ok {
		return data, nil
	}
	ch := c.sf.DoChan(key, func() (any, error) {
		if data, ok := c.Get(key); ok {
			return data, nil
		}
		data, err := load(ctx)
		if err != nil {
			return nil, err
		}
		c.Put(key, data)
		return data, nil
	})
	select {
	case <-ctx.Done():
		return nil, ctx.Err()
	case res := <-ch:
		if res.Err != nil {
			return nil, res.Err
		}
		return res.Val.([]byte), nil
	}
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
