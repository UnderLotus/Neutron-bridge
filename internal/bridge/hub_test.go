package bridge

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestBodyCacheLRUAndSingleflight(t *testing.T) {
	c := NewBodyCache(100)
	c.Put("a", make([]byte, 60))
	c.Put("b", make([]byte, 60))
	if _, ok := c.Get("a"); ok {
		t.Fatal("expected 'a' to be evicted by LRU budget")
	}
	if _, ok := c.Get("b"); !ok {
		t.Fatal("expected 'b' to remain cached")
	}

	var loads atomic.Int32
	gate := make(chan struct{})
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			b, err := c.GetOrLoad(context.Background(), "shared", func(context.Context) ([]byte, error) {
				loads.Add(1)
				<-gate
				return []byte("hello"), nil
			})
			if err != nil || string(b) != "hello" {
				t.Errorf("GetOrLoad = (%q, %v)", b, err)
			}
		}()
	}
	time.Sleep(15 * time.Millisecond)
	close(gate)
	wg.Wait()
	if got := loads.Load(); got != 1 {
		t.Fatalf("singleflight loads = %d, want 1", got)
	}

	// Layered message + attachment caching, SizeOf honesty, and Delete cascading.
	c2 := NewBodyCache(4096)
	lazyMC := &MessageContent{
		ID:          "m-lazy",
		HeaderBytes: []byte("Subject: Hi\r\n\r\n"),
		RegularAtts: []AttachmentInfo{{ID: "a1", Size: 1000}},
	}
	if _, err := c2.GetOrLoadMessage(context.Background(), "m-lazy", func(context.Context) (*MessageContent, error) {
		return lazyMC, nil
	}); err != nil {
		t.Fatalf("GetOrLoadMessage(lazy): %v", err)
	}
	if _, ok := c2.SizeOf("m-lazy"); ok {
		t.Fatal("SizeOf should return false for lazy message without FullRFC822")
	}
	if _, err := c2.GetOrLoadAttachment(context.Background(), "m-lazy", "a1", func(context.Context) ([]byte, error) {
		return []byte("encoded-att"), nil
	}); err != nil {
		t.Fatalf("GetOrLoadAttachment: %v", err)
	}
	fullMC := &MessageContent{ID: "m-full", FullRFC822: []byte("From: a@b\r\n\r\nhi")}
	if _, err := c2.GetOrLoadMessage(context.Background(), "m-full", func(context.Context) (*MessageContent, error) {
		return fullMC, nil
	}); err != nil {
		t.Fatalf("GetOrLoadMessage(full): %v", err)
	}
	if sz, ok := c2.SizeOf("m-full"); !ok || sz != int64(len(fullMC.FullRFC822)) {
		t.Fatalf("SizeOf(m-full) = (%d, %v), want (%d, true)", sz, ok, len(fullMC.FullRFC822))
	}
	c2.Delete("m-lazy")
	if _, ok := c2.GetMessage("m-lazy"); ok {
		t.Fatal("Delete should evict cached MessageContent")
	}
	if _, ok := c2.GetAttachment("m-lazy", "a1"); ok {
		t.Fatal("Delete should evict all cached attachments of the message")
	}
}

func TestBodyCacheMessageReserveAndNoAttachmentStarvation(t *testing.T) {
	ctx := context.Background()
	makeMsg := func(id string, sz int) *MessageContent {
		return &MessageContent{ID: id, FullRFC822: make([]byte, sz)}
	}
	loadMsg := func(c *BodyCache, id string, sz int) {
		t.Helper()
		if _, err := c.GetOrLoadMessage(ctx, id, func(context.Context) (*MessageContent, error) {
			return makeMsg(id, sz), nil
		}); err != nil {
			t.Fatalf("GetOrLoadMessage(%s): %v", id, err)
		}
	}
	loadAtt := func(c *BodyCache, msgID, attID string, sz int) []byte {
		t.Helper()
		b, err := c.GetOrLoadAttachment(ctx, msgID, attID, func(context.Context) ([]byte, error) {
			return make([]byte, sz), nil
		})
		if err != nil {
			t.Fatalf("GetOrLoadAttachment(%s, %s): %v", msgID, attID, err)
		}
		return b
	}

	// 1. Attachment flood cannot evict the 20% message reserve (200B of 1000B).
	c := NewBodyCache(1000)
	loadMsg(c, "m1", 64)
	loadMsg(c, "m2", 64)
	loadMsg(c, "m3", 64) // 192B <= 200B reserve
	for i := 0; i < 10; i++ {
		loadAtt(c, "m-att", fmt.Sprintf("a%d", i), 300)
	}
	for _, id := range []string{"m1", "m2", "m3"} {
		if _, ok := c.GetMessage(id); !ok {
			t.Fatalf("message %s in 20%% reserve was evicted by attachments", id)
		}
	}
	if c.attBytes > 800 || c.msgBytes+c.attBytes > 1000 {
		t.Fatalf("budget violated: msg=%d att=%d", c.msgBytes, c.attBytes)
	}

	// 2. Messages filling 100% when idle do not starve subsequent attachments;
	// excess messages yield back to the 20% floor while attachments can use up to 80%.
	c2 := NewBodyCache(1000)
	for i := 0; i < 10; i++ {
		loadMsg(c2, fmt.Sprintf("m%d", i), 100)
	}
	if c2.msgBytes != 1000 {
		t.Fatalf("expected messages to fill 100%% when idle, got %d", c2.msgBytes)
	}
	loadAtt(c2, "x", "a1", 400)
	loadAtt(c2, "x", "a2", 400)
	if _, ok := c2.GetAttachment("x", "a1"); !ok {
		t.Fatal("a1 was starved by full message cache")
	}
	if _, ok := c2.GetAttachment("x", "a2"); !ok {
		t.Fatal("a2 was starved by full message cache")
	}
	if _, ok := c2.GetMessage("m8"); !ok {
		t.Fatal("newest reserved message m8 was evicted")
	}
	if _, ok := c2.GetMessage("m9"); !ok {
		t.Fatal("newest reserved message m9 was evicted")
	}
	if c2.msgBytes != 200 || c2.attBytes != 800 {
		t.Fatalf("got msg=%d att=%d, want 200 and 800", c2.msgBytes, c2.attBytes)
	}

	// 3. Shared 80% zone evicts by true recency: a small new message evicts an older
	// excess message rather than wiping a hot attachment.
	c3 := NewBodyCache(1000)
	for i := 0; i < 5; i++ {
		loadMsg(c3, fmt.Sprintf("m%d", i), 100) // 500B > 200B reserve
	}
	loadAtt(c3, "x", "hot", 500) // newer than m0..m4
	loadMsg(c3, "m5", 100)       // triggers eviction; m0 is oldest, hot must stay
	if _, ok := c3.GetAttachment("x", "hot"); !ok {
		t.Fatal("hot attachment was evicted ahead of older excess message")
	}
	if _, ok := c3.GetMessage("m0"); ok {
		t.Fatal("expected oldest excess message m0 to be evicted")
	}

	// 4. Oversized attachment (>80% cap) still returns to caller without evicting cached entries.
	c4 := NewBodyCache(1000)
	loadMsg(c4, "m1", 100)
	loadAtt(c4, "x", "a1", 300)
	big := loadAtt(c4, "x", "huge", 900)
	if len(big) != 900 {
		t.Fatalf("oversized attachment len = %d, want 900", len(big))
	}
	if _, ok := c4.GetAttachment("x", "huge"); ok {
		t.Fatal("attachment > 80%% budget should not be cached")
	}
	if _, ok := c4.GetMessage("m1"); !ok {
		t.Fatal("oversized attachment should not evict m1")
	}
	if _, ok := c4.GetAttachment("x", "a1"); !ok {
		t.Fatal("oversized attachment should not evict a1")
	}

	// 5. A single huge message (>20% reserve) yields to a new attachment instead of starving it.
	c5 := NewBodyCache(1000)
	loadMsg(c5, "big", 950)
	loadAtt(c5, "x", "a1", 100)
	if _, ok := c5.GetAttachment("x", "a1"); !ok {
		t.Fatal("a1 was starved by single huge message")
	}
	if _, ok := c5.GetMessage("big"); ok {
		t.Fatal("expected single huge message to yield to a1")
	}

	// 6. A GetMessage hit reverses cross-class eviction order in the shared 80% zone.
	c6 := NewBodyCache(1000)
	loadMsg(c6, "m0", 300)
	loadAtt(c6, "x", "a0", 500) // newer than m0 at insertion time
	if _, ok := c6.GetMessage("m0"); !ok {
		t.Fatal("expected m0 hit")
	}
	// m0 is now more recent than a0; adding m1 (300B -> total 1100B) must evict a0, not m0.
	loadMsg(c6, "m1", 300)
	if _, ok := c6.GetMessage("m0"); !ok {
		t.Fatal("recently hit m0 should outlive older attachment a0")
	}
	if _, ok := c6.GetAttachment("x", "a0"); ok {
		t.Fatal("expected older attachment a0 to be evicted after m0 was touched")
	}

	// 7. Mixed-size capacity reserve: 200B+64B msgs + 700B+50B atts evicts the 200B msg,
	// leaving 64B resident msg + 750B att + 186B free (250B total available for messages >= 200B).
	c7 := NewBodyCache(1000)
	loadMsg(c7, "m-old", 200)
	loadMsg(c7, "m-new", 64)
	loadAtt(c7, "x", "a1", 700)
	loadAtt(c7, "x", "a2", 50)
	if _, ok := c7.GetMessage("m-old"); ok {
		t.Fatal("expected oldest 200B msg to be evicted")
	}
	if _, ok := c7.GetMessage("m-new"); !ok {
		t.Fatal("expected newer 64B msg to remain")
	}
	if c7.msgBytes != 64 || c7.attBytes != 750 {
		t.Fatalf("got msg=%d att=%d, want 64 and 750", c7.msgBytes, c7.attBytes)
	}
}

type aliasAccountBackend struct {
	accounts map[string]*MemoryAccount
}

func (b *aliasAccountBackend) ListUsernames() ([]string, error) { return nil, nil }
func (b *aliasAccountBackend) OpenAccount(_ context.Context, username, password string) (Account, error) {
	a, ok := b.accounts[username]
	if !ok || !a.VerifyPassword(password) {
		return nil, ErrUnauthorized
	}
	return a, nil
}

func TestAccountHubRejectsDuplicateAccountIDUnderAlias(t *testing.T) {
	a1 := NewMemoryAccount("alice", "pw1")
	a2 := NewMemoryAccount("alice@proton.me", "pw2")
	a2.accountID = a1.accountID // same Proton User ID under two login aliases

	be := &aliasAccountBackend{
		accounts: map[string]*MemoryAccount{
			"alice":           a1,
			"alice@proton.me": a2,
		},
	}
	hub := NewAccountHub(be, HubOptions{PollInterval: time.Hour})
	defer hub.Close()

	if _, err := hub.Login(context.Background(), "alice", "pw1"); err != nil {
		t.Fatalf("first Login: %v", err)
	}
	if _, err := hub.Login(context.Background(), "alice@proton.me", "pw2"); !errors.Is(err, ErrAccountAlreadyOpen) {
		t.Fatalf("second Login under same AccountID = %v, want ErrAccountAlreadyOpen", err)
	}
}

func TestBodyCacheDeleteBlocksStaleInFlightPublication(t *testing.T) {
	c := NewBodyCache(4096)

	started := make(chan struct{})
	release := make(chan struct{})
	done := make(chan struct{})

	go func() {
		defer close(done)
		_, _ = c.GetOrLoadMessage(context.Background(), "d1", func(context.Context) (*MessageContent, error) {
			close(started)
			<-release
			return &MessageContent{ID: "d1", FullRFC822: []byte("stale-v1")}, nil
		})
	}()

	<-started
	c.Delete("d1")

	// A concurrent post-delete load must NOT coalesce onto the pre-delete singleflight call.
	got, err := c.GetOrLoadMessage(context.Background(), "d1", func(context.Context) (*MessageContent, error) {
		return &MessageContent{ID: "d1", FullRFC822: []byte("fresh-v2")}, nil
	})
	if err != nil || string(got.FullRFC822) != "fresh-v2" {
		t.Fatalf("post-delete load = (%+v, %v), want fresh-v2", got, err)
	}

	// Release stale v1 load: it must NOT overwrite fresh-v2 in cache.
	close(release)
	<-done
	cached, ok := c.GetMessage("d1")
	if !ok || string(cached.FullRFC822) != "fresh-v2" {
		t.Fatalf("cached after late v1 release = (%+v, %v), want fresh-v2", cached, ok)
	}

	// Also verify attachment in-flight load cannot repopulate after Delete.
	attStarted := make(chan struct{})
	attRelease := make(chan struct{})
	attDone := make(chan struct{})
	go func() {
		defer close(attDone)
		_, _ = c.GetOrLoadAttachment(context.Background(), "d2", "a1", func(context.Context) ([]byte, error) {
			close(attStarted)
			<-attRelease
			return []byte("stale-att"), nil
		})
	}()
	<-attStarted
	c.Delete("d2")
	close(attRelease)
	<-attDone
	if _, ok := c.GetAttachment("d2", "a1"); ok {
		t.Fatal("stale in-flight attachment was cached after Delete")
	}
}

func TestSentLogMatchesOnlyConfidentCorrelations(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)
	log := NewSentLog(func() time.Time { return now })
	log.Record(SendResult{
		SentMessageID:     "proton-sent-42",
		MessageIDHeader:   "<abc@example.org>",
		Recipients:        []string{"Bob@Example.org", "alice@example.org"},
		AttachmentDigests: []string{"deadbeef"},
		ContentHash:       "hash-v1",
	})

	id, ok := log.Match("abc@example.org", []string{"alice@example.org", "Bob@example.org"}, []string{"deadbeef"}, "hash-v1")
	if !ok || id != "proton-sent-42" {
		t.Fatalf("Match = (%q, %v), want (proton-sent-42, true)", id, ok)
	}
	if _, ok := log.Match("<abc@example.org>", []string{"alice@example.org", "Bob@example.org"}, []string{"deadbeef"}, "hash-v2"); ok {
		t.Fatal("SentLog matched despite different ContentHash (edited body/subject)")
	}
	if _, ok := log.Match("<abc@example.org>", []string{"alice@example.org", "Bob@example.org"}, []string{"cafebabe"}, "hash-v1"); ok {
		t.Fatal("SentLog matched despite different attachment digest")
	}
	if _, ok := log.Match("<abc@example.org>", []string{"alice@example.org"}, []string{"deadbeef"}, "hash-v1"); ok {
		t.Fatal("SentLog matched despite different recipient set")
	}
	now = now.Add(20 * time.Minute)
	if _, ok := log.Match("<abc@example.org>", []string{"alice@example.org", "Bob@example.org"}, []string{"deadbeef"}, "hash-v1"); ok {
		t.Fatal("SentLog matched after TTL expiry")
	}
}

func TestFencedPartialListingDoesNotExpungeAndReconcilesArrival(t *testing.T) {
	b := NewMemoryBackend()
	acc := NewMemoryAccount("alice@example.org", "pw")
	base := time.Unix(1_700_000_000, 0)
	for i := 0; i < 160; i++ {
		acc.AddRawMessage(fmt.Sprintf("m-%03d", i), []string{LabelInbox, LabelAllMail}, true, base.Add(time.Duration(i)*time.Second), "Subject: test\r\n\r\nbody")
	}
	b.AddAccount(acc)

	hub := NewAccountHub(b, HubOptions{PollInterval: time.Hour})
	defer hub.Close()

	active, err := hub.Login(context.Background(), "alice@example.org", "pw")
	if err != nil {
		t.Fatal(err)
	}
	fs, err := active.EnsureFolderLoaded(context.Background(), LabelInbox)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := active.UIDs().Lookup(LabelInbox, "m-000"); !ok {
		t.Fatal("expected m-000 assigned")
	}

	acc.SetFailPageOnce(1, errors.New("simulated network error on page 2"))
	var arrivedOnce atomic.Bool
	acc.SetOnPage(func(labelID string, page int) {
		if page == 0 && arrivedOnce.CompareAndSwap(false, true) {
			acc.AddRawMessage("m-new", []string{LabelInbox, LabelAllMail}, true, base.Add(500*time.Second), "Subject: arrived\r\n\r\nhi")
		}
	})

	if err := active.ReloadFolder(context.Background(), LabelInbox); err == nil {
		t.Fatal("expected ReloadFolder to fail on page-2 error")
	}
	fs.WithLock(func(_ uint32, msgs []FolderMsg, _ *MailboxView) {
		if len(msgs) != 160 {
			t.Fatalf("partial reload altered cached message count: got %d, want 160", len(msgs))
		}
	})
	if _, ok := active.UIDs().Lookup(LabelInbox, "m-000"); !ok {
		t.Fatal("partial reload forgot m-000 UID")
	}

	acc.SetOnPage(nil)
	if err := active.ReloadFolder(context.Background(), LabelInbox); err != nil {
		t.Fatalf("second ReloadFolder: %v", err)
	}
	if _, ok := active.UIDs().Lookup(LabelInbox, "m-new"); !ok {
		t.Fatal("expected m-new present after reconciled reload")
	}
}

func TestAccountHubCoalescesOpenAndChecksEachPassword(t *testing.T) {
	b := NewMemoryBackend()
	b.AddAccount(NewMemoryAccount("alice@example.org", "right-pw"))
	hub := NewAccountHub(b, HubOptions{PollInterval: time.Hour})
	defer hub.Close()

	if _, err := hub.Login(context.Background(), "alice@example.org", "right-pw"); err != nil {
		t.Fatalf("valid Login: %v", err)
	}
	if _, err := hub.Login(context.Background(), "alice@example.org", "wrong-pw"); !errors.Is(err, ErrUnauthorized) {
		t.Fatalf("wrong password Login err = %v, want ErrUnauthorized", err)
	}
}

func TestOfflineDeleteReconcilesUIDOrderAcrossRestart(t *testing.T) {
	dir := t.TempDir()
	base := time.Unix(1_700_000_000, 0)

	b1 := NewMemoryBackend()
	acc1 := NewMemoryAccount("alice@example.org", "pw")
	acc1.AddRawMessage("A", []string{LabelInbox, LabelAllMail}, true, base.Add(1*time.Second), "Subject: A\r\n\r\nA")
	acc1.AddRawMessage("B", []string{LabelInbox, LabelAllMail}, true, base.Add(2*time.Second), "Subject: B\r\n\r\nB")
	b1.AddAccount(acc1)

	hub1 := NewAccountHub(b1, HubOptions{ConfigDir: dir, PollInterval: time.Hour})
	a1, err := hub1.Login(context.Background(), "alice@example.org", "pw")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := a1.EnsureFolderLoaded(context.Background(), LabelInbox); err != nil {
		t.Fatal(err)
	}
	_ = hub1.Close()

	b2 := NewMemoryBackend()
	acc2 := NewMemoryAccount("alice@example.org", "pw")
	acc2.AddRawMessage("B", []string{LabelInbox, LabelAllMail}, true, base.Add(2*time.Second), "Subject: B\r\n\r\nB")
	b2.AddAccount(acc2)

	hub2 := NewAccountHub(b2, HubOptions{ConfigDir: dir, PollInterval: time.Hour})
	defer hub2.Close()
	a2, err := hub2.Login(context.Background(), "alice@example.org", "pw")
	if err != nil {
		t.Fatal(err)
	}
	fs, err := a2.EnsureFolderLoaded(context.Background(), LabelInbox)
	if err != nil {
		t.Fatal(err)
	}

	acc2.AddRawMessage("A", []string{LabelInbox, LabelAllMail}, true, base.Add(10*time.Second), "Subject: A\r\n\r\nA")
	if err := a2.PollEventsOnce(context.Background()); err != nil {
		t.Fatal(err)
	}
	fs.WithLock(func(_ uint32, msgs []FolderMsg, _ *MailboxView) {
		if len(msgs) != 2 {
			t.Fatalf("len(msgs) = %d, want 2", len(msgs))
		}
		if msgs[0].Meta.ID != "B" || msgs[0].UID != 2 || msgs[1].Meta.ID != "A" || msgs[1].UID != 3 {
			t.Fatalf("UID order broken after offline delete + return: %+v", msgs)
		}
	})
}

func TestMultiPageOffsetShiftRetriesWithoutFalseExpunge(t *testing.T) {
	b := NewMemoryBackend()
	acc := NewMemoryAccount("alice@example.org", "pw")
	base := time.Unix(1_700_000_000, 0)
	for i := 0; i < 155; i++ {
		acc.AddRawMessage(fmt.Sprintf("m-%03d", i), []string{LabelInbox, LabelAllMail}, true, base.Add(time.Duration(i)*time.Second), "Subject: x\r\n\r\nx")
	}
	b.AddAccount(acc)

	hub := NewAccountHub(b, HubOptions{PollInterval: time.Hour})
	defer hub.Close()
	active, err := hub.Login(context.Background(), "alice@example.org", "pw")
	if err != nil {
		t.Fatal(err)
	}

	var deletedOnce atomic.Bool
	acc.SetOnPage(func(_ string, page int) {
		if page == 1 && deletedOnce.CompareAndSwap(false, true) {
			acc.DeleteExternal("m-154")
		}
	})

	fs, err := active.EnsureFolderLoaded(context.Background(), LabelInbox)
	if err != nil {
		t.Fatalf("EnsureFolderLoaded after offset shift: %v", err)
	}
	fs.WithLock(func(_ uint32, msgs []FolderMsg, _ *MailboxView) {
		if len(msgs) != 154 {
			t.Fatalf("offset shift lost message: got %d messages, want 154", len(msgs))
		}
	})
}

func TestPausedColdLoadWithInterveningPollDoesNotDropArrival(t *testing.T) {
	b := NewMemoryBackend()
	acc := NewMemoryAccount("alice@example.org", "pw")
	base := time.Unix(1_700_000_000, 0)
	acc.AddRawMessage("m1", []string{LabelInbox, LabelAllMail}, true, base, "Subject: 1\r\n\r\n1")
	b.AddAccount(acc)

	hub := NewAccountHub(b, HubOptions{PollInterval: time.Hour})
	defer hub.Close()
	active, err := hub.Login(context.Background(), "alice@example.org", "pw")
	if err != nil {
		t.Fatal(err)
	}

	pageEntered := make(chan struct{})
	releasePage := make(chan struct{})
	acc.SetOnPage(func(_ string, page int) {
		if page == 0 {
			close(pageEntered)
			<-releasePage
		}
	})

	loadDone := make(chan error, 1)
	go func() {
		_, err := active.EnsureFolderLoaded(context.Background(), LabelInbox)
		loadDone <- err
	}()

	<-pageEntered
	acc.AddRawMessage("m2", []string{LabelInbox, LabelAllMail}, true, base.Add(time.Minute), "Subject: 2\r\n\r\n2")
	pollDone := make(chan error, 1)
	go func() {
		pollDone <- active.PollEventsOnce(context.Background())
	}()
	time.Sleep(15 * time.Millisecond)
	close(releasePage)

	if err := <-loadDone; err != nil {
		t.Fatalf("EnsureFolderLoaded: %v", err)
	}
	if err := <-pollDone; err != nil {
		t.Fatalf("PollEventsOnce: %v", err)
	}

	fs := active.FolderState(LabelInbox)
	fs.WithLock(func(_ uint32, msgs []FolderMsg, _ *MailboxView) {
		if len(msgs) != 2 {
			t.Fatalf("arrival m2 dropped across paused cold load + poll: got %d msgs, want 2", len(msgs))
		}
	})
}

func TestPollerPausesWhenIdleAndResumesOnAttach(t *testing.T) {
	b := NewMemoryBackend()
	acc := NewMemoryAccount("alice@example.org", "pw")
	base := time.Unix(1_700_000_000, 0)
	acc.AddRawMessage("m1", []string{LabelInbox, LabelAllMail}, true, base, "Subject: 1\r\n\r\n1")
	b.AddAccount(acc)

	hub := NewAccountHub(b, HubOptions{PollInterval: 20 * time.Millisecond, PollJitter: 0})
	defer hub.Close()
	active, err := hub.Login(context.Background(), "alice@example.org", "pw")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := active.EnsureFolderLoaded(context.Background(), LabelInbox); err != nil {
		t.Fatal(err)
	}

	active.AttachClient()
	if err := active.EnsurePoller(context.Background()); err != nil {
		t.Fatal(err)
	}

	// Arrival while client is attached is picked up by background poller.
	acc.AddRawMessage("m2", []string{LabelInbox, LabelAllMail}, true, base.Add(time.Minute), "Subject: 2\r\n\r\n2")
	deadline := time.Now().Add(time.Second)
	for time.Now().Before(deadline) {
		var n int
		active.FolderState(LabelInbox).WithLock(func(_ uint32, msgs []FolderMsg, _ *MailboxView) { n = len(msgs) })
		if n == 2 {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}

	// Detach last client: background polling must pause (m3 stays unseen while idle).
	active.DetachClient()
	time.Sleep(40 * time.Millisecond)
	acc.AddRawMessage("m3", []string{LabelInbox, LabelAllMail}, true, base.Add(2*time.Minute), "Subject: 3\r\n\r\n3")
	time.Sleep(80 * time.Millisecond)
	var idleCount int
	active.FolderState(LabelInbox).WithLock(func(_ uint32, msgs []FolderMsg, _ *MailboxView) { idleCount = len(msgs) })
	if idleCount != 2 {
		t.Fatalf("poller kept running with 0 clients: got %d msgs, want 2", idleCount)
	}

	// Re-attaching a client wakes the poller and catches up m3.
	active.AttachClient()
	deadline = time.Now().Add(time.Second)
	for time.Now().Before(deadline) {
		var n int
		active.FolderState(LabelInbox).WithLock(func(_ uint32, msgs []FolderMsg, _ *MailboxView) { n = len(msgs) })
		if n == 3 {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal("poller did not resume and catch up m3 after client re-attached")
}

func TestOversizedFolderShortFinalPageAndForcedCooldown(t *testing.T) {
	acc := NewMemoryAccount("alice@example.org", "pw")
	var pageCalls atomic.Int32
	oversized := &oversizedMockAccount{
		MemoryAccount: acc,
		total:         maxFolderMessages + 1,
		pageCalls:     &pageCalls,
	}

	hub := NewAccountHub(staticBackend{acc: oversized}, HubOptions{PollInterval: time.Hour})
	defer hub.Close()
	active, err := hub.Login(context.Background(), "alice@example.org", "pw")
	if err != nil {
		t.Fatal(err)
	}

	if _, err := active.EnsureFolderLoaded(context.Background(), LabelInbox); err == nil {
		t.Fatal("expected 50,001-message folder ending on a short page to fail cap check")
	}
	hitsAfterFirst := pageCalls.Load()
	if hitsAfterFirst == 0 {
		t.Fatal("expected pages to be fetched on initial load")
	}

	if err := active.ReloadFolder(context.Background(), LabelInbox); err == nil {
		t.Fatal("expected forced ReloadFolder to fail during oversized cooldown")
	}
	if pageCalls.Load() != hitsAfterFirst {
		t.Fatalf("forced reload bypassed oversized cooldown: pages %d -> %d", hitsAfterFirst, pageCalls.Load())
	}
}

type staticBackend struct{ acc Account }

func (s staticBackend) ListUsernames() ([]string, error) { return []string{s.acc.Username()}, nil }
func (s staticBackend) OpenAccount(_ context.Context, _, _ string) (Account, error) {
	return s.acc, nil
}

type oversizedMockAccount struct {
	*MemoryAccount
	total     int
	pageCalls *atomic.Int32
}

func (o *oversizedMockAccount) ListMetadataPage(_ context.Context, labelID string, page, pageSize int) (int, []MessageMeta, error) {
	o.pageCalls.Add(1)
	start := page * pageSize
	if start >= o.total {
		return -1, nil, nil
	}
	end := start + pageSize
	if end > o.total {
		end = o.total
	}
	out := make([]MessageMeta, 0, end-start)
	for i := start; i < end; i++ {
		out = append(out, MessageMeta{
			ID:       fmt.Sprintf("m-%d", i),
			LabelIDs: []string{labelID},
		})
	}
	return -1, out, nil
}
