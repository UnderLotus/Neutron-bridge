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
