package bridge

import (
	"fmt"
	"sync"

	"github.com/emersion/go-imap/v2"
	"github.com/emersion/go-imap/v2/imapserver"
)

type viewUpdate struct {
	expunge     uint32 // 1-based server seqNum at time of expunge
	numMessages uint32 // server count after +1 append
	fetch       *viewFetchUpdate
}

type viewFetchUpdate struct {
	seqNum uint32
	uid    imap.UID
	flags  []imap.Flag
}

// MailboxView tracks per-session sequence-number deltas and last-announced message
// counts for one mailbox, replacing MailboxTracker so SessionView.ClientCount() is
// exact even when tail messages are expunged before a client polls.
type MailboxView struct {
	mu          sync.Mutex
	numMessages uint32
	sessions    map[*SessionView]struct{}
}

func NewMailboxView(numMessages uint32) *MailboxView {
	return &MailboxView{
		numMessages: numMessages,
		sessions:    make(map[*SessionView]struct{}),
	}
}

func (v *MailboxView) NewSession() *SessionView {
	v.mu.Lock()
	defer v.mu.Unlock()
	sv := &SessionView{
		view:           v,
		announcedCount: v.numMessages,
	}
	v.sessions[sv] = struct{}{}
	return sv
}

func (v *MailboxView) QueueExpunge(seqNum uint32) {
	v.mu.Lock()
	defer v.mu.Unlock()
	if seqNum == 0 || seqNum > v.numMessages {
		panic(fmt.Errorf("bridge: expunge seqNum %d out of range (%d)", seqNum, v.numMessages))
	}
	u := viewUpdate{expunge: seqNum}
	for sv := range v.sessions {
		sv.enqueue(u)
	}
	v.numMessages--
}

// QueueNumMessages steps by +1 so EncodeSeqNum/DecodeSeqNum track each intermediate EXISTS.
func (v *MailboxView) QueueNumMessages(n uint32) {
	v.mu.Lock()
	defer v.mu.Unlock()
	if n < v.numMessages {
		panic(fmt.Errorf("bridge: cannot decrease numMessages from %d to %d", v.numMessages, n))
	}
	for v.numMessages < n {
		v.numMessages++
		u := viewUpdate{numMessages: v.numMessages}
		for sv := range v.sessions {
			sv.enqueue(u)
		}
	}
}

func (v *MailboxView) QueueMessageFlags(seqNum uint32, uid imap.UID, flags []imap.Flag, source *SessionView) {
	v.mu.Lock()
	defer v.mu.Unlock()
	cp := make([]imap.Flag, len(flags))
	copy(cp, flags)
	u := viewUpdate{fetch: &viewFetchUpdate{seqNum: seqNum, uid: uid, flags: cp}}
	for sv := range v.sessions {
		if source != nil && sv == source {
			continue
		}
		sv.enqueue(u)
	}
}

type SessionView struct {
	view *MailboxView

	mu             sync.Mutex
	announcedCount uint32
	queue          []viewUpdate
	notify         chan<- struct{}
}

func (sv *SessionView) Close() {
	if sv == nil || sv.view == nil {
		return
	}
	sv.view.mu.Lock()
	delete(sv.view.sessions, sv)
	sv.view.mu.Unlock()
	sv.view = nil
}

func (sv *SessionView) enqueue(u viewUpdate) {
	sv.mu.Lock()
	sv.queue = append(sv.queue, u)
	ch := sv.notify
	sv.mu.Unlock()
	if ch != nil {
		select {
		case ch <- struct{}{}:
		default:
		}
	}
}

// ClientCount returns the exact message count last announced to this client via
// SELECT/EXISTS/EXPUNGE. Used to resolve sequence `*` without retargeting vanished tails.
func (sv *SessionView) ClientCount() uint32 {
	sv.mu.Lock()
	defer sv.mu.Unlock()
	return sv.announcedCount
}

// DecodeSeqNum maps a 1-based client seqNum to the current server seqNum (0 if expunged/invalid).
func (sv *SessionView) DecodeSeqNum(seqNum uint32) uint32 {
	sv.mu.Lock()
	defer sv.mu.Unlock()
	if seqNum == 0 || seqNum > sv.announcedCount {
		return 0
	}
	cur := seqNum
	for _, u := range sv.queue {
		if u.expunge == 0 {
			continue
		}
		if cur == u.expunge {
			return 0
		}
		if cur > u.expunge {
			cur--
		}
	}
	return cur
}

// EncodeSeqNum maps a 1-based server seqNum to this client's seqNum (0 if not yet announced).
func (sv *SessionView) EncodeSeqNum(seqNum uint32) uint32 {
	if seqNum == 0 {
		return 0
	}
	sv.mu.Lock()
	defer sv.mu.Unlock()

	cur := seqNum
	for i := len(sv.queue) - 1; i >= 0; i-- {
		u := sv.queue[i]
		if u.numMessages != 0 && cur == u.numMessages {
			return 0
		}
		if u.expunge != 0 && cur >= u.expunge {
			cur++
		}
	}
	if cur > sv.announcedCount {
		return 0
	}
	return cur
}

func (sv *SessionView) Poll(w *imapserver.UpdateWriter, allowExpunge bool) error {
	var updates []viewUpdate
	sv.mu.Lock()
	if allowExpunge {
		updates = sv.queue
		sv.queue = nil
	} else {
		stop := -1
		for i, u := range sv.queue {
			if u.expunge != 0 {
				stop = i
				break
			}
			updates = append(updates, u)
		}
		if stop >= 0 {
			sv.queue = sv.queue[stop:]
		} else {
			sv.queue = nil
		}
	}
	sv.mu.Unlock()

	for _, u := range updates {
		var err error
		switch {
		case u.expunge != 0:
			err = w.WriteExpunge(u.expunge)
			if err == nil {
				sv.mu.Lock()
				if sv.announcedCount > 0 {
					sv.announcedCount--
				}
				sv.mu.Unlock()
			}
		case u.numMessages != 0:
			err = w.WriteNumMessages(u.numMessages)
			if err == nil {
				sv.mu.Lock()
				sv.announcedCount = u.numMessages
				sv.mu.Unlock()
			}
		case u.fetch != nil:
			err = w.WriteMessageFlags(u.fetch.seqNum, u.fetch.uid, u.fetch.flags)
		}
		if err != nil {
			return err
		}
	}
	return nil
}

func (sv *SessionView) Idle(w *imapserver.UpdateWriter, stop <-chan struct{}) error {
	ch := make(chan struct{}, 64)
	sv.mu.Lock()
	if sv.notify != nil {
		sv.mu.Unlock()
		return fmt.Errorf("bridge: concurrent Idle on same SessionView")
	}
	sv.notify = ch
	sv.mu.Unlock()

	defer func() {
		sv.mu.Lock()
		sv.notify = nil
		sv.mu.Unlock()
	}()

	if err := sv.Poll(w, true); err != nil {
		return err
	}
	for {
		select {
		case <-ch:
			if err := sv.Poll(w, true); err != nil {
				return err
			}
		case <-stop:
			return nil
		}
	}
}
