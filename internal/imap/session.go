package imap

import (
	"bytes"
	"cmp"
	"context"
	"errors"
	"fmt"
	"io"
	"net/mail"
	"slices"
	"strings"

	"github.com/emersion/go-imap/v2"
	"github.com/emersion/go-imap/v2/imapserver"
	"github.com/emersion/go-message/textproto"

	"github.com/UnderLotus/Neutron-bridge/internal/bridge"
)

var (
	errReadOnly = &imap.Error{
		Type: imap.StatusResponseTypeNo,
		Code: imap.ResponseCode("READ-ONLY"),
		Text: "Mailbox is read-only",
	}
	errNoSuchMailbox = &imap.Error{
		Type: imap.StatusResponseTypeNo,
		Code: imap.ResponseCodeTryCreate,
		Text: "No such mailbox",
	}
	errExclusiveCopy = &imap.Error{
		Type: imap.StatusResponseTypeNo,
		Code: imap.ResponseCodeCannot,
		Text: "Proton folders are mutually exclusive; use MOVE instead of COPY",
	}
	errSameMailboxMove = &imap.Error{
		Type: imap.StatusResponseTypeNo,
		Code: imap.ResponseCodeCannot,
		Text: "Source and destination mailboxes are identical",
	}
	errAllMailOp = &imap.Error{
		Type: imap.StatusResponseTypeNo,
		Code: imap.ResponseCodeCannot,
		Text: "All Mail is a virtual view and cannot be modified directly",
	}
)

var (
	_ imapserver.Session          = (*session)(nil)
	_ imapserver.SessionNamespace = (*session)(nil)
	_ imapserver.SessionMove      = (*session)(nil)
)

type session struct {
	hub  *bridge.AccountHub
	opts Options

	account  *bridge.ActiveAccount
	folder   bridge.Folder
	selected *bridge.FolderState
	view     *bridge.SessionView
	readOnly bool
}

func (s *session) debugf(format string, args ...any) {
	if s.opts.DebugLog == nil {
		return
	}
	fmt.Fprintf(s.opts.DebugLog, "[imap] "+format+"\n", args...)
}

func (s *session) Close() error {
	s.closeView()
	if s.account != nil {
		s.debugf("session closed")
		s.account.DetachClient()
		s.account = nil
	}
	return nil
}

func (s *session) closeView() {
	if s.view != nil {
		s.view.Close()
		s.view = nil
	}
	s.selected = nil
	s.folder = bridge.Folder{}
	s.readOnly = false
}

func (s *session) Login(username, password string) error {
	ctx := context.Background()
	acc, err := s.hub.Login(ctx, username, password)
	if err != nil {
		if errors.Is(err, bridge.ErrUnauthorized) {
			s.debugf("login failed (reason=unauthorized)")
			return imapserver.ErrAuthFailed
		}
		s.debugf("login failed (reason=backend_error)")
		return &imap.Error{
			Type: imap.StatusResponseTypeNo,
			Text: err.Error(),
		}
	}
	acc.AttachClient()
	if err := acc.EnsurePoller(ctx); err != nil {
		acc.DetachClient()
		s.debugf("login failed (reason=poller_start_failed)")
		return &imap.Error{
			Type: imap.StatusResponseTypeNo,
			Text: fmt.Sprintf("start event poller: %v", err),
		}
	}
	s.account = acc
	s.debugf("login ok (read_only=%v no_sync_seen=%v)", s.opts.ReadOnly, s.opts.NoSyncSeen)
	return nil
}

func (s *session) Namespace() (*imap.NamespaceData, error) {
	return &imap.NamespaceData{
		Personal: []imap.NamespaceDescriptor{{Prefix: "", Delim: '/'}},
	}, nil
}

func (s *session) List(w *imapserver.ListWriter, ref string, patterns []string, options *imap.ListOptions) error {
	if s.account == nil {
		return imapserver.ErrAuthFailed
	}
	if len(patterns) == 0 {
		return w.WriteList(&imap.ListData{
			Attrs: []imap.MailboxAttr{imap.MailboxAttrNoSelect},
			Delim: '/',
		})
	}
	folders, err := s.account.Folders(context.Background())
	if err != nil {
		return err
	}
	for _, f := range folders {
		matched := false
		for _, pat := range patterns {
			if imapserver.MatchList(f.Name, '/', ref, pat) {
				matched = true
				break
			}
		}
		if !matched {
			continue
		}
		if options != nil && options.SelectSpecialUse && len(f.Attrs) == 0 {
			continue
		}
		data := &imap.ListData{
			Attrs:   slices.Clone(f.Attrs),
			Delim:   '/',
			Mailbox: f.Name,
		}
		if options != nil && options.ReturnStatus != nil {
			st, stErr := s.statusForFolder(context.Background(), f, options.ReturnStatus)
			if stErr == nil {
				data.Status = st
			}
		}
		if err := w.WriteList(data); err != nil {
			return err
		}
	}
	return nil
}

func (s *session) Status(mailbox string, options *imap.StatusOptions) (*imap.StatusData, error) {
	if s.account == nil {
		return nil, imapserver.ErrAuthFailed
	}
	f, ok, err := s.account.FindFolder(context.Background(), mailbox)
	if err != nil {
		return nil, err
	}
	if !ok {
		return nil, errNoSuchMailbox
	}
	return s.statusForFolder(context.Background(), f, options)
}

func (s *session) statusForFolder(ctx context.Context, f bridge.Folder, options *imap.StatusOptions) (*imap.StatusData, error) {
	fs, err := s.account.EnsureFolderLoaded(ctx, f.LabelID)
	if err != nil {
		return nil, err
	}
	data := &imap.StatusData{Mailbox: f.Name}
	fs.WithLock(func(validity uint32, msgs []bridge.FolderMsg, _ *bridge.MailboxView) {
		if options == nil {
			return
		}
		if options.NumMessages {
			n := uint32(len(msgs))
			data.NumMessages = &n
		}
		if options.UIDValidity {
			data.UIDValidity = validity
		}
		if options.UIDNext {
			data.UIDNext = imap.UID(s.account.UIDs().UIDNext(f.LabelID))
		}
		if options.NumUnseen {
			var unseen uint32
			for _, m := range msgs {
				if m.Meta.Unread {
					unseen++
				}
			}
			data.NumUnseen = &unseen
		}
		if options.NumDeleted {
			var del uint32
			for _, m := range msgs {
				if m.Deleted {
					del++
				}
			}
			data.NumDeleted = &del
		}
		if options.Size {
			var total int64
			for _, m := range msgs {
				if sz, ok := s.account.BodyCache().SizeOf(m.Meta.ID); ok {
					total += sz
				} else {
					total += m.Meta.Size
				}
			}
			data.Size = &total
		}
	})
	return data, nil
}

func (s *session) Select(mailbox string, options *imap.SelectOptions) (*imap.SelectData, error) {
	if s.account == nil {
		return nil, imapserver.ErrAuthFailed
	}
	s.closeView()

	ctx := context.Background()
	f, ok, err := s.account.FindFolder(ctx, mailbox)
	if err != nil {
		return nil, err
	}
	if !ok {
		return nil, errNoSuchMailbox
	}
	fs, err := s.account.EnsureFolderLoaded(ctx, f.LabelID)
	if err != nil {
		return nil, err
	}

	readOnly := s.opts.ReadOnly || (options != nil && options.ReadOnly)
	allFlags := []imap.Flag{imap.FlagSeen, imap.FlagAnswered, imap.FlagFlagged, imap.FlagDeleted, imap.FlagDraft}
	var permFlags []imap.Flag
	if !readOnly {
		if bridge.IsVirtualAllMailLabel(f.LabelID) {
			permFlags = []imap.Flag{imap.FlagSeen, imap.FlagFlagged}
		} else {
			permFlags = []imap.Flag{imap.FlagSeen, imap.FlagFlagged, imap.FlagDeleted}
		}
	}

	var data *imap.SelectData
	// Register SessionView atomically with the SELECT snapshot count under folder.mu.
	fs.WithLock(func(validity uint32, msgs []bridge.FolderMsg, view *bridge.MailboxView) {
		s.view = view.NewSession()
		s.selected = fs
		s.folder = f
		s.readOnly = readOnly
		s.debugf("SELECT label=%s msgs=%d uidvalidity=%d read_only=%v", f.LabelID, len(msgs), validity, readOnly)

		var firstUnseen uint32
		for i, m := range msgs {
			if m.Meta.Unread {
				firstUnseen = uint32(i + 1)
				break
			}
		}
		data = &imap.SelectData{
			Flags:             allFlags,
			PermanentFlags:    permFlags,
			NumMessages:       uint32(len(msgs)),
			FirstUnseenSeqNum: firstUnseen,
			UIDNext:           imap.UID(s.account.UIDs().UIDNext(f.LabelID)),
			UIDValidity:       validity,
			ReadOnly:          readOnly,
		}
	})
	return data, nil
}

func (s *session) Unselect() error {
	s.closeView()
	return nil
}

func (s *session) Create(_ string, _ *imap.CreateOptions) error {
	if s.opts.ReadOnly {
		return errReadOnly
	}
	return &imap.Error{Type: imap.StatusResponseTypeNo, Text: "Creating mailboxes via IMAP is not supported"}
}

func (s *session) Delete(_ string) error {
	if s.opts.ReadOnly {
		return errReadOnly
	}
	return &imap.Error{Type: imap.StatusResponseTypeNo, Text: "Deleting mailboxes via IMAP is not supported"}
}

func (s *session) Rename(_, _ string, _ *imap.RenameOptions) error {
	if s.opts.ReadOnly {
		return errReadOnly
	}
	return &imap.Error{Type: imap.StatusResponseTypeNo, Text: "Renaming mailboxes via IMAP is not supported"}
}

func (s *session) Subscribe(_ string) error   { return nil }
func (s *session) Unsubscribe(_ string) error { return nil }

func (s *session) Poll(w *imapserver.UpdateWriter, allowExpunge bool) error {
	if s.view == nil {
		return nil
	}
	return s.view.Poll(w, allowExpunge)
}

func (s *session) Idle(w *imapserver.UpdateWriter, stop <-chan struct{}) error {
	if s.view == nil {
		<-stop
		return nil
	}
	return s.view.Idle(w, stop)
}

type resolvedMsg struct {
	clientSeq uint32
	serverSeq uint32
	uid       imap.UID
	meta      bridge.MessageMeta
	deleted   bool
}

// resolveNumSetLocked translates numSet using SessionView under folder.mu,
// resolving sequence `*` strictly against view.ClientCount() (last announced count)
// so a vanished tail message never falls back to its predecessor.
func resolveNumSetLocked(numSet imap.NumSet, msgs []bridge.FolderMsg, uidSorted bool, view *bridge.SessionView) []resolvedMsg {
	if view == nil || len(msgs) == 0 {
		return nil
	}
	var out []resolvedMsg
	switch set := numSet.(type) {
	case imap.SeqSet:
		clientCount := view.ClientCount()
		if clientCount == 0 {
			return nil
		}
		seen := make(map[uint32]bool)
		for _, r := range set {
			start, stop := r.Start, r.Stop
			if start == 0 {
				start = clientCount
			}
			if stop == 0 {
				stop = clientCount
			}
			if start > stop {
				start, stop = stop, start
			}
			if stop > clientCount {
				stop = clientCount
			}
			for cliSeq := start; cliSeq <= stop; cliSeq++ {
				if seen[cliSeq] {
					continue
				}
				seen[cliSeq] = true
				srvSeq := view.DecodeSeqNum(cliSeq)
				if srvSeq == 0 || int(srvSeq) > len(msgs) {
					continue
				}
				m := msgs[srvSeq-1]
				out = append(out, resolvedMsg{
					clientSeq: cliSeq,
					serverSeq: srvSeq,
					uid:       m.UID,
					meta:      m.Meta,
					deleted:   m.Deleted,
				})
			}
		}
	case imap.UIDSet:
		maxUID := maxUIDLocked(msgs, uidSorted)
		if !uidSorted {
			for i, m := range msgs {
				if !uidSetContains(set, m.UID, maxUID) {
					continue
				}
				srvSeq := uint32(i + 1)
				cliSeq := view.EncodeSeqNum(srvSeq)
				if cliSeq == 0 {
					continue
				}
				out = append(out, resolvedMsg{
					clientSeq: cliSeq,
					serverSeq: srvSeq,
					uid:       m.UID,
					meta:      m.Meta,
					deleted:   m.Deleted,
				})
			}
			return out
		}
		type uidRange struct{ start, stop imap.UID }
		ranges := make([]uidRange, 0, len(set))
		for _, r := range set {
			start, stop := r.Start, r.Stop
			if start == 0 {
				start = maxUID
			}
			if stop == 0 {
				stop = maxUID
			}
			if start > stop {
				start, stop = stop, start
			}
			ranges = append(ranges, uidRange{start: start, stop: stop})
		}
		slices.SortFunc(ranges, func(a, b uidRange) int {
			return cmp.Compare(a.start, b.start)
		})
		merged := ranges[:0]
		for _, r := range ranges {
			if len(merged) == 0 || r.start > merged[len(merged)-1].stop {
				merged = append(merged, r)
			} else if r.stop > merged[len(merged)-1].stop {
				merged[len(merged)-1].stop = r.stop
			}
		}
		for _, r := range merged {
			lo, _ := slices.BinarySearchFunc(msgs, r.start, func(m bridge.FolderMsg, target imap.UID) int {
				return cmp.Compare(m.UID, target)
			})
			for i := lo; i < len(msgs) && msgs[i].UID <= r.stop; i++ {
				srvSeq := uint32(i + 1)
				cliSeq := view.EncodeSeqNum(srvSeq)
				if cliSeq == 0 {
					continue
				}
				m := msgs[i]
				out = append(out, resolvedMsg{
					clientSeq: cliSeq,
					serverSeq: srvSeq,
					uid:       m.UID,
					meta:      m.Meta,
					deleted:   m.Deleted,
				})
			}
		}
	}
	return out
}

func maxUIDLocked(msgs []bridge.FolderMsg, uidSorted bool) imap.UID {
	if len(msgs) == 0 {
		return 0
	}
	if uidSorted {
		return msgs[len(msgs)-1].UID
	}
	var maxUID imap.UID
	for _, m := range msgs {
		if m.UID > maxUID {
			maxUID = m.UID
		}
	}
	return maxUID
}

func uidSetContains(set imap.UIDSet, uid, maxUID imap.UID) bool {
	for _, r := range set {
		start, stop := r.Start, r.Stop
		if start == 0 {
			start = maxUID
		}
		if stop == 0 {
			stop = maxUID
		}
		if start > stop {
			start, stop = stop, start
		}
		if uid >= start && uid <= stop {
			return true
		}
	}
	return false
}

func (s *session) Fetch(w *imapserver.FetchWriter, numSet imap.NumSet, options *imap.FetchOptions) error {
	if s.selected == nil || s.view == nil {
		return &imap.Error{Type: imap.StatusResponseTypeNo, Text: "No mailbox selected"}
	}
	if err := s.account.DegradedErr(); err != nil {
		return err
	}

	var matched []resolvedMsg
	s.selected.WithLock(func(_ uint32, msgs []bridge.FolderMsg, _ *bridge.MailboxView) {
		matched = resolveNumSetLocked(numSet, msgs, s.selected.UIDsSortedLocked(), s.view)
	})

	needsBody := options.BodyStructure != nil || len(options.BodySection) > 0
	setsImplicitSeen := false
	for _, sec := range options.BodySection {
		if !sec.Peek {
			setsImplicitSeen = true
			break
		}
	}
	allowImplicitSeen := setsImplicitSeen && !s.readOnly && !s.opts.NoSyncSeen

	ctx := context.Background()
	var markReadIDs []string
	var markReadByUID map[imap.UID]string

	for _, rm := range matched {
		var pf *prefetchedMessage
		if needsBody {
			var err error
			pf, err = preflightFetch(ctx, s.account, rm.meta.ID, options)
			if err != nil {
				return err
			}
		}

		flags := rm.meta.Flags(rm.deleted)
		if allowImplicitSeen && rm.meta.Unread {
			markReadIDs = append(markReadIDs, rm.meta.ID)
			if markReadByUID == nil {
				markReadByUID = make(map[imap.UID]string)
			}
			markReadByUID[rm.uid] = rm.meta.ID
			if !slices.Contains(flags, imap.FlagSeen) {
				flags = append(flags, imap.FlagSeen)
			}
		}

		mw := w.CreateMessage(rm.clientSeq)
		if options.UID {
			mw.WriteUID(rm.uid)
		}
		if options.Flags || (allowImplicitSeen && rm.meta.Unread) {
			mw.WriteFlags(flags)
		}
		if options.InternalDate {
			mw.WriteInternalDate(rm.meta.Time)
		}
		if options.RFC822Size {
			if pf != nil && pf.fullRaw != nil {
				mw.WriteRFC822Size(int64(len(pf.fullRaw)))
			} else if sz, ok := s.account.BodyCache().SizeOf(rm.meta.ID); ok {
				mw.WriteRFC822Size(sz)
			} else {
				mw.WriteRFC822Size(rm.meta.Size)
			}
		}
		if options.Envelope {
			if pf != nil {
				mw.WriteEnvelope(extractEnvelopeFromContent(pf.mc, rm.meta))
			} else {
				mw.WriteEnvelope(envelopeFromMeta(rm.meta))
			}
		}
		if options.BodyStructure != nil && pf != nil && pf.bs != nil {
			mw.WriteBodyStructure(pf.bs)
		}
		for _, sec := range options.BodySection {
			data := pf.extractSection(sec)
			bw := mw.WriteBodySection(sec, int64(len(data)))
			if _, err := bw.Write(data); err != nil {
				_ = bw.Close()
				_ = mw.Close()
				return err
			}
			if err := bw.Close(); err != nil {
				_ = mw.Close()
				return err
			}
		}
		if err := mw.Close(); err != nil {
			return err
		}
	}

	if len(markReadIDs) > 0 {
		if err := s.account.Account().SetRead(ctx, markReadIDs, true); err != nil {
			return err
		}
		s.updateSeenLocally(markReadByUID, true)
	}
	return nil
}

func (s *session) updateSeenLocally(byUID map[imap.UID]string, seen bool) {
	_ = s.selected.WithLockMut(func(_ uint32, msgs *[]bridge.FolderMsg, view *bridge.MailboxView) error {
		for i := range *msgs {
			m := &(*msgs)[i]
			if wantID, ok := byUID[m.UID]; ok && wantID == m.Meta.ID {
				m.Meta.Unread = !seen
				if view != nil {
					view.QueueMessageFlags(uint32(i+1), m.UID, m.Meta.Flags(m.Deleted), s.view)
				}
			}
		}
		return nil
	})
}

func (s *session) Store(w *imapserver.FetchWriter, numSet imap.NumSet, flags *imap.StoreFlags, _ *imap.StoreOptions) error {
	if s.selected == nil || s.view == nil {
		return &imap.Error{Type: imap.StatusResponseTypeNo, Text: "No mailbox selected"}
	}
	if s.readOnly {
		return errReadOnly
	}
	if err := s.account.DegradedErr(); err != nil {
		return err
	}

	var matched []resolvedMsg
	s.selected.WithLock(func(_ uint32, msgs []bridge.FolderMsg, _ *bridge.MailboxView) {
		matched = resolveNumSetLocked(numSet, msgs, s.selected.UIDsSortedLocked(), s.view)
	})
	if len(matched) == 0 {
		return nil
	}

	hasFlag := func(f imap.Flag) bool {
		return slices.Contains(flags.Flags, f)
	}
	wantSeen, setSeen := false, false
	wantStar, setStar := false, false
	wantDel, setDel := false, false

	switch flags.Op {
	case imap.StoreFlagsSet:
		setSeen, wantSeen = true, hasFlag(imap.FlagSeen)
		setStar, wantStar = true, hasFlag(imap.FlagFlagged)
		setDel, wantDel = true, hasFlag(imap.FlagDeleted)
	case imap.StoreFlagsAdd:
		if hasFlag(imap.FlagSeen) {
			setSeen, wantSeen = true, true
		}
		if hasFlag(imap.FlagFlagged) {
			setStar, wantStar = true, true
		}
		if hasFlag(imap.FlagDeleted) {
			setDel, wantDel = true, true
		}
	case imap.StoreFlagsDel:
		if hasFlag(imap.FlagSeen) {
			setSeen, wantSeen = true, false
		}
		if hasFlag(imap.FlagFlagged) {
			setStar, wantStar = true, false
		}
		if hasFlag(imap.FlagDeleted) {
			setDel, wantDel = true, false
		}
	}

	if setDel && wantDel && bridge.IsVirtualAllMailLabel(s.folder.LabelID) {
		return errAllMailOp
	}

	ids := make([]string, len(matched))
	targetByUID := make(map[imap.UID]string, len(matched))
	for i, rm := range matched {
		ids[i] = rm.meta.ID
		targetByUID[rm.uid] = rm.meta.ID
	}

	ctx := context.Background()
	if setSeen && !s.opts.NoSyncSeen {
		if err := s.account.Account().SetRead(ctx, ids, wantSeen); err != nil {
			return err
		}
	}
	if setStar {
		var err error
		if wantStar {
			err = s.account.Account().LabelMessages(ctx, bridge.LabelStarred, ids)
		} else {
			err = s.account.Account().UnlabelMessages(ctx, bridge.LabelStarred, ids)
		}
		if err != nil {
			return err
		}
	}

	// Apply local mutations only to exact (ID, UID) matches so a replacement draft
	// published during backend flag I/O never inherits \Deleted or stale flags.
	updatedFlags := make(map[imap.UID][]imap.Flag, len(matched))
	_ = s.selected.WithLockMut(func(_ uint32, msgs *[]bridge.FolderMsg, view *bridge.MailboxView) error {
		for i := range *msgs {
			m := &(*msgs)[i]
			if wantID, ok := targetByUID[m.UID]; !ok || wantID != m.Meta.ID {
				continue
			}
			if setSeen && !s.opts.NoSyncSeen {
				m.Meta.Unread = !wantSeen
			}
			if setStar {
				m.Meta.Starred = wantStar
				if wantStar && !m.Meta.HasLabel(bridge.LabelStarred) {
					nextLabels := make([]string, len(m.Meta.LabelIDs), len(m.Meta.LabelIDs)+1)
					copy(nextLabels, m.Meta.LabelIDs)
					m.Meta.LabelIDs = append(nextLabels, bridge.LabelStarred)
				} else if !wantStar && m.Meta.HasLabel(bridge.LabelStarred) {
					nextLabels := make([]string, 0, len(m.Meta.LabelIDs))
					for _, l := range m.Meta.LabelIDs {
						if l != bridge.LabelStarred {
							nextLabels = append(nextLabels, l)
						}
					}
					m.Meta.LabelIDs = nextLabels
				}
			}
			if setDel {
				m.Deleted = wantDel
			}
			fl := m.Meta.Flags(m.Deleted)
			updatedFlags[m.UID] = fl
			if view != nil {
				view.QueueMessageFlags(uint32(i+1), m.UID, fl, s.view)
			}
		}
		return nil
	})

	if !flags.Silent && w != nil {
		for _, rm := range matched {
			fl, ok := updatedFlags[rm.uid]
			if !ok {
				continue
			}
			mw := w.CreateMessage(rm.clientSeq)
			mw.WriteUID(rm.uid)
			mw.WriteFlags(fl)
			if err := mw.Close(); err != nil {
				return err
			}
		}
	}
	return nil
}

func (s *session) Copy(numSet imap.NumSet, dest string) (*imap.CopyData, error) {
	if s.selected == nil || s.view == nil {
		return nil, &imap.Error{Type: imap.StatusResponseTypeNo, Text: "No mailbox selected"}
	}
	if s.readOnly {
		return nil, errReadOnly
	}
	ctx := context.Background()
	destFolder, ok, err := s.account.FindFolder(ctx, dest)
	if err != nil {
		return nil, err
	}
	if !ok {
		return nil, errNoSuchMailbox
	}
	if bridge.IsVirtualAllMailLabel(destFolder.LabelID) {
		return nil, errAllMailOp
	}
	// Proton exclusive folders cannot hold a duplicate copy (applying an exclusive
	// label moves the message out of its current folder, even when copying from All Mail),
	// and Proton cannot store two copies of a message in the same mailbox.
	if destFolder.Exclusive || destFolder.LabelID == s.folder.LabelID {
		return nil, errExclusiveCopy
	}

	var matched []resolvedMsg
	s.selected.WithLock(func(_ uint32, msgs []bridge.FolderMsg, _ *bridge.MailboxView) {
		matched = resolveNumSetLocked(numSet, msgs, s.selected.UIDsSortedLocked(), s.view)
	})
	if len(matched) == 0 {
		return nil, nil
	}

	// Reject before mutation if any message already belongs to destFolder (Proton labels
	// are a set, not a multiset, and existing destination UIDs would break COPYUID order).
	for _, rm := range matched {
		if rm.meta.HasLabel(destFolder.LabelID) {
			return nil, &imap.Error{
				Type: imap.StatusResponseTypeNo,
				Code: imap.ResponseCodeCannot,
				Text: "Message already exists in destination mailbox",
			}
		}
	}

	// Ensure deterministic ascending source UID order so newly assigned destination
	// UIDs correspond 1:1 with SourceUIDs.
	slices.SortFunc(matched, func(a, b resolvedMsg) int {
		if a.uid < b.uid {
			return -1
		}
		if a.uid > b.uid {
			return 1
		}
		return 0
	})

	ids := make([]string, len(matched))
	var srcUIDs imap.UIDSet
	for i, rm := range matched {
		ids[i] = rm.meta.ID
		srcUIDs.AddNum(rm.uid)
	}
	if err := s.account.Account().LabelMessages(ctx, destFolder.LabelID, ids); err != nil {
		return nil, err
	}

	// Reconcile events so destination UIDs are assigned in publication order.
	if err := s.account.PollEventsOnce(ctx); err != nil {
		return nil, err
	}
	destUIDsRaw, destValidity, okUIDs, err := s.account.ResolveOrReserveDestUIDs(destFolder.LabelID, ids)
	if err != nil {
		return nil, err
	}
	if !okUIDs || !strictlyIncreasing(destUIDsRaw) {
		// Omit optional COPYUID if destination events haven't arrived yet or UIDs
		// are not strictly order-preserving (RFC 4315).
		return nil, nil
	}
	var destUIDs imap.UIDSet
	for _, u := range destUIDsRaw {
		destUIDs.AddNum(imap.UID(u))
	}

	return &imap.CopyData{
		UIDValidity: destValidity,
		SourceUIDs:  srcUIDs,
		DestUIDs:    destUIDs,
	}, nil
}

func (s *session) Move(w *imapserver.MoveWriter, numSet imap.NumSet, dest string) error {
	if s.selected == nil || s.view == nil {
		return &imap.Error{Type: imap.StatusResponseTypeNo, Text: "No mailbox selected"}
	}
	if s.readOnly {
		return errReadOnly
	}
	ctx := context.Background()
	destFolder, ok, err := s.account.FindFolder(ctx, dest)
	if err != nil {
		return err
	}
	if !ok {
		return errNoSuchMailbox
	}
	if bridge.IsVirtualAllMailLabel(s.folder.LabelID) || bridge.IsVirtualAllMailLabel(destFolder.LabelID) {
		return errAllMailOp
	}
	if destFolder.LabelID == s.folder.LabelID {
		return errSameMailboxMove
	}

	var matched []resolvedMsg
	s.selected.WithLock(func(_ uint32, msgs []bridge.FolderMsg, _ *bridge.MailboxView) {
		matched = resolveNumSetLocked(numSet, msgs, s.selected.UIDsSortedLocked(), s.view)
	})
	if len(matched) == 0 {
		return nil
	}

	slices.SortFunc(matched, func(a, b resolvedMsg) int {
		if a.uid < b.uid {
			return -1
		}
		if a.uid > b.uid {
			return 1
		}
		return 0
	})

	ids := make([]string, len(matched))
	moveByUID := make(map[imap.UID]string, len(matched))
	forgetMatching := make(map[string]uint32, len(matched))
	var srcUIDs imap.UIDSet
	for i, rm := range matched {
		ids[i] = rm.meta.ID
		moveByUID[rm.uid] = rm.meta.ID
		forgetMatching[rm.meta.ID] = uint32(rm.uid)
		srcUIDs.AddNum(rm.uid)
	}

	if err := s.account.Account().LabelMessages(ctx, destFolder.LabelID, ids); err != nil {
		return err
	}
	if !s.folder.Exclusive || !destFolder.Exclusive {
		if err := s.account.Account().UnlabelMessages(ctx, s.folder.LabelID, ids); err != nil {
			return err
		}
	}

	// Persist UID forget before queueing expunges; go-imap/v2 delivers EXPUNGE once
	// via post-command Poll(w, true), after COPYUID and before the tagged OK (RFC 6851).
	if err := s.account.UIDs().ForgetMatching(s.folder.LabelID, forgetMatching); err != nil {
		return err
	}
	_ = s.selected.WithLockMut(func(_ uint32, msgs *[]bridge.FolderMsg, view *bridge.MailboxView) error {
		for i := len(*msgs) - 1; i >= 0; i-- {
			m := (*msgs)[i]
			if wantID, ok := moveByUID[m.UID]; !ok || wantID != m.Meta.ID {
				continue
			}
			srvSeq := uint32(i + 1)
			*msgs = append((*msgs)[:i], (*msgs)[i+1:]...)
			if view != nil {
				view.QueueExpunge(srvSeq)
			}
		}
		return nil
	})

	_ = s.account.PollEventsOnce(ctx)
	destUIDsRaw, destValidity, okUIDs, err := s.account.ResolveOrReserveDestUIDs(destFolder.LabelID, ids)
	if err != nil {
		return err
	}
	// Only emit COPYUID when all destination UIDs are known and strictly order-preserving
	// (RFC 4315 / RFC 6851); UIDSet sorts ranges and would misrepresent reversed mappings.
	if !okUIDs || !strictlyIncreasing(destUIDsRaw) {
		return nil
	}
	var destUIDs imap.UIDSet
	for _, u := range destUIDsRaw {
		destUIDs.AddNum(imap.UID(u))
	}

	return w.WriteCopyData(&imap.CopyData{
		UIDValidity: destValidity,
		SourceUIDs:  srcUIDs,
		DestUIDs:    destUIDs,
	})
}

func strictlyIncreasing(xs []uint32) bool {
	for i := 1; i < len(xs); i++ {
		if xs[i] <= xs[i-1] {
			return false
		}
	}
	return true
}

func (s *session) Expunge(_ *imapserver.ExpungeWriter, uids *imap.UIDSet) error {
	if s.selected == nil || s.view == nil {
		return &imap.Error{Type: imap.StatusResponseTypeNo, Text: "No mailbox selected"}
	}
	if s.readOnly {
		return errReadOnly
	}
	if err := s.account.DegradedErr(); err != nil {
		return err
	}

	selectTargets := func() []resolvedMsg {
		var matched []resolvedMsg
		s.selected.WithLock(func(_ uint32, msgs []bridge.FolderMsg, _ *bridge.MailboxView) {
			if len(msgs) == 0 {
				return
			}
			maxUID := maxUIDLocked(msgs, s.selected.UIDsSortedLocked())
			for i, m := range msgs {
				if !m.Deleted {
					continue
				}
				if uids != nil && !uidSetContains(*uids, m.UID, maxUID) {
					continue
				}
				srvSeq := uint32(i + 1)
				cliSeq := s.view.EncodeSeqNum(srvSeq)
				matched = append(matched, resolvedMsg{
					clientSeq: cliSeq,
					serverSeq: srvSeq,
					uid:       m.UID,
					meta:      m.Meta,
					deleted:   true,
				})
			}
		})
		return matched
	}

	toExpunge := selectTargets()
	if len(toExpunge) == 0 {
		return nil
	}
	if bridge.IsVirtualAllMailLabel(s.folder.LabelID) {
		return errAllMailOp
	}

	ctx := context.Background()
	if bridge.IsPermanentDeleteLabel(s.folder.LabelID) {
		// Drain pending Proton events completely (failing closed if More remains)
		// before selecting destructive targets so edited drafts and restored
		// messages are excluded.
		if err := s.account.PollEventsDrained(ctx); err != nil {
			return err
		}
		initialUIDs := make(map[string]imap.UID, len(toExpunge))
		for _, rm := range toExpunge {
			initialUIDs[rm.meta.ID] = rm.uid
		}
		rechecked := selectTargets()
		filtered := rechecked[:0]
		for _, rm := range rechecked {
			if origUID, ok := initialUIDs[rm.meta.ID]; ok && origUID == rm.uid {
				filtered = append(filtered, rm)
			}
		}
		toExpunge = filtered
		if len(toExpunge) == 0 {
			return nil
		}

		folders, err := s.account.Folders(ctx)
		if err != nil {
			return err
		}
		exclusiveLabels := make(map[string]bool, len(folders))
		for _, f := range folders {
			if f.Exclusive {
				exclusiveLabels[f.LabelID] = true
			}
		}

		const expungeChunkSize = 150
		for start := 0; start < len(toExpunge); start += expungeChunkSize {
			end := min(start+expungeChunkSize, len(toExpunge))
			chunk := toExpunge[start:end]
			chunkIDs := make([]string, len(chunk))
			for i, rm := range chunk {
				chunkIDs[i] = rm.meta.ID
			}
			freshMetas, err := s.account.Account().GetMessagesMetadata(ctx, chunkIDs)
			if err != nil {
				return err
			}
			freshByID := make(map[string]bridge.MessageMeta, len(freshMetas))
			for _, m := range freshMetas {
				freshByID[m.ID] = m
			}

			// Serialize post-metadata revalidation through DeleteMessages and UID/local
			// cleanup under eventMu so no concurrent poll can publish a replacement UID
			// mid-delete, and match strictly by exact (ID, UID, Deleted).
			if err := s.account.WithEventLock(func() error {
				stillDeleted := make(map[imap.UID]bridge.FolderMsg, len(chunk))
				s.selected.WithLock(func(_ uint32, msgs []bridge.FolderMsg, _ *bridge.MailboxView) {
					for _, m := range msgs {
						if m.Deleted {
							stillDeleted[m.UID] = m
						}
					}
				})

				var safeToDelete []string
				localExpungeByUID := make(map[imap.UID]string, len(chunk))
				forgetMatching := make(map[string]uint32, len(chunk))
				var evictCacheIDs []string

				for _, rm := range chunk {
					cur, ok := stillDeleted[rm.uid]
					if !ok || cur.Meta.ID != rm.meta.ID {
						// This UID was already replaced, removed, or unmarked \Deleted
						// while metadata I/O was in flight: never touch its replacement.
						continue
					}
					id := rm.meta.ID
					fm, exists := freshByID[id]
					if !exists {
						localExpungeByUID[rm.uid] = id
						forgetMatching[id] = uint32(rm.uid)
						evictCacheIDs = append(evictCacheIDs, id)
						continue
					}
					if canPermanentlyDelete(s.folder.LabelID, rm.meta, fm, exclusiveLabels) {
						safeToDelete = append(safeToDelete, id)
						localExpungeByUID[rm.uid] = id
						forgetMatching[id] = uint32(rm.uid)
						evictCacheIDs = append(evictCacheIDs, id)
						continue
					}
					if !fm.HasLabel(s.folder.LabelID) {
						localExpungeByUID[rm.uid] = id
						forgetMatching[id] = uint32(rm.uid)
					}
				}
				if len(safeToDelete) > 0 {
					if err := s.account.Account().DeleteMessages(ctx, safeToDelete); err != nil {
						return err
					}
				}
				if len(forgetMatching) > 0 {
					if err := s.account.UIDs().ForgetMatching(s.folder.LabelID, forgetMatching); err != nil {
						return err
					}
				}
				for _, id := range evictCacheIDs {
					s.account.BodyCache().Delete(id)
				}
				if len(localExpungeByUID) > 0 {
					_ = s.selected.WithLockMut(func(_ uint32, msgs *[]bridge.FolderMsg, view *bridge.MailboxView) error {
						for i := len(*msgs) - 1; i >= 0; i-- {
							m := (*msgs)[i]
							if wantID, ok := localExpungeByUID[m.UID]; !ok || wantID != m.Meta.ID {
								continue
							}
							srvSeq := uint32(i + 1)
							*msgs = append((*msgs)[:i], (*msgs)[i+1:]...)
							if view != nil {
								view.QueueExpunge(srvSeq)
							}
						}
						return nil
					})
				}
				return nil
			}); err != nil {
				return err
			}
		}
		return nil
	}

	ids := make([]string, len(toExpunge))
	localExpungeSet := make(map[string]bool, len(toExpunge))
	for i, rm := range toExpunge {
		ids[i] = rm.meta.ID
		localExpungeSet[rm.meta.ID] = true
	}

	if !s.folder.Exclusive {
		if err := s.account.Account().UnlabelMessages(ctx, s.folder.LabelID, ids); err != nil {
			return err
		}
	} else {
		if err := s.account.Account().LabelMessages(ctx, bridge.LabelTrash, ids); err != nil {
			return err
		}
	}

	if err := s.account.UIDs().Forget(s.folder.LabelID, ids...); err != nil {
		return err
	}

	// Queue expunges ONCE on MailboxView; go-imap/v2 delivers them to the issuer via
	// post-command Poll(w, true) (and omits Poll on CLOSE so CLOSE remains silent).
	_ = s.selected.WithLockMut(func(_ uint32, msgs *[]bridge.FolderMsg, view *bridge.MailboxView) error {
		for i := len(*msgs) - 1; i >= 0; i-- {
			if !localExpungeSet[(*msgs)[i].Meta.ID] {
				continue
			}
			srvSeq := uint32(i + 1)
			*msgs = append((*msgs)[:i], (*msgs)[i+1:]...)
			if view != nil {
				view.QueueExpunge(srvSeq)
			}
		}
		return nil
	})
	return nil
}

func canPermanentlyDelete(folderLabelID string, snapshotMeta, freshMeta bridge.MessageMeta, exclusiveLabels map[string]bool) bool {
	if !freshMeta.HasLabel(folderLabelID) {
		return false
	}
	for _, l := range freshMeta.LabelIDs {
		if l != folderLabelID && exclusiveLabels[l] {
			return false
		}
	}
	if folderLabelID == bridge.LabelDrafts {
		if !freshMeta.Draft {
			return false
		}
		// Fail closed if the draft changed since the client marked this UID deleted.
		if !snapshotMeta.Time.Equal(freshMeta.Time) ||
			snapshotMeta.Size != freshMeta.Size ||
			snapshotMeta.Subject != freshMeta.Subject ||
			snapshotMeta.NumAttachments != freshMeta.NumAttachments {
			return false
		}
	}
	return true
}

func (s *session) Append(mailbox string, r imap.LiteralReader, options *imap.AppendOptions) (*imap.AppendData, error) {
	if s.account == nil {
		return nil, imapserver.ErrAuthFailed
	}
	if s.opts.ReadOnly {
		_, _ = io.Copy(io.Discard, r)
		return nil, errReadOnly
	}
	if r.Size() > s.opts.MaxAppendSize {
		_, _ = io.Copy(io.Discard, r)
		return nil, &imap.Error{
			Type: imap.StatusResponseTypeNo,
			Code: imap.ResponseCodeTooBig,
			Text: fmt.Sprintf("message exceeds %d byte append limit", s.opts.MaxAppendSize),
		}
	}

	raw, err := io.ReadAll(io.LimitReader(r, s.opts.MaxAppendSize+1))
	if err != nil {
		return nil, err
	}
	if int64(len(raw)) > s.opts.MaxAppendSize {
		return nil, &imap.Error{
			Type: imap.StatusResponseTypeNo,
			Code: imap.ResponseCodeTooBig,
			Text: fmt.Sprintf("message exceeds %d byte append limit", s.opts.MaxAppendSize),
		}
	}

	ctx := context.Background()
	destFolder, ok, err := s.account.FindFolder(ctx, mailbox)
	if err != nil {
		return nil, err
	}
	if !ok {
		return nil, errNoSuchMailbox
	}
	if bridge.IsVirtualAllMailLabel(destFolder.LabelID) {
		return nil, errAllMailOp
	}

	if destFolder.LabelID == bridge.LabelSent {
		msgIDHeader, rcpts := extractMsgIDAndRecipients(raw)
		attDigests := bridge.ExtractAttachmentDigests(raw)
		contentHash := bridge.SentContentHash(raw)
		if sentID, matched := s.account.SentLog().Match(msgIDHeader, rcpts, attDigests, contentHash); matched {
			_ = s.account.PollEventsOnce(ctx)
			if u, ok := s.account.UIDs().Lookup(destFolder.LabelID, sentID); ok {
				val, valErr := s.account.UIDs().UIDValidity(destFolder.LabelID)
				if valErr == nil {
					return &imap.AppendData{UIDValidity: val, UID: imap.UID(u)}, nil
				}
			}
			return nil, nil
		}
	}

	unread := true
	if options != nil && slices.Contains(options.Flags, imap.FlagSeen) {
		unread = false
	}

	addrs, err := s.account.Account().Addresses(ctx)
	if err != nil {
		return nil, err
	}
	addrID := ""
	if len(addrs) > 0 {
		addrID = addrs[0].ID
	}

	msgID, err := s.account.Account().ImportMessage(ctx, addrID, destFolder.LabelID, unread, raw)
	if err != nil {
		return nil, err
	}
	// Reconcile events first so UID assignment happens in destination publication order.
	_ = s.account.PollEventsOnce(ctx)
	uids, val, okUIDs, err := s.account.ResolveOrReserveDestUIDs(destFolder.LabelID, []string{msgID})
	if err != nil {
		return nil, err
	}
	if !okUIDs {
		return nil, nil
	}
	return &imap.AppendData{
		UIDValidity: val,
		UID:         imap.UID(uids[0]),
	}, nil
}

func extractMsgIDAndRecipients(raw []byte) (string, []string) {
	msg, err := mail.ReadMessage(bytes.NewReader(raw))
	if err != nil {
		return "", nil
	}
	msgID := strings.TrimSpace(msg.Header.Get("Message-ID"))
	var rcpts []string
	for _, hdr := range []string{"To", "Cc", "Bcc"} {
		if list, err := msg.Header.AddressList(hdr); err == nil {
			for _, a := range list {
				if a.Address != "" {
					rcpts = append(rcpts, a.Address)
				}
			}
		}
	}
	return msgID, rcpts
}

func extractEnvelopeOrFallback(raw []byte, meta bridge.MessageMeta) *imap.Envelope {
	h, err := textproto.ReadHeader(newBufioReader(raw))
	if err != nil {
		return envelopeFromMeta(meta)
	}
	env := imapserver.ExtractEnvelope(h)
	if env == nil {
		return envelopeFromMeta(meta)
	}
	return env
}

func envelopeFromMeta(m bridge.MessageMeta) *imap.Envelope {
	env := &imap.Envelope{
		Date:      m.Time,
		Subject:   m.Subject,
		MessageID: m.ExternalID,
	}
	if m.Sender != nil {
		env.From = []imap.Address{toIMAPAddr(*m.Sender)}
		env.Sender = env.From
	}
	for _, a := range m.ToList {
		env.To = append(env.To, toIMAPAddr(a))
	}
	for _, a := range m.CCList {
		env.Cc = append(env.Cc, toIMAPAddr(a))
	}
	for _, a := range m.BCCList {
		env.Bcc = append(env.Bcc, toIMAPAddr(a))
	}
	for _, a := range m.ReplyTos {
		env.ReplyTo = append(env.ReplyTo, toIMAPAddr(a))
	}
	return env
}

func toIMAPAddr(a bridge.MessageAddress) imap.Address {
	local, host, _ := strings.Cut(a.Address, "@")
	return imap.Address{
		Name:    a.Name,
		Mailbox: local,
		Host:    host,
	}
}
