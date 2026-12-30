package proton

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/mail"
	"os"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/ProtonMail/gluon/rfc822"
	goproton "github.com/ProtonMail/go-proton-api"

	"github.com/UnderLotus/Neutron-bridge/internal/bridge"
	"github.com/UnderLotus/Neutron-bridge/internal/store"
)

type Backend struct {
	store *store.Store
	opts  Options

	mu     sync.Mutex
	guards map[string]*sessionGuard
}

func NewBackend(s *store.Store, opts Options) *Backend {
	return &Backend{
		store:  s,
		opts:   opts,
		guards: make(map[string]*sessionGuard),
	}
}

func (b *Backend) guardFor(username string) *sessionGuard {
	key := strings.ToLower(strings.TrimSpace(username))
	b.mu.Lock()
	defer b.mu.Unlock()
	if g, ok := b.guards[key]; ok {
		return g
	}
	var debugOut io.Writer
	if b.opts.Debug {
		debugOut = b.opts.DebugLog
		if debugOut == nil {
			debugOut = os.Stderr
		}
	}
	g := &sessionGuard{
		transport: NewSafeTransport(TransportConfig{
			Base:      b.opts.BaseTransport,
			RateLimit: b.opts.RateLimit,
			RateBurst: b.opts.RateBurst,
			DebugLog:  debugOut,
		}),
	}
	b.guards[key] = g
	return g
}

func (b *Backend) ListUsernames() ([]string, error) {
	return b.store.ListUsernames()
}

func (b *Backend) OpenAccount(ctx context.Context, username, password string) (bridge.Account, error) {
	saved, err := b.store.ListUsernames()
	if err != nil {
		return nil, err
	}
	target := strings.TrimSpace(username)
	matched := false
	for _, u := range saved {
		if strings.EqualFold(u, target) {
			target = u
			matched = true
			break
		}
	}
	if !matched {
		return nil, bridge.ErrUnauthorized
	}

	guard := b.guardFor(target)
	sess, err := openSessionWithGuard(ctx, b.opts, b.store, target, password, guard)
	if err != nil {
		if errors.Is(err, store.ErrBadPassword) || errors.Is(err, store.ErrNotFound) {
			return nil, bridge.ErrUnauthorized
		}
		return nil, err
	}
	key, err := store.ParseBridgePassword(password)
	if err != nil {
		_ = sess.Close()
		return nil, bridge.ErrUnauthorized
	}
	digest := store.KeyDigest(key)
	store.ZeroBytes(key[:])

	return &AccountAdapter{
		sess:      sess,
		keyDigest: digest,
	}, nil
}

type AccountAdapter struct {
	sess      *Session
	keyDigest [sha256.Size]byte
}

func (a *AccountAdapter) Username() string  { return a.sess.username }
func (a *AccountAdapter) AccountID() string { return a.sess.User().ID }
func (a *AccountAdapter) VerifyPassword(password string) bool {
	return store.VerifyKeyDigest(password, a.keyDigest)
}
func (a *AccountAdapter) DegradedErr() error { return a.sess.DegradedErr() }
func (a *AccountAdapter) Close() error       { return a.sess.Close() }

func (a *AccountAdapter) Addresses(_ context.Context) ([]bridge.Address, error) {
	if err := a.sess.DegradedErr(); err != nil {
		return nil, err
	}
	in := a.sess.Addresses()
	out := make([]bridge.Address, 0, len(in))
	for _, addr := range in {
		out = append(out, bridge.Address{
			ID:          addr.ID,
			Email:       addr.Email,
			DisplayName: addr.DisplayName,
			CanSend:     bool(addr.Send),
			CanReceive:  bool(addr.Receive),
			Active:      addr.Status == goproton.AddressStatusEnabled,
		})
	}
	return out, nil
}

func (a *AccountAdapter) Folders(ctx context.Context) ([]bridge.Folder, error) {
	folders := bridge.SystemFolders()
	labels, err := a.sess.GetLabels(ctx, goproton.LabelTypeFolder, goproton.LabelTypeLabel)
	if err != nil {
		return nil, err
	}
	for _, l := range labels {
		name := strings.Join(l.Path, "/")
		if name == "" {
			name = l.Name
		}
		if l.Type == goproton.LabelTypeLabel {
			name = "Labels/" + name
		}
		folders = append(folders, bridge.Folder{
			Name:      name,
			LabelID:   l.ID,
			Exclusive: l.Type == goproton.LabelTypeFolder,
		})
	}
	return folders, nil
}

func (a *AccountAdapter) ListMetadataPage(ctx context.Context, labelID string, page, pageSize int) (int, []bridge.MessageMeta, error) {
	metas, err := a.sess.GetMessageMetadataPage(ctx, page, pageSize, goproton.MessageFilter{
		LabelID: labelID,
		Desc:    true,
	})
	if err != nil {
		return 0, nil, err
	}
	out := make([]bridge.MessageMeta, 0, len(metas))
	for _, m := range metas {
		out = append(out, convertMetadata(m))
	}
	// Total is unknown per-page in go-proton-api (CountMessages is global); returning -1
	// signals ReloadFolder to stop cleanly when len(metas) == 0.
	return -1, out, nil
}

func (a *AccountAdapter) GetMessagesMetadata(ctx context.Context, msgIDs []string) ([]bridge.MessageMeta, error) {
	if len(msgIDs) == 0 {
		return nil, nil
	}
	const chunkSize = 150
	out := make([]bridge.MessageMeta, 0, len(msgIDs))
	for start := 0; start < len(msgIDs); start += chunkSize {
		end := min(start+chunkSize, len(msgIDs))
		chunk := msgIDs[start:end]
		metas, err := a.sess.GetMessageMetadataPage(ctx, 0, len(chunk), goproton.MessageFilter{ID: chunk})
		if err != nil {
			return nil, err
		}
		for _, m := range metas {
			out = append(out, convertMetadata(m))
		}
	}
	return out, nil
}

func (a *AccountAdapter) FetchMessage(ctx context.Context, msgID string) (*bridge.MessageContent, error) {
	return a.sess.FetchMessage(ctx, msgID)
}

func (a *AccountAdapter) FetchAttachment(ctx context.Context, msgID, addrID string, att bridge.AttachmentInfo) ([]byte, error) {
	return a.sess.FetchAttachment(ctx, msgID, addrID, att)
}

func (a *AccountAdapter) SetRead(ctx context.Context, msgIDs []string, read bool) error {
	if len(msgIDs) == 0 {
		return nil
	}
	opCtx, release, err := a.sess.beginOp(ctx)
	if err != nil {
		return err
	}
	defer release()

	if read {
		err = a.sess.client.MarkMessagesRead(opCtx, msgIDs...)
	} else {
		err = a.sess.client.MarkMessagesUnread(opCtx, msgIDs...)
	}
	return a.sess.checkResult(err, "SetRead")
}

func (a *AccountAdapter) LabelMessages(ctx context.Context, labelID string, msgIDs []string) error {
	if len(msgIDs) == 0 {
		return nil
	}
	opCtx, release, err := a.sess.beginOp(ctx)
	if err != nil {
		return err
	}
	defer release()
	return a.sess.checkResult(a.sess.client.LabelMessages(opCtx, msgIDs, labelID), "LabelMessages")
}

func (a *AccountAdapter) UnlabelMessages(ctx context.Context, labelID string, msgIDs []string) error {
	if len(msgIDs) == 0 {
		return nil
	}
	opCtx, release, err := a.sess.beginOp(ctx)
	if err != nil {
		return err
	}
	defer release()
	return a.sess.checkResult(a.sess.client.UnlabelMessages(opCtx, msgIDs, labelID), "UnlabelMessages")
}

func (a *AccountAdapter) DeleteMessages(ctx context.Context, msgIDs []string) error {
	if len(msgIDs) == 0 {
		return nil
	}
	opCtx, release, err := a.sess.beginOp(ctx)
	if err != nil {
		return err
	}
	defer release()
	return a.sess.checkResult(a.sess.client.DeleteMessage(opCtx, msgIDs...), "DeleteMessage")
}

func (a *AccountAdapter) ImportMessage(ctx context.Context, addrID, labelID string, unread bool, raw []byte) (string, error) {
	if labelID == bridge.LabelDrafts {
		return a.importDraft(ctx, raw)
	}

	opCtx, release, err := a.sess.beginOp(ctx)
	if err != nil {
		return "", err
	}
	defer release()

	if addrID == "" && len(a.sess.Addresses()) > 0 {
		addrID = a.sess.Addresses()[0].ID
	}
	kr, ok := a.sess.KeyRingForAddress(addrID)
	if !ok {
		return "", fmt.Errorf("no unlocked keyring for address %q", addrID)
	}

	flags := a.importFlagsForMessage(labelID, raw)
	req := goproton.ImportReq{
		Metadata: goproton.ImportMetadata{
			AddressID: addrID,
			LabelIDs:  []string{labelID},
			Unread:    goproton.Bool(unread),
			Flags:     flags,
		},
		Message: raw,
	}
	stream, err := a.sess.client.ImportMessages(opCtx, kr, 1, 1, req)
	if err := a.sess.checkResult(err, "ImportMessages"); err != nil {
		return "", err
	}
	res, err := stream.Next(opCtx)
	if err := a.sess.checkResult(err, "ImportMessages.Next"); err != nil {
		return "", err
	}
	return res.MessageID, nil
}

func (a *AccountAdapter) importDraft(ctx context.Context, raw []byte) (string, error) {
	addrs, err := a.Addresses(ctx)
	if err != nil {
		return "", err
	}
	parsed, err := bridge.ParseDraftMIME(raw, addrs)
	if err != nil {
		return "", err
	}

	opCtx, release, err := a.sess.beginOp(ctx)
	if err != nil {
		return "", err
	}
	defer release()

	kr, ok := a.sess.ExactKeyRingForAddress(parsed.SenderAddr.ID)
	if !ok {
		return "", fmt.Errorf("no unlocked keyring for draft address %q (%s)", parsed.SenderAddr.Email, parsed.SenderAddr.ID)
	}

	mimeType := rfc822.TextPlain
	if parsed.BodyMIMEType == string(rfc822.TextHTML) {
		mimeType = rfc822.TextHTML
	}
	draftReq := goproton.CreateDraftReq{
		Message: goproton.DraftTemplate{
			Subject:    parsed.Subject,
			Sender:     parsed.From,
			ToList:     parsed.ToList,
			CCList:     parsed.CCList,
			BCCList:    parsed.BCCList,
			Body:       parsed.Body,
			MIMEType:   mimeType,
			ExternalID: strings.Trim(parsed.MessageID, "<>"),
		},
	}
	if inReplyTo := strings.Trim(parsed.InReplyTo, "<>"); inReplyTo != "" {
		parents, pErr := a.sess.getMessageMetadataPageLocked(opCtx, 0, 1, goproton.MessageFilter{ExternalID: inReplyTo})
		if degErr := a.sess.DegradedErr(); degErr != nil {
			return "", degErr
		}
		if pErr == nil && len(parents) > 0 {
			draftReq.ParentID = parents[0].ID
			draftReq.Action = goproton.ReplyAction
		}
	}

	draft, err := a.sess.client.CreateDraft(opCtx, kr, draftReq)
	if err := a.sess.checkResult(err, "CreateDraft"); err != nil {
		return "", err
	}
	for _, att := range parsed.Attachments {
		disp := goproton.AttachmentDisposition
		if att.Inline {
			disp = goproton.InlineDisposition
		}
		_, err := a.sess.client.UploadAttachment(opCtx, kr, goproton.CreateAttachmentReq{
			MessageID:   draft.ID,
			Filename:    att.Filename,
			MIMEType:    rfc822.MIMEType(att.MIMEType),
			Disposition: disp,
			ContentID:   att.ContentID,
			Body:        att.Data,
		})
		if err := a.sess.checkResult(err, "UploadAttachment"); err != nil {
			_ = a.sess.client.DeleteMessage(opCtx, draft.ID)
			return "", err
		}
	}
	return draft.ID, nil
}

func (a *AccountAdapter) importFlagsForMessage(labelID string, raw []byte) goproton.MessageFlag {
	switch labelID {
	case bridge.LabelSent:
		return goproton.MessageFlagSent
	case bridge.LabelInbox:
		return goproton.MessageFlagReceived
	default:
		if a.isOwnSenderHeader(raw) {
			return goproton.MessageFlagSent
		}
		return goproton.MessageFlagReceived
	}
}

func (a *AccountAdapter) isOwnSenderHeader(raw []byte) bool {
	msg, err := mail.ReadMessage(bytes.NewReader(raw))
	if err != nil {
		return false
	}
	fromList, err := msg.Header.AddressList("From")
	if err != nil || len(fromList) == 0 {
		return false
	}
	fromEmail := strings.TrimSpace(fromList[0].Address)
	for _, addr := range a.sess.Addresses() {
		if strings.EqualFold(strings.TrimSpace(addr.Email), fromEmail) {
			return true
		}
	}
	return false
}

func (a *AccountAdapter) LatestEventID(ctx context.Context) (string, error) {
	opCtx, release, err := a.sess.beginOp(ctx)
	if err != nil {
		return "", err
	}
	defer release()
	id, err := a.sess.client.GetLatestEventID(opCtx)
	if err := a.sess.checkResult(err, "GetLatestEventID"); err != nil {
		return "", err
	}
	return id, nil
}

func (a *AccountAdapter) EventsSince(ctx context.Context, eventID string) (bridge.EventBatch, error) {
	opCtx, release, err := a.sess.beginOp(ctx)
	if err != nil {
		return bridge.EventBatch{}, err
	}
	defer release()

	evts, more, err := a.sess.client.GetEvent(opCtx, eventID)
	if err := a.sess.checkResult(err, "GetEvent"); err != nil {
		return bridge.EventBatch{}, err
	}

	batch := bridge.EventBatch{
		NextEventID: eventID,
		More:        more,
	}

	// Track the last event per message ID so superseded partial updates are not refetched,
	// while preserving ContentChanged if an earlier EventUpdate is followed by EventUpdateFlags.
	type rawMsgEv struct {
		id     string
		action bridge.EventAction
		meta   *bridge.MessageMeta
	}
	var rawEvents []rawMsgEv
	lastIdx := make(map[string]int)
	contentChangedByID := make(map[string]bool)
	for _, e := range evts {
		if e.EventID != "" {
			batch.NextEventID = e.EventID
		}
		if e.Refresh&goproton.RefreshMail != 0 {
			batch.RefreshMail = true
		}
		for _, m := range e.Messages {
			var r rawMsgEv
			r.id = m.ID
			switch m.Action {
			case goproton.EventDelete:
				r.action = bridge.EventDelete
				contentChangedByID[m.ID] = false
			case goproton.EventCreate:
				r.action = bridge.EventCreate
				meta := convertMetadata(m.Message)
				r.meta = &meta
				contentChangedByID[m.ID] = false
			case goproton.EventUpdate:
				r.action = bridge.EventUpdate
				contentChangedByID[m.ID] = true
				meta := convertMetadata(m.Message)
				if meta.ID != "" && len(meta.LabelIDs) > 0 {
					r.meta = &meta
				}
			default:
				r.action = bridge.EventUpdate
				meta := convertMetadata(m.Message)
				if meta.ID != "" && len(meta.LabelIDs) > 0 {
					r.meta = &meta
				}
			}
			lastIdx[m.ID] = len(rawEvents)
			rawEvents = append(rawEvents, r)
		}
	}

	if batch.RefreshMail {
		return batch, nil
	}

	fetched := make(map[string]*bridge.MessageMeta)
	deleted := make(map[string]bool)
	refetches := 0
	for idx, r := range rawEvents {
		if lastIdx[r.id] != idx {
			continue
		}
		ev := bridge.MessageEvent{
			ID:             r.id,
			Action:         r.action,
			Meta:           r.meta,
			ContentChanged: r.action == bridge.EventUpdate && contentChangedByID[r.id],
		}
		if ev.Action == bridge.EventUpdate && ev.Meta == nil {
			if deleted[r.id] {
				ev.Action = bridge.EventDelete
			} else if cached, ok := fetched[r.id]; ok {
				ev.Meta = cached
			} else {
				refetches++
				full, getErr := a.sess.client.GetMessage(opCtx, r.id)
				if isMessageNotFound(getErr) {
					deleted[r.id] = true
					ev.Action = bridge.EventDelete
				} else if err := a.sess.checkResult(getErr, "EventsSince GetMessage"); err != nil {
					return bridge.EventBatch{}, err
				} else {
					fm := convertMetadata(full.MessageMetadata)
					fetched[r.id] = &fm
					ev.Meta = &fm
				}
			}
		}
		batch.Messages = append(batch.Messages, ev)
	}
	a.sess.transport.debugf("events batch: next=%s more=%v refresh=%v msgs=%d refetches=%d",
		batch.NextEventID, batch.More, batch.RefreshMail, len(batch.Messages), refetches)
	return batch, nil
}

func isMessageNotFound(err error) bool {
	if err == nil {
		return false
	}
	var apiErr *goproton.APIError
	if errors.As(err, &apiErr) {
		if apiErr.Status == http.StatusNotFound || apiErr.Code == 2501 {
			return true
		}
		if apiErr.Status == http.StatusUnprocessableEntity && strings.Contains(strings.ToLower(apiErr.Message), "does not exist") {
			return true
		}
	}
	return false
}

func convertMetadata(m goproton.MessageMetadata) bridge.MessageMeta {
	out := bridge.MessageMeta{
		ID:             m.ID,
		AddressID:      m.AddressID,
		ExternalID:     m.ExternalID,
		Subject:        m.Subject,
		Time:           time.Unix(m.Time, 0).UTC(),
		Size:           int64(m.Size),
		Unread:         bool(m.Unread),
		Answered:       bool(m.IsReplied) || bool(m.IsRepliedAll),
		Draft:          m.IsDraft(),
		Starred:        m.Starred(),
		LabelIDs:       slices.Clone(m.LabelIDs),
		NumAttachments: m.NumAttachments,
	}
	if m.Sender != nil {
		out.Sender = &bridge.MessageAddress{Name: m.Sender.Name, Address: m.Sender.Address}
	}
	for _, a := range m.ToList {
		if a != nil {
			out.ToList = append(out.ToList, bridge.MessageAddress{Name: a.Name, Address: a.Address})
		}
	}
	for _, a := range m.CCList {
		if a != nil {
			out.CCList = append(out.CCList, bridge.MessageAddress{Name: a.Name, Address: a.Address})
		}
	}
	for _, a := range m.BCCList {
		if a != nil {
			out.BCCList = append(out.BCCList, bridge.MessageAddress{Name: a.Name, Address: a.Address})
		}
	}
	for _, a := range m.ReplyTos {
		if a != nil {
			out.ReplyTos = append(out.ReplyTos, bridge.MessageAddress{Name: a.Name, Address: a.Address})
		}
	}
	return out
}
