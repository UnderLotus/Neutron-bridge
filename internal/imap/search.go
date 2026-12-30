package imap

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"
	"time"

	"github.com/emersion/go-imap/v2"
	"github.com/emersion/go-imap/v2/imapserver"
	gomessage "github.com/emersion/go-message"
	gomail "github.com/emersion/go-message/mail"
	"github.com/emersion/go-message/textproto"

	"github.com/UnderLotus/Neutron-bridge/internal/bridge"
)

func newBufioReader(b []byte) *bufio.Reader {
	return bufio.NewReader(bytes.NewReader(b))
}

func (s *session) Search(kind imapserver.NumKind, criteria *imap.SearchCriteria, _ *imap.SearchOptions) (*imap.SearchData, error) {
	if s.selected == nil || s.view == nil {
		return nil, &imap.Error{Type: imap.StatusResponseTypeNo, Text: "No mailbox selected"}
	}
	if err := s.account.DegradedErr(); err != nil {
		return nil, err
	}

	var snapshot []resolvedMsg
	var clientCount uint32
	s.selected.WithLock(func(_ uint32, msgs []bridge.FolderMsg, _ *bridge.MailboxView) {
		clientCount = s.view.ClientCount()
		for i, m := range msgs {
			srvSeq := uint32(i + 1)
			cliSeq := s.view.EncodeSeqNum(srvSeq)
			if cliSeq == 0 {
				continue
			}
			snapshot = append(snapshot, resolvedMsg{
				clientSeq: cliSeq,
				serverSeq: srvSeq,
				uid:       m.UID,
				meta:      m.Meta,
				deleted:   m.Deleted,
			})
		}
	})

	needsBody := criteriaNeedsBody(criteria)
	if needsBody && len(snapshot) > s.opts.MaxBodySearch {
		return nil, &imap.Error{
			Type: imap.StatusResponseTypeNo,
			Code: imap.ResponseCodeLimit,
			Text: fmt.Sprintf("BODY/TEXT search over %d messages exceeds limit of %d", len(snapshot), s.opts.MaxBodySearch),
		}
	}

	var maxUID imap.UID
	for _, rm := range snapshot {
		if rm.uid > maxUID {
			maxUID = rm.uid
		}
	}

	ctx := context.Background()
	var seqSet imap.SeqSet
	var uidSet imap.UIDSet

	for _, rm := range snapshot {
		ok, err := s.matchCriteria(ctx, rm, criteria, clientCount, maxUID)
		if err != nil {
			return nil, err
		}
		if !ok {
			continue
		}
		if kind == imapserver.NumKindUID {
			uidSet.AddNum(rm.uid)
		} else {
			seqSet.AddNum(rm.clientSeq)
		}
	}

	data := &imap.SearchData{}
	if kind == imapserver.NumKindUID {
		data.All = uidSet
	} else {
		data.All = seqSet
	}
	return data, nil
}

func criteriaNeedsBody(c *imap.SearchCriteria) bool {
	if c == nil {
		return false
	}
	if len(c.Body) > 0 || len(c.Text) > 0 {
		return true
	}
	for _, h := range c.Header {
		switch strings.ToLower(h.Key) {
		case "from", "to", "cc", "bcc", "subject", "message-id":
		default:
			return true
		}
	}
	for _, sub := range c.Not {
		if criteriaNeedsBody(&sub) {
			return true
		}
	}
	for _, pair := range c.Or {
		if criteriaNeedsBody(&pair[0]) || criteriaNeedsBody(&pair[1]) {
			return true
		}
	}
	return false
}

func (s *session) matchCriteria(ctx context.Context, rm resolvedMsg, c *imap.SearchCriteria, clientCount uint32, maxUID imap.UID) (bool, error) {
	if c == nil {
		return true, nil
	}
	for _, set := range c.SeqNum {
		if !seqSetContains(set, rm.clientSeq, clientCount) {
			return false, nil
		}
	}
	for _, set := range c.UID {
		if !uidSetContains(set, rm.uid, maxUID) {
			return false, nil
		}
	}

	flags := rm.meta.Flags(rm.deleted)
	for _, f := range c.Flag {
		if !slices.Contains(flags, f) {
			return false, nil
		}
	}
	for _, f := range c.NotFlag {
		if slices.Contains(flags, f) {
			return false, nil
		}
	}

	day := truncateDate(rm.meta.Time)
	if !c.Since.IsZero() && day.Before(truncateDate(c.Since)) {
		return false, nil
	}
	if !c.Before.IsZero() && !day.Before(truncateDate(c.Before)) {
		return false, nil
	}
	if !c.SentSince.IsZero() && day.Before(truncateDate(c.SentSince)) {
		return false, nil
	}
	if !c.SentBefore.IsZero() && !day.Before(truncateDate(c.SentBefore)) {
		return false, nil
	}

	size := rm.meta.Size
	if sz, ok := s.account.BodyCache().SizeOf(rm.meta.ID); ok {
		size = sz
	}
	if c.Larger > 0 && size <= c.Larger {
		return false, nil
	}
	if c.Smaller > 0 && size >= c.Smaller {
		return false, nil
	}

	var mc *bridge.MessageContent
	var decodedBody string
	var decodedReady bool
	loadContent := func() (*bridge.MessageContent, error) {
		if mc != nil {
			return mc, nil
		}
		var err error
		mc, err = s.account.FetchMessage(ctx, rm.meta.ID)
		return mc, err
	}
	loadHeaderBytes := func() ([]byte, error) {
		c, err := loadContent()
		if err != nil {
			return nil, err
		}
		if c.FullRFC822 != nil {
			return c.FullRFC822, nil
		}
		return c.HeaderBytes, nil
	}
	loadDecodedBody := func() (string, error) {
		if decodedReady {
			return decodedBody, nil
		}
		c, err := loadContent()
		if err != nil {
			return "", err
		}
		decodedBody = strings.ToLower(extractDecodedTextFromContent(c))
		decodedReady = true
		return decodedBody, nil
	}

	for _, h := range c.Header {
		val := strings.ToLower(h.Value)
		switch strings.ToLower(h.Key) {
		case "subject":
			if !strings.Contains(strings.ToLower(rm.meta.Subject), val) {
				return false, nil
			}
		case "from":
			if rm.meta.Sender == nil || (!strings.Contains(strings.ToLower(rm.meta.Sender.Address), val) &&
				!strings.Contains(strings.ToLower(rm.meta.Sender.Name), val)) {
				return false, nil
			}
		case "to":
			if !addrsContain(rm.meta.ToList, val) {
				return false, nil
			}
		case "cc":
			if !addrsContain(rm.meta.CCList, val) {
				return false, nil
			}
		case "bcc":
			if !addrsContain(rm.meta.BCCList, val) {
				return false, nil
			}
		case "message-id":
			if !strings.Contains(strings.ToLower(rm.meta.ExternalID), val) {
				return false, nil
			}
		default:
			b, err := loadHeaderBytes()
			if err != nil {
				return false, err
			}
			hdr, err := textproto.ReadHeader(newBufioReader(b))
			if err != nil {
				return false, nil
			}
			found := false
			for f := hdr.FieldsByKey(h.Key); f.Next(); {
				if val == "" || strings.Contains(strings.ToLower(f.Value()), val) {
					found = true
					break
				}
			}
			if !found {
				return false, nil
			}
		}
	}

	for _, needle := range c.Body {
		bodyText, err := loadDecodedBody()
		if err != nil {
			return false, err
		}
		if !strings.Contains(bodyText, strings.ToLower(needle)) {
			return false, nil
		}
	}
	for _, needle := range c.Text {
		b, err := loadHeaderBytes()
		if err != nil {
			return false, err
		}
		bodyText, err := loadDecodedBody()
		if err != nil {
			return false, err
		}
		low := strings.ToLower(needle)
		hdrPart := topHeaderText(b)
		if !strings.Contains(strings.ToLower(hdrPart), low) && !strings.Contains(bodyText, low) {
			return false, nil
		}
	}

	for _, sub := range c.Not {
		ok, err := s.matchCriteria(ctx, rm, &sub, clientCount, maxUID)
		if err != nil {
			return false, err
		}
		if ok {
			return false, nil
		}
	}
	for _, pair := range c.Or {
		ok0, err := s.matchCriteria(ctx, rm, &pair[0], clientCount, maxUID)
		if err != nil {
			return false, err
		}
		if ok0 {
			continue
		}
		ok1, err := s.matchCriteria(ctx, rm, &pair[1], clientCount, maxUID)
		if err != nil {
			return false, err
		}
		if !ok1 {
			return false, nil
		}
	}
	return true, nil
}

func topHeaderText(raw []byte) string {
	if idx := bytes.Index(raw, []byte("\r\n\r\n")); idx >= 0 {
		return string(raw[:idx])
	}
	if idx := bytes.Index(raw, []byte("\n\n")); idx >= 0 {
		return string(raw[:idx])
	}
	return string(raw)
}

func extractDecodedTextFromContent(mc *bridge.MessageContent) string {
	if mc == nil {
		return ""
	}
	if mc.FullRFC822 != nil {
		return extractDecodedBodyText(mc.FullRFC822)
	}
	ent, err := gomessage.Read(io.MultiReader(
		bytes.NewReader(mc.TextHeaderBytes),
		bytes.NewReader(mc.TextEncodedBody),
	))
	if err != nil {
		return string(mc.TextEncodedBody)
	}
	b, _ := io.ReadAll(io.LimitReader(ent.Body, 4<<20))
	return string(b)
}

func extractDecodedBodyText(raw []byte) string {
	mr, err := gomail.CreateReader(bytes.NewReader(raw))
	if err != nil {
		if idx := bytes.Index(raw, []byte("\r\n\r\n")); idx >= 0 {
			return string(raw[idx+4:])
		}
		return ""
	}
	var sb strings.Builder
	for {
		p, err := mr.NextPart()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			break
		}
		if _, ok := p.Header.(*gomail.InlineHeader); ok {
			b, _ := io.ReadAll(io.LimitReader(p.Body, 4<<20))
			sb.Write(b)
			sb.WriteByte('\n')
		}
	}
	return sb.String()
}

func seqSetContains(set imap.SeqSet, seq, maxSeq uint32) bool {
	if maxSeq == 0 {
		return false
	}
	for _, r := range set {
		start, stop := r.Start, r.Stop
		if start == 0 {
			start = maxSeq
		}
		if stop == 0 {
			stop = maxSeq
		}
		if start > stop {
			start, stop = stop, start
		}
		if seq >= start && seq <= stop {
			return true
		}
	}
	return false
}

func truncateDate(t time.Time) time.Time {
	u := t.UTC()
	return time.Date(u.Year(), u.Month(), u.Day(), 0, 0, 0, 0, time.UTC)
}

func addrsContain(list []bridge.MessageAddress, needle string) bool {
	for _, a := range list {
		if strings.Contains(strings.ToLower(a.Address), needle) ||
			strings.Contains(strings.ToLower(a.Name), needle) {
			return true
		}
	}
	return false
}
