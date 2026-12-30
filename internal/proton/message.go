package proton

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"mime/quotedprintable"
	"net/mail"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/ProtonMail/gluon/rfc822"
	goproton "github.com/ProtonMail/go-proton-api"
	"github.com/ProtonMail/gopenpgp/v2/crypto"
	gomessage "github.com/emersion/go-message"
	"github.com/emersion/go-message/textproto"

	"github.com/UnderLotus/Neutron-bridge/internal/bridge"
)

func (s *Session) FetchMessage(ctx context.Context, msgID string) (*bridge.MessageContent, error) {
	opCtx, release, err := s.beginOp(ctx)
	if err != nil {
		return nil, err
	}
	defer release()

	select {
	case s.inFlightSem <- struct{}{}:
		defer func() { <-s.inFlightSem }()
	case <-opCtx.Done():
		return nil, opCtx.Err()
	}

	msg, err := s.client.GetMessage(opCtx, msgID)
	if err := s.checkResult(err, "GetMessage"); err != nil {
		return nil, err
	}
	kr, ok := s.KeyRingForAddress(msg.AddressID)
	if !ok {
		return nil, fmt.Errorf("no unlocked keyring for message %s (address %s)", msgID, msg.AddressID)
	}

	return buildMessageContent(kr, msg, s.maxMessageCap)
}

func (s *Session) FetchAttachment(ctx context.Context, msgID, addrID string, att bridge.AttachmentInfo) ([]byte, error) {
	if att.Size < 0 || att.Size > s.maxMessageCap {
		return nil, fmt.Errorf("attachment %s on message %s: %w (%d bytes)", att.ID, msgID, bridge.ErrMessageTooLarge, s.maxMessageCap)
	}

	opCtx, release, err := s.beginOp(ctx)
	if err != nil {
		return nil, err
	}
	defer release()

	select {
	case s.inFlightSem <- struct{}{}:
		defer func() { <-s.inFlightSem }()
	case <-opCtx.Done():
		return nil, opCtx.Err()
	}

	kr, ok := s.KeyRingForAddress(addrID)
	if !ok {
		return nil, fmt.Errorf("no unlocked keyring for attachment %s on message %s (address %s)", att.ID, msgID, addrID)
	}

	var buf bytes.Buffer
	err = s.client.GetAttachmentInto(opCtx, att.ID, &limitedWriter{w: &buf, remaining: s.maxMessageCap})
	if err := s.checkResult(err, "GetAttachmentInto"); err != nil {
		if errors.Is(err, bridge.ErrMessageTooLarge) {
			return nil, fmt.Errorf("attachment %s on message %s: %w (%d bytes)", att.ID, msgID, bridge.ErrMessageTooLarge, s.maxMessageCap)
		}
		return nil, err
	}

	kps, err := base64.StdEncoding.DecodeString(att.KeyPackets)
	if err != nil {
		return nil, fmt.Errorf("decode attachment %s key packets: %w", att.ID, err)
	}
	pgpMsg := crypto.NewPGPSplitMessage(kps, buf.Bytes()).GetPGPMessage()
	dec, err := kr.Decrypt(pgpMsg, nil, crypto.GetUnixTime())
	if err != nil {
		return nil, fmt.Errorf("decrypt attachment %s: %w", att.ID, err)
	}
	plain := dec.GetBinary()
	if int64(len(plain)) > s.maxMessageCap {
		return nil, fmt.Errorf("decrypted attachment %s on message %s: %w (%d bytes)", att.ID, msgID, bridge.ErrMessageTooLarge, s.maxMessageCap)
	}
	return plain, nil
}

func buildMessageContent(kr *crypto.KeyRing, msg goproton.Message, maxCap int64) (*bridge.MessageContent, error) {
	baseBytes := int64(len(msg.Body)) + int64(len(msg.Header))
	if baseBytes > maxCap {
		return nil, fmt.Errorf("message %s: %w (%d bytes)", msg.ID, bridge.ErrMessageTooLarge, maxCap)
	}

	// PGP/MIME messages contain the full MIME tree inside the decrypted body.
	if msg.MIMEType == rfc822.MultipartMixed {
		raw, err := goproton.BuildRFC822(kr, msg, nil)
		if err != nil {
			return nil, err
		}
		return &bridge.MessageContent{
			ID:         msg.ID,
			AddressID:  msg.AddressID,
			FullRFC822: raw,
		}, nil
	}

	dec, err := msg.Decrypt(kr)
	if err != nil {
		return nil, err
	}
	if int64(len(dec)) > maxCap {
		return nil, fmt.Errorf("decrypted body of message %s: %w (%d bytes)", msg.ID, bridge.ErrMessageTooLarge, maxCap)
	}

	var qpBuf bytes.Buffer
	qpw := quotedprintable.NewWriter(&qpBuf)
	if _, err := qpw.Write(dec); err != nil {
		return nil, err
	}
	if err := qpw.Close(); err != nil {
		return nil, err
	}
	textEncoded := qpBuf.Bytes()

	textHdrBytes, err := buildTextPartHeaderBytes(dec, msg.MIMEType)
	if err != nil {
		return nil, err
	}

	var inlineAtts, regularAtts []bridge.AttachmentInfo
	for _, att := range msg.Attachments {
		info := bridge.AttachmentInfo{
			ID:          att.ID,
			Name:        att.Name,
			Size:        att.Size,
			MIMEType:    string(att.MIMEType),
			Disposition: string(att.Disposition),
			Inline:      att.Disposition == goproton.InlineDisposition,
			KeyPackets:  att.KeyPackets,
		}
		hdrBytes, err := bridge.BuildAttachmentPartHeader(info, att.Headers.Order, att.Headers.Values)
		if err != nil {
			return nil, err
		}
		info.HeaderBytes = hdrBytes
		if info.Inline {
			inlineAtts = append(inlineAtts, info)
		} else {
			regularAtts = append(regularAtts, info)
		}
	}

	mixedBoundary := deterministicBoundary("nb-mixed", msg.ID, textEncoded)
	var relatedBoundary string
	if len(inlineAtts) > 0 {
		relatedBoundary = deterministicBoundary("nb-rel", msg.ID, textEncoded)
	}

	headerBytes, err := buildMixedHeaderBytes(msg, mixedBoundary)
	if err != nil {
		return nil, err
	}

	mc := &bridge.MessageContent{
		ID:              msg.ID,
		AddressID:       msg.AddressID,
		HeaderBytes:     headerBytes,
		MixedBoundary:   mixedBoundary,
		RelatedBoundary: relatedBoundary,
		TextHeaderBytes: textHdrBytes,
		TextEncodedBody: textEncoded,
		InlineAtts:      inlineAtts,
		RegularAtts:     regularAtts,
	}

	// Self-contained 0-attachment messages assemble immediately with deterministic boundaries.
	if len(inlineAtts) == 0 && len(regularAtts) == 0 {
		full, err := bridge.AssembleFullRFC822(mc, nil, nil)
		if err != nil {
			return nil, err
		}
		return &bridge.MessageContent{
			ID:         msg.ID,
			AddressID:  msg.AddressID,
			FullRFC822: full,
		}, nil
	}

	return mc, nil
}

func buildMixedHeaderBytes(msg goproton.Message, boundary string) ([]byte, error) {
	raw, err := textproto.ReadHeader(bufio.NewReader(strings.NewReader(msg.Header)))
	if err != nil {
		return nil, err
	}
	header := gomessage.Header{Header: raw}
	if !header.Has("Mime-Version") {
		header.Set("MIME-Version", "1.0")
	}
	header.SetContentType(string(rfc822.MultipartMixed), map[string]string{"boundary": boundary})
	header.Del("Content-Transfer-Encoding")

	if date, err := mail.ParseDate(header.Get("Date")); err != nil || date.Before(time.Unix(0, 0)) {
		if msgTime := time.Unix(msg.Time, 0); msgTime.After(time.Unix(0, 0)) {
			header.Set("Date", msgTime.In(time.UTC).Format(time.RFC1123Z))
		} else {
			header.Del("Date")
		}
		header.Set("X-Original-Date", date.In(time.UTC).Format(time.RFC1123Z))
	}

	var buf bytes.Buffer
	if err := textproto.WriteHeader(&buf, header.Header); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

func buildTextPartHeaderBytes(body []byte, mimeType rfc822.MIMEType) ([]byte, error) {
	var header gomessage.Header
	params := make(map[string]string)
	if utf8.Valid(body) {
		params["charset"] = "utf-8"
	}
	mt := string(mimeType)
	if mt == "" {
		mt = "text/plain"
	}
	header.SetContentType(mt, params)
	header.Set("Content-Transfer-Encoding", "quoted-printable")

	var buf bytes.Buffer
	if err := textproto.WriteHeader(&buf, header.Header); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

// deterministicBoundary produces stable per-message, per-level MIME boundaries so
// cache eviction or restart never changes HEADER/BODYSTRUCTURE/BODY[] identity.
func deterministicBoundary(level, msgID string, avoid []byte) string {
	for attempt := 0; ; attempt++ {
		input := level + "-v1:" + msgID
		if attempt > 0 {
			input += ":" + strconv.Itoa(attempt)
		}
		sum := sha256.Sum256([]byte(input))
		cand := level + "-" + hex.EncodeToString(sum[:16])
		if !bytes.Contains(avoid, []byte(cand)) {
			return cand
		}
	}
}
