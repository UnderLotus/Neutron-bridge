package bridge

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"mime"
	"net/mail"
	"slices"
	"strings"

	gomessage "github.com/emersion/go-message"
	_ "github.com/emersion/go-message/charset"
	gomail "github.com/emersion/go-message/mail"
	"github.com/emersion/go-message/textproto"
)

type OutgoingAttachment struct {
	Filename  string
	MIMEType  string
	Inline    bool
	ContentID string
	Data      []byte
	SHA256    string
}

type ParsedOutgoing struct {
	SenderAddr        Address
	From              *mail.Address
	ToList            []*mail.Address
	CCList            []*mail.Address
	BCCList           []*mail.Address
	AllRecipients     []string
	Subject           string
	MessageID         string
	InReplyTo         string
	Body              string
	BodyMIMEType      string
	Attachments       []OutgoingAttachment
	AttachmentDigests []string
	ContentHash       string
}

func invalidMsg(format string, args ...any) error {
	return fmt.Errorf("%w: "+format, append([]any{ErrInvalidMessage}, args...)...)
}

// SentContentHash returns a canonical SHA-256 fingerprint of raw MIME bytes with
// normalized CRLF line endings and any top-level Bcc header removed so SentLog
// never suppresses an edited body, subject, inline asset, or attachment.
func SentContentHash(raw []byte) string {
	br := bufio.NewReader(bytes.NewReader(raw))
	hdr, err := textproto.ReadHeader(br)
	if err != nil {
		return sha256Hex(raw)
	}
	hdr.Del("Bcc")
	var buf bytes.Buffer
	if err := textproto.WriteHeader(&buf, hdr); err != nil {
		return sha256Hex(raw)
	}
	body, _ := io.ReadAll(br)
	body = bytes.ReplaceAll(body, []byte("\r\n"), []byte("\n"))
	body = bytes.ReplaceAll(body, []byte("\n"), []byte("\r\n"))
	buf.Write(body)
	return sha256Hex(buf.Bytes())
}

// ParseAndValidateOutgoing validates SMTP envelope/MIME constraints before any
// Proton draft is created so unsupported headers or mixed text parts fail rather
// than being silently dropped.
func ParseAndValidateOutgoing(req SendRequest, accountAddrs []Address) (*ParsedOutgoing, error) {
	mailFrom := normalizeAddressDomainOnly(req.MailFrom)
	if mailFrom == "" {
		return nil, invalidMsg("empty MAIL FROM is not permitted for submission")
	}

	var matchedAddr Address
	foundSender := false
	for _, a := range accountAddrs {
		if a.Active && a.CanSend && strings.EqualFold(normalizeAddressDomainOnly(a.Email), mailFrom) {
			matchedAddr = a
			foundSender = true
			break
		}
	}
	if !foundSender {
		return nil, invalidMsg("MAIL FROM %q is not an active send address on this account", req.MailFrom)
	}

	if len(req.RcptTo) == 0 {
		return nil, invalidMsg("at least one RCPT TO recipient is required")
	}
	rcptSet := make(map[string]bool, len(req.RcptTo))
	allRcpts := make([]string, 0, len(req.RcptTo))
	for _, r := range req.RcptTo {
		norm := normalizeAddressDomainOnly(r)
		if norm == "" {
			return nil, invalidMsg("invalid RCPT TO address %q", r)
		}
		if !rcptSet[norm] {
			rcptSet[norm] = true
			allRcpts = append(allRcpts, norm)
		}
	}
	slices.Sort(allRcpts)

	entity, err := gomessage.Read(bytes.NewReader(req.RawMIME))
	if err != nil && !gomessage.IsUnknownCharset(err) {
		return nil, invalidMsg("parse MIME message: %v", err)
	}

	hdr := gomail.Header{Header: entity.Header}
	fromList, err := hdr.AddressList("From")
	if err != nil {
		return nil, invalidMsg("invalid From header: %v", err)
	}
	fromAddr := &mail.Address{Name: matchedAddr.DisplayName, Address: matchedAddr.Email}
	if len(fromList) > 1 {
		return nil, invalidMsg("From header must contain at most one address")
	}
	if len(fromList) == 1 {
		if !strings.EqualFold(normalizeAddressDomainOnly(fromList[0].Address), mailFrom) {
			return nil, invalidMsg("From header %q does not match MAIL FROM %q", fromList[0].Address, req.MailFrom)
		}
		fromAddr = &mail.Address{Name: fromList[0].Name, Address: matchedAddr.Email}
	}

	if replyTos, err := hdr.AddressList("Reply-To"); err != nil {
		return nil, invalidMsg("invalid Reply-To header: %v", err)
	} else if len(replyTos) > 0 {
		for _, rt := range replyTos {
			if !strings.EqualFold(normalizeAddressDomainOnly(rt.Address), mailFrom) {
				return nil, invalidMsg("distinct Reply-To %q is not supported by Proton Draft API", rt.Address)
			}
		}
	}

	toList, err := hdr.AddressList("To")
	if err != nil {
		return nil, invalidMsg("invalid To header: %v", err)
	}
	ccList, err := hdr.AddressList("Cc")
	if err != nil {
		return nil, invalidMsg("invalid Cc header: %v", err)
	}

	displayed := make(map[string]bool)
	outTo := make([]*mail.Address, 0, len(toList))
	for _, a := range toList {
		norm := normalizeAddressDomainOnly(a.Address)
		if !rcptSet[norm] {
			return nil, invalidMsg("To header recipient %q is not in SMTP RCPT TO", a.Address)
		}
		displayed[norm] = true
		outTo = append(outTo, &mail.Address{Name: a.Name, Address: norm})
	}
	outCC := make([]*mail.Address, 0, len(ccList))
	for _, a := range ccList {
		norm := normalizeAddressDomainOnly(a.Address)
		if !rcptSet[norm] {
			return nil, invalidMsg("Cc header recipient %q is not in SMTP RCPT TO", a.Address)
		}
		displayed[norm] = true
		outCC = append(outCC, &mail.Address{Name: a.Name, Address: norm})
	}

	var outBCC []*mail.Address
	for _, norm := range allRcpts {
		if !displayed[norm] {
			outBCC = append(outBCC, &mail.Address{Address: norm})
		}
	}

	subject, _ := hdr.Subject()
	msgID := strings.TrimSpace(hdr.Get("Message-Id"))
	inReplyTo := strings.TrimSpace(hdr.Get("In-Reply-To"))

	acc := &mimeWalkState{}
	if err := acc.walkEntity(entity, false, 0); err != nil {
		return nil, err
	}

	body := acc.body
	bodyMIME := acc.bodyMIME
	if bodyMIME == "" {
		bodyMIME = "text/plain"
	}

	slices.Sort(acc.attDigests)
	return &ParsedOutgoing{
		SenderAddr:        matchedAddr,
		From:              fromAddr,
		ToList:            outTo,
		CCList:            outCC,
		BCCList:           outBCC,
		AllRecipients:     allRcpts,
		Subject:           subject,
		MessageID:         msgID,
		InReplyTo:         inReplyTo,
		Body:              body,
		BodyMIMEType:      bodyMIME,
		Attachments:       acc.atts,
		AttachmentDigests: acc.attDigests,
		ContentHash:       SentContentHash(req.RawMIME),
	}, nil
}

// ParseDraftMIME parses a raw MIME message for IMAP APPEND into Drafts.
// Unlike ParseAndValidateOutgoing, drafts may omit recipients or subject, but
// supplied invalid or unrepresentable addressing headers are rejected rather than dropped.
func ParseDraftMIME(raw []byte, accountAddrs []Address) (*ParsedOutgoing, error) {
	if len(accountAddrs) == 0 {
		return nil, invalidMsg("account has no addresses")
	}

	entity, err := gomessage.Read(bytes.NewReader(raw))
	if err != nil && !gomessage.IsUnknownCharset(err) {
		return nil, invalidMsg("parse draft MIME message: %v", err)
	}
	hdr := gomail.Header{Header: entity.Header}

	matchedAddr := accountAddrs[0]
	for _, a := range accountAddrs {
		if a.Active && a.CanSend {
			matchedAddr = a
			break
		}
	}
	fromAddr := &mail.Address{Name: matchedAddr.DisplayName, Address: matchedAddr.Email}
	if strings.TrimSpace(hdr.Get("From")) != "" {
		fromList, err := hdr.AddressList("From")
		if err != nil {
			return nil, invalidMsg("invalid From header: %v", err)
		}
		if len(fromList) > 1 {
			return nil, invalidMsg("From header must contain at most one address")
		}
		if len(fromList) == 1 {
			normFrom := normalizeAddressDomainOnly(fromList[0].Address)
			found := false
			for _, a := range accountAddrs {
				if a.Active && strings.EqualFold(normalizeAddressDomainOnly(a.Email), normFrom) {
					matchedAddr = a
					fromAddr = &mail.Address{Name: fromList[0].Name, Address: a.Email}
					found = true
					break
				}
			}
			if !found {
				return nil, invalidMsg("draft From header %q is not an active address on this account", fromList[0].Address)
			}
		}
	}

	if strings.TrimSpace(hdr.Get("Reply-To")) != "" {
		replyTos, err := hdr.AddressList("Reply-To")
		if err != nil {
			return nil, invalidMsg("invalid Reply-To header: %v", err)
		}
		for _, rt := range replyTos {
			if !strings.EqualFold(normalizeAddressDomainOnly(rt.Address), normalizeAddressDomainOnly(matchedAddr.Email)) {
				return nil, invalidMsg("distinct Reply-To %q is not supported by Proton Draft API", rt.Address)
			}
		}
	}

	parseOptAddrs := func(field string) ([]*mail.Address, error) {
		if strings.TrimSpace(hdr.Get(field)) == "" {
			return nil, nil
		}
		list, err := hdr.AddressList(field)
		if err != nil {
			return nil, invalidMsg("invalid %s header: %v", field, err)
		}
		out := make([]*mail.Address, 0, len(list))
		for _, a := range list {
			norm := normalizeAddressDomainOnly(a.Address)
			if norm == "" {
				return nil, invalidMsg("invalid %s address %q", field, a.Address)
			}
			out = append(out, &mail.Address{Name: a.Name, Address: norm})
		}
		return out, nil
	}

	outTo, err := parseOptAddrs("To")
	if err != nil {
		return nil, err
	}
	outCC, err := parseOptAddrs("Cc")
	if err != nil {
		return nil, err
	}
	outBCC, err := parseOptAddrs("Bcc")
	if err != nil {
		return nil, err
	}
	subject, _ := hdr.Subject()
	msgID := strings.TrimSpace(hdr.Get("Message-Id"))
	inReplyTo := strings.TrimSpace(hdr.Get("In-Reply-To"))

	acc := &mimeWalkState{}
	if err := acc.walkEntity(entity, false, 0); err != nil {
		return nil, err
	}
	bodyMIME := acc.bodyMIME
	if bodyMIME == "" {
		bodyMIME = "text/plain"
	}
	slices.Sort(acc.attDigests)
	return &ParsedOutgoing{
		SenderAddr:        matchedAddr,
		From:              fromAddr,
		ToList:            outTo,
		CCList:            outCC,
		BCCList:           outBCC,
		Subject:           subject,
		MessageID:         msgID,
		InReplyTo:         inReplyTo,
		Body:              acc.body,
		BodyMIMEType:      bodyMIME,
		Attachments:       acc.atts,
		AttachmentDigests: acc.attDigests,
		ContentHash:       SentContentHash(raw),
	}, nil
}

const maxMIMEDepth = 32

type mimeWalkState struct {
	hasBody    bool
	body       string
	bodyMIME   string
	atts       []OutgoingAttachment
	attDigests []string
}

func (s *mimeWalkState) walkEntity(e *gomessage.Entity, inAlternative bool, depth int) error {
	if depth > maxMIMEDepth {
		return invalidMsg("MIME nesting exceeds maximum depth")
	}
	ct, ctParams, _ := e.Header.ContentType()
	ct = strings.ToLower(strings.TrimSpace(ct))

	if mr := e.MultipartReader(); mr != nil {
		if ct == "multipart/alternative" {
			return s.walkAlternative(mr, depth+1)
		}
		for {
			part, err := mr.NextPart()
			if errors.Is(err, io.EOF) {
				break
			}
			if err != nil && !gomessage.IsUnknownCharset(err) {
				return invalidMsg("read multipart child: %v", err)
			}
			if err := s.walkEntity(part, inAlternative, depth+1); err != nil {
				return err
			}
		}
		return nil
	}

	data, err := io.ReadAll(e.Body)
	if err != nil {
		return invalidMsg("read MIME part body: %v", err)
	}

	disp, dispParams, dispErr := e.Header.ContentDisposition()
	disp = strings.ToLower(strings.TrimSpace(disp))
	cid := strings.Trim(strings.TrimSpace(e.Header.Get("Content-Id")), "<>")

	isExplicitAttachment := disp == "attachment"
	isTextBody := !isExplicitAttachment && (ct == "" || ct == "text/plain" || ct == "text/html")

	if isTextBody {
		partMIME := "text/plain"
		if ct == "text/html" {
			partMIME = "text/html"
		}
		if s.hasBody {
			return invalidMsg("multiple independent text parts in multipart/mixed are not supported")
		}
		s.hasBody = true
		s.body = string(data)
		s.bodyMIME = partMIME
		return nil
	}

	isInline := !isExplicitAttachment && (disp == "inline" || cid != "" || (dispErr != nil && ct != ""))
	fname := dispParams["filename"]
	if fname == "" {
		fname = ctParams["name"]
	}
	if fname == "" {
		fname = defaultFilename(len(s.atts)+1, ct, isInline)
	}
	sum := sha256Hex(data)
	s.atts = append(s.atts, OutgoingAttachment{
		Filename:  fname,
		MIMEType:  defaultMIME(ct),
		Inline:    isInline,
		ContentID: cid,
		Data:      data,
		SHA256:    sum,
	})
	s.attDigests = append(s.attDigests, sum)
	return nil
}

func (s *mimeWalkState) walkAlternative(mr gomessage.MultipartReader, depth int) error {
	if s.hasBody {
		return invalidMsg("multiple independent text/alternative bodies in one message are not supported")
	}
	var (
		plainBody string
		hasPlain  bool
		htmlBody  string
		hasHTML   bool
		htmlAtts  []OutgoingAttachment
		htmlDigs  []string
	)
	for {
		part, err := mr.NextPart()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil && !gomessage.IsUnknownCharset(err) {
			return invalidMsg("read multipart/alternative child: %v", err)
		}
		sub := &mimeWalkState{}
		if err := sub.walkEntity(part, true, depth); err != nil {
			return err
		}
		if sub.hasBody {
			if sub.bodyMIME == "text/html" {
				htmlBody = sub.body
				hasHTML = true
				htmlAtts = append(htmlAtts, sub.atts...)
				htmlDigs = append(htmlDigs, sub.attDigests...)
			} else if !hasPlain {
				plainBody = sub.body
				hasPlain = true
			}
		} else if len(sub.atts) > 0 {
			s.atts = append(s.atts, sub.atts...)
			s.attDigests = append(s.attDigests, sub.attDigests...)
		}
	}
	if hasHTML {
		s.hasBody = true
		s.body = htmlBody
		s.bodyMIME = "text/html"
		s.atts = append(s.atts, htmlAtts...)
		s.attDigests = append(s.attDigests, htmlDigs...)
	} else if hasPlain {
		s.hasBody = true
		s.body = plainBody
		s.bodyMIME = "text/plain"
	}
	return nil
}

// normalizeAddressDomainOnly preserves the local part verbatim (RFC 5321 allows
// case-sensitive local parts) while normalizing the domain to lowercase.
func normalizeAddressDomainOnly(s string) string {
	s = strings.TrimSpace(s)
	if s == "" {
		return ""
	}
	if addr, err := mail.ParseAddress(s); err == nil {
		s = addr.Address
	}
	s = strings.Trim(strings.TrimSpace(s), "<>")
	local, domain, ok := strings.Cut(s, "@")
	if !ok || local == "" || domain == "" {
		return ""
	}
	return local + "@" + strings.ToLower(domain)
}

func defaultMIME(ct string) string {
	ct = strings.ToLower(strings.TrimSpace(ct))
	if ct == "" {
		return "application/octet-stream"
	}
	return ct
}

func defaultFilename(idx int, ct string, inline bool) string {
	ext := ".bin"
	if exts, err := mime.ExtensionsByType(ct); err == nil && len(exts) > 0 {
		ext = exts[0]
	}
	if inline {
		return fmt.Sprintf("inline-%d%s", idx, ext)
	}
	return fmt.Sprintf("attachment-%d%s", idx, ext)
}

func sha256Hex(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}
