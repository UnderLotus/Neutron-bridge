package imap

import (
	"bytes"
	"encoding/base64"
	"errors"
	"fmt"
	"math"
	"mime/quotedprintable"
	"net"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/emersion/go-imap/v2"
	"github.com/emersion/go-imap/v2/imapclient"
	"github.com/emersion/go-imap/v2/imapserver"

	"github.com/UnderLotus/Neutron-bridge/internal/bridge"
)

func startLazyIMAP(t *testing.T, hub *bridge.AccountHub, opts Options) *imapclient.Client {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	srv := NewServer(hub, opts)
	go func() {
		_ = srv.Serve(ln)
	}()
	t.Cleanup(func() {
		_ = srv.Close()
		_ = ln.Close()
	})
	c, err := imapclient.DialInsecure(ln.Addr().String(), nil)
	if err != nil {
		t.Fatalf("DialInsecure: %v", err)
	}
	t.Cleanup(func() { _ = c.Close() })
	return c
}

func buildTestLazyMessage(t *testing.T, id string, inlineAtts, regAtts []bridge.AttachmentInfo, bodyText string) *bridge.MessageContent {
	t.Helper()
	var qp bytes.Buffer
	w := quotedprintable.NewWriter(&qp)
	_, _ = w.Write([]byte(bodyText))
	_ = w.Close()

	mixedBdy := "nb-mixed-test-" + id
	relBdy := ""
	if len(inlineAtts) > 0 {
		relBdy = "nb-rel-test-" + id
	}
	for i := range inlineAtts {
		if len(inlineAtts[i].HeaderBytes) == 0 {
			var extraOrder []string
			var extraVals map[string][]string
			if inlineAtts[i].Inline {
				extraOrder = []string{"Content-Id"}
				extraVals = map[string][]string{"Content-Id": {"<" + inlineAtts[i].ID + "@example.org>"}}
			}
			hdr, err := bridge.BuildAttachmentPartHeader(inlineAtts[i], extraOrder, extraVals)
			if err != nil {
				t.Fatalf("BuildAttachmentPartHeader: %v", err)
			}
			inlineAtts[i].HeaderBytes = hdr
		}
	}
	for i := range regAtts {
		if len(regAtts[i].HeaderBytes) == 0 {
			hdr, err := bridge.BuildAttachmentPartHeader(regAtts[i], nil, nil)
			if err != nil {
				t.Fatalf("BuildAttachmentPartHeader: %v", err)
			}
			regAtts[i].HeaderBytes = hdr
		}
	}

	return &bridge.MessageContent{
		ID:        id,
		AddressID: "addr-1",
		HeaderBytes: []byte("From: Alice <alice@example.org>\r\n" +
			"To: User <user@example.org>\r\n" +
			"Subject: Lazy Attachment Test\r\n" +
			"Date: Tue, 14 Nov 2023 22:13:20 +0000\r\n" +
			"Message-ID: <" + id + "@example.org>\r\n" +
			"In-Reply-To: <parent-" + id + "@example.org>\r\n" +
			"References: <root@example.org> <parent-" + id + "@example.org>\r\n" +
			"X-Custom-Tag: needle-header\r\n" +
			"MIME-Version: 1.0\r\n" +
			"Content-Type: multipart/mixed; boundary=\"" + mixedBdy + "\"\r\n\r\n"),
		MixedBoundary:   mixedBdy,
		RelatedBoundary: relBdy,
		TextHeaderBytes: []byte("Content-Type: text/html; charset=utf-8\r\nContent-Transfer-Encoding: quoted-printable\r\n\r\n"),
		TextEncodedBody: qp.Bytes(),
		InlineAtts:      inlineAtts,
		RegularAtts:     regAtts,
	}
}

func TestLazyAttachmentsAndOversizedHeaderFetch(t *testing.T) {
	b := bridge.NewMemoryBackend()
	acc := bridge.NewMemoryAccount("user@example.org", "pw")
	now := time.Date(2025, 4, 1, 12, 0, 0, 0, time.UTC)

	inlinePNG := bytes.Repeat([]byte{0x89, 'P', 'N', 'G', 1, 2, 3, 4}, 10)
	pdfBytes := []byte("%PDF-1.4\nhello lazy pdf\n%%EOF\n")
	txtBytes := []byte("plain attachment text\n" + strings.Repeat("z", 100) + "\n")
	hugeSize := int64(bridge.DefaultMaxMessageCap + 5<<20)

	mc := buildTestLazyMessage(
		t,
		"msg-lazy",
		[]bridge.AttachmentInfo{
			{ID: "att-inline", Name: "logo.png", Size: int64(len(inlinePNG)), MIMEType: "image/png", Disposition: "inline", Inline: true},
		},
		[]bridge.AttachmentInfo{
			{ID: "att-pdf", Name: "report.pdf", Size: int64(len(pdfBytes)), MIMEType: "application/pdf", Disposition: "attachment"},
			{ID: "att-txt", Name: "notes.txt", Size: int64(len(txtBytes)), MIMEType: "text/plain", Disposition: "attachment"},
			{ID: "att-huge", Name: "archive.zip", Size: hugeSize, MIMEType: "application/zip", Disposition: "attachment"},
		},
		"<html><body><p>Secret body phrase café</p></body></html>",
	)
	acc.AddLazyMessage(
		bridge.MessageMeta{
			ID:         "msg-lazy",
			ExternalID: "<msg-lazy@example.org>",
			Subject:    "Lazy Attachment Test",
			Sender:     &bridge.MessageAddress{Name: "Alice", Address: "alice@example.org"},
			ToList:     []bridge.MessageAddress{{Name: "User", Address: "user@example.org"}},
			Time:       now,
			Size:       hugeSize + 4096,
			Unread:     true,
			LabelIDs:   []string{bridge.LabelInbox, bridge.LabelAllMail},
		},
		mc,
		map[string][]byte{
			"att-inline": inlinePNG,
			"att-pdf":    pdfBytes,
			"att-txt":    txtBytes,
		},
		map[string]error{
			"att-huge": fmt.Errorf("att-huge: %w", bridge.ErrMessageTooLarge),
		},
	)
	b.AddAccount(acc)

	hub := bridge.NewAccountHub(b, bridge.HubOptions{BodyCacheBytes: 64 << 20})
	t.Cleanup(func() { _ = hub.Close() })
	c := startLazyIMAP(t, hub, Options{InsecureAuth: true})
	if err := c.Login("user@example.org", "pw").Wait(); err != nil {
		t.Fatalf("Login: %v", err)
	}
	if _, err := c.Select("INBOX", nil).Wait(); err != nil {
		t.Fatalf("Select: %v", err)
	}

	// Pass 1: HEADER.FIELDS + BODYSTRUCTURE + RFC822Size must succeed with 0 attachment downloads
	// even though att-huge exceeds 25 MiB.
	hdrSec := &imap.FetchItemBodySection{
		Specifier:    imap.PartSpecifierHeader,
		HeaderFields: []string{"Message-ID", "In-Reply-To", "References", "Subject"},
		Peek:         true,
	}
	var all imap.SeqSet
	all.AddRange(1, 0)
	msgs, err := c.Fetch(all, &imap.FetchOptions{
		UID:           true,
		RFC822Size:    true,
		Envelope:      true,
		BodyStructure: &imap.FetchItemBodyStructure{Extended: true},
		BodySection:   []*imap.FetchItemBodySection{hdrSec},
	}).Collect()
	if err != nil {
		t.Fatalf("Pass 1 Fetch: %v", err)
	}
	if len(msgs) != 1 {
		t.Fatalf("Pass 1 len = %d, want 1", len(msgs))
	}
	if got := acc.FetchCount("msg-lazy"); got != 1 {
		t.Fatalf("FetchCount = %d, want 1", got)
	}
	if got := acc.TotalAttachmentFetchCount("msg-lazy"); got != 0 {
		t.Fatalf("TotalAttachmentFetchCount after Pass 1 = %d, want 0", got)
	}
	if msgs[0].RFC822Size != hugeSize+4096 {
		t.Fatalf("RFC822Size = %d, want %d (must not under-report unloaded attachments)", msgs[0].RFC822Size, hugeSize+4096)
	}
	hdrLiteral := string(msgs[0].FindBodySection(hdrSec))
	if !strings.Contains(hdrLiteral, "In-Reply-To: <parent-msg-lazy@example.org>") {
		t.Fatalf("missing In-Reply-To in Pass 1 header: %q", hdrLiteral)
	}

	// Verify BODYSTRUCTURE shape: mixed -> [related(html, png), pdf, txt(with Text.NumLines), zip].
	rootBS, ok := msgs[0].BodyStructure.(*imap.BodyStructureMultiPart)
	if !ok || rootBS.Subtype != "mixed" || len(rootBS.Children) != 4 {
		t.Fatalf("unexpected root BODYSTRUCTURE: %#v", msgs[0].BodyStructure)
	}
	relBS, ok := rootBS.Children[0].(*imap.BodyStructureMultiPart)
	if !ok || relBS.Subtype != "related" || len(relBS.Children) != 2 {
		t.Fatalf("unexpected part 1 BODYSTRUCTURE: %#v", rootBS.Children[0])
	}
	txtBS, ok := rootBS.Children[2].(*imap.BodyStructureSinglePart)
	if !ok || txtBS.Type != "text" || txtBS.Text == nil || txtBS.Text.NumLines != bridge.Base64NumLines(int64(len(txtBytes))) {
		t.Fatalf("unexpected text attachment BODYSTRUCTURE: %#v", rootBS.Children[2])
	}

	// Pass 2: text body (1.1) and attachment MIME header (2.MIME) must use 0 attachment downloads and 0 extra GetMessage calls.
	textSec := &imap.FetchItemBodySection{Part: []int{1, 1}, Peek: true}
	mimeSec := &imap.FetchItemBodySection{Part: []int{2}, Specifier: imap.PartSpecifierMIME, Peek: true}
	p2, err := c.Fetch(all, &imap.FetchOptions{
		BodySection: []*imap.FetchItemBodySection{textSec, mimeSec},
	}).Collect()
	if err != nil {
		t.Fatalf("Pass 2 Fetch: %v", err)
	}
	if !strings.Contains(string(p2[0].FindBodySection(textSec)), "Secret body phrase") {
		t.Fatalf("unexpected part 1.1 body: %q", string(p2[0].FindBodySection(textSec)))
	}
	if !strings.Contains(string(p2[0].FindBodySection(mimeSec)), "report.pdf") {
		t.Fatalf("unexpected part 2.MIME: %q", string(p2[0].FindBodySection(mimeSec)))
	}
	if acc.FetchCount("msg-lazy") != 1 || acc.TotalAttachmentFetchCount("msg-lazy") != 0 {
		t.Fatalf("unexpected counts after Pass 2: msg=%d att=%d", acc.FetchCount("msg-lazy"), acc.TotalAttachmentFetchCount("msg-lazy"))
	}

	// SEARCH HEADER + BODY + TEXT must also perform 0 attachment downloads.
	sData, err := c.Search(&imap.SearchCriteria{
		Header: []imap.SearchCriteriaHeaderField{{Key: "X-Custom-Tag", Value: "needle-header"}},
		Body:   []string{"secret body phrase"},
	}, nil).Wait()
	if err != nil {
		t.Fatalf("Search: %v", err)
	}
	if len(sData.AllSeqNums()) != 1 || acc.TotalAttachmentFetchCount("msg-lazy") != 0 {
		t.Fatalf("Search seqs=%v attFetches=%d", sData.AllSeqNums(), acc.TotalAttachmentFetchCount("msg-lazy"))
	}

	// Fetching part 2 (PDF) downloads ONLY att-pdf and caches it.
	pdfSec := &imap.FetchItemBodySection{Part: []int{2}, Peek: true}
	for i := 0; i < 2; i++ {
		res, err := c.Fetch(all, &imap.FetchOptions{
			BodySection: []*imap.FetchItemBodySection{pdfSec},
		}).Collect()
		if err != nil {
			t.Fatalf("Fetch part 2 (iter %d): %v", i, err)
		}
		decoded, err := base64.StdEncoding.DecodeString(strings.ReplaceAll(string(res[0].FindBodySection(pdfSec)), "\r\n", ""))
		if err != nil || !bytes.Equal(decoded, pdfBytes) {
			t.Fatalf("part 2 decoded mismatch: got %q err=%v", decoded, err)
		}
	}
	if acc.AttachmentFetchCount("msg-lazy", "att-pdf") != 1 ||
		acc.AttachmentFetchCount("msg-lazy", "att-inline") != 0 ||
		acc.AttachmentFetchCount("msg-lazy", "att-txt") != 0 ||
		acc.AttachmentFetchCount("msg-lazy", "att-huge") != 0 {
		t.Fatalf("unexpected attachment counts after part 2: pdf=%d inline=%d txt=%d huge=%d",
			acc.AttachmentFetchCount("msg-lazy", "att-pdf"),
			acc.AttachmentFetchCount("msg-lazy", "att-inline"),
			acc.AttachmentFetchCount("msg-lazy", "att-txt"),
			acc.AttachmentFetchCount("msg-lazy", "att-huge"))
	}

	// Fetching part 1 (multipart/related) downloads ONLY att-inline (never att-txt or att-huge).
	relSec := &imap.FetchItemBodySection{Part: []int{1}, Peek: true}
	relRes, err := c.Fetch(all, &imap.FetchOptions{
		BodySection: []*imap.FetchItemBodySection{relSec},
	}).Collect()
	if err != nil {
		t.Fatalf("Fetch part 1 (multipart/related): %v", err)
	}
	if !strings.Contains(string(relRes[0].FindBodySection(relSec)), "logo.png") {
		t.Fatalf("part 1 missing inline attachment header: %q", string(relRes[0].FindBodySection(relSec)))
	}
	if acc.AttachmentFetchCount("msg-lazy", "att-inline") != 1 ||
		acc.AttachmentFetchCount("msg-lazy", "att-txt") != 0 ||
		acc.AttachmentFetchCount("msg-lazy", "att-huge") != 0 {
		t.Fatalf("unexpected counts after part 1: inline=%d txt=%d huge=%d",
			acc.AttachmentFetchCount("msg-lazy", "att-inline"),
			acc.AttachmentFetchCount("msg-lazy", "att-txt"),
			acc.AttachmentFetchCount("msg-lazy", "att-huge"))
	}

	// Fetching oversized part 4 fails cleanly without corrupting the IMAP session.
	hugeSec := &imap.FetchItemBodySection{Part: []int{4}, Peek: true}
	if _, err := c.Fetch(all, &imap.FetchOptions{BodySection: []*imap.FetchItemBodySection{hugeSec}}).Collect(); err == nil {
		t.Fatal("expected error fetching oversized attachment part 4")
	}
	if err := c.Noop().Wait(); err != nil {
		t.Fatalf("NOOP after failed attachment fetch: %v", err)
	}
}

func TestLazyMessageRFC822AttachmentAndFullAssembly(t *testing.T) {
	b := bridge.NewMemoryBackend()
	acc := bridge.NewMemoryAccount("user@example.org", "pw")
	now := time.Date(2025, 4, 2, 12, 0, 0, 0, time.UTC)

	innerEML := []byte("From: Inner <inner@example.org>\r\n" +
		"To: User <user@example.org>\r\n" +
		"Subject: Forwarded Inner\r\n" +
		"Date: Tue, 14 Nov 2023 22:13:20 +0000\r\n" +
		"Content-Type: text/plain; charset=utf-8\r\n\r\n" +
		"Inner body line 1\r\nInner body line 2\r\n")
	pdfBytes := []byte("%PDF-1.4\nhello\n")

	mc := buildTestLazyMessage(
		t,
		"msg-eml",
		nil,
		[]bridge.AttachmentInfo{
			{ID: "att-eml", Name: "fwd.eml", Size: int64(len(innerEML)), MIMEType: "message/rfc822", Disposition: "attachment"},
			{ID: "att-pdf", Name: "doc.pdf", Size: int64(len(pdfBytes)), MIMEType: "application/pdf", Disposition: "attachment"},
		},
		"<p>Outer text</p>",
	)
	acc.AddLazyMessage(
		bridge.MessageMeta{
			ID:       "msg-eml",
			Subject:  "With Forwarded EML",
			Time:     now,
			Size:     512,
			LabelIDs: []string{bridge.LabelInbox, bridge.LabelAllMail},
		},
		mc,
		map[string][]byte{
			"att-eml": innerEML,
			"att-pdf": pdfBytes,
		},
		nil,
	)

	// Second message with an oversized/failing message/rfc822 attachment must still return valid BODYSTRUCTURE.
	mcBigEML := buildTestLazyMessage(
		t,
		"msg-big-eml",
		nil,
		[]bridge.AttachmentInfo{
			{ID: "att-big-eml", Name: "huge.eml", Size: bridge.DefaultMaxMessageCap + 1024, MIMEType: "message/rfc822", Disposition: "attachment"},
		},
		"<p>Outer text 2</p>",
	)
	acc.AddLazyMessage(
		bridge.MessageMeta{
			ID:       "msg-big-eml",
			Subject:  "With Huge Forwarded EML",
			Time:     now.Add(time.Minute),
			Size:     bridge.DefaultMaxMessageCap + 2048,
			LabelIDs: []string{bridge.LabelInbox, bridge.LabelAllMail},
		},
		mcBigEML,
		nil,
		map[string]error{"att-big-eml": fmt.Errorf("att-big-eml: %w", bridge.ErrMessageTooLarge)},
	)
	b.AddAccount(acc)

	hub := bridge.NewAccountHub(b, bridge.HubOptions{BodyCacheBytes: 64 << 20})
	t.Cleanup(func() { _ = hub.Close() })
	c := startLazyIMAP(t, hub, Options{InsecureAuth: true})
	if err := c.Login("user@example.org", "pw").Wait(); err != nil {
		t.Fatalf("Login: %v", err)
	}
	if _, err := c.Select("INBOX", nil).Wait(); err != nil {
		t.Fatalf("Select: %v", err)
	}

	var all imap.SeqSet
	all.AddRange(1, 0)
	res, err := c.Fetch(all, &imap.FetchOptions{
		UID:           true,
		BodyStructure: &imap.FetchItemBodyStructure{Extended: true},
	}).Collect()
	if err != nil {
		t.Fatalf("Fetch BODYSTRUCTURE: %v", err)
	}
	if len(res) != 2 {
		t.Fatalf("len = %d, want 2", len(res))
	}
	// msg-eml: att-eml was fetched for nested MessageRFC822, but att-pdf was NOT fetched.
	if acc.AttachmentFetchCount("msg-eml", "att-eml") != 1 || acc.AttachmentFetchCount("msg-eml", "att-pdf") != 0 {
		t.Fatalf("unexpected msg-eml att counts: eml=%d pdf=%d",
			acc.AttachmentFetchCount("msg-eml", "att-eml"), acc.AttachmentFetchCount("msg-eml", "att-pdf"))
	}
	mp := res[0].BodyStructure.(*imap.BodyStructureMultiPart)
	emlPart := mp.Children[1].(*imap.BodyStructureSinglePart)
	if emlPart.MessageRFC822 == nil || emlPart.MessageRFC822.Envelope.Subject != "Forwarded Inner" {
		t.Fatalf("unexpected nested MessageRFC822: %#v", emlPart.MessageRFC822)
	}

	// Fetch full BODY[] + RFC822.SIZE on msg-eml: size matches len(BODY[]) and parses identically.
	fullSec := &imap.FetchItemBodySection{Peek: true}
	var seq1 imap.SeqSet
	seq1.AddNum(1)
	fullRes, err := c.Fetch(seq1, &imap.FetchOptions{
		RFC822Size:  true,
		BodySection: []*imap.FetchItemBodySection{fullSec},
	}).Collect()
	if err != nil {
		t.Fatalf("Fetch BODY[]: %v", err)
	}
	rawFull := fullRes[0].FindBodySection(fullSec)
	if fullRes[0].RFC822Size != int64(len(rawFull)) {
		t.Fatalf("RFC822Size=%d != len(BODY[])=%d", fullRes[0].RFC822Size, len(rawFull))
	}
	// Confirm lazy BODYSTRUCTURE matches full-RFC822 ExtractBodyStructure part count.
	fullBS := imapserver.ExtractBodyStructure(bytes.NewReader(rawFull)).(*imap.BodyStructureMultiPart)
	if len(fullBS.Children) != len(mp.Children) {
		t.Fatalf("part count mismatch: lazy=%d full=%d", len(mp.Children), len(fullBS.Children))
	}
}

func TestManyPartialsRunningCapUnknownSizeAndTransientRFC822Error(t *testing.T) {
	// 1. Many small partials of one large attachment: single fetch, exact slices, no backing-array bloat on slow path.
	b := bridge.NewMemoryBackend()
	acc := bridge.NewMemoryAccount("user@example.org", "pw")
	now := time.Date(2025, 4, 3, 12, 0, 0, 0, time.UTC)

	payload1 := bytes.Repeat([]byte("A"), 800)
	payload2 := bytes.Repeat([]byte("B"), 800)
	// Declared Size=0 (omitted) to test unknown-size resolution and running aggregate cap enforcement.
	mcCap := buildTestLazyMessage(
		t,
		"msg-cap",
		nil,
		[]bridge.AttachmentInfo{
			{ID: "a1", Name: "one.bin", Size: 0, MIMEType: "application/octet-stream", Disposition: "attachment"},
			{ID: "a2", Name: "two.bin", Size: 0, MIMEType: "application/octet-stream", Disposition: "attachment"},
		},
		"hi",
	)
	acc.AddLazyMessage(
		bridge.MessageMeta{ID: "msg-cap", Subject: "Cap", Time: now, Size: 200, LabelIDs: []string{bridge.LabelInbox, bridge.LabelAllMail}},
		mcCap,
		map[string][]byte{"a1": payload1, "a2": payload2},
		nil,
	)

	// Message with transient error on message/rfc822 must propagate the error instead of fabricating structure.
	mcTransient := buildTestLazyMessage(
		t,
		"msg-trans",
		nil,
		[]bridge.AttachmentInfo{
			{ID: "att-err", Name: "fwd.eml", Size: 500, MIMEType: "message/rfc822", Disposition: "attachment"},
		},
		"hi",
	)
	acc.AddLazyMessage(
		bridge.MessageMeta{ID: "msg-trans", Subject: "Transient", Time: now.Add(time.Minute), Size: 600, LabelIDs: []string{bridge.LabelInbox, bridge.LabelAllMail}},
		mcTransient,
		nil,
		map[string]error{"att-err": errors.New("upstream 503 temporary")},
	)
	b.AddAccount(acc)

	hub := bridge.NewAccountHub(b, bridge.HubOptions{
		BodyCacheBytes: 64 << 20,
		MaxMessageCap:  1024, // Each 800-byte payload fits individually, but 800+800+hdr > 1024.
	})
	t.Cleanup(func() { _ = hub.Close() })
	c := startLazyIMAP(t, hub, Options{InsecureAuth: true})
	if err := c.Login("user@example.org", "pw").Wait(); err != nil {
		t.Fatalf("Login: %v", err)
	}
	if _, err := c.Select("INBOX", nil).Wait(); err != nil {
		t.Fatalf("Select: %v", err)
	}

	// Cold vs warm BODYSTRUCTURE for unknown-size (Size=0) attachment matches the exact returned literal length.
	var seq1 imap.SeqSet
	seq1.AddNum(1)
	coldRes, err := c.Fetch(seq1, &imap.FetchOptions{
		BodyStructure: &imap.FetchItemBodyStructure{Extended: true},
	}).Collect()
	if err != nil {
		t.Fatalf("cold BODYSTRUCTURE: %v", err)
	}
	coldPart2 := coldRes[0].BodyStructure.(*imap.BodyStructureMultiPart).Children[1].(*imap.BodyStructureSinglePart)
	wantEnc := bridge.EncodeAttachmentBody("application/octet-stream", payload1)
	if coldPart2.Size != uint32(len(wantEnc)) {
		t.Fatalf("cold BODYSTRUCTURE size = %d, want %d", coldPart2.Size, len(wantEnc))
	}

	// Many small partial ranges of part 2 in one FETCH: 0 extra attachment downloads, exact bytes.
	var partialSecs []*imap.FetchItemBodySection
	for off := int64(0); off < int64(len(wantEnc)); off += 64 {
		partialSecs = append(partialSecs, &imap.FetchItemBodySection{
			Part:    []int{2},
			Peek:    true,
			Partial: &imap.SectionPartial{Offset: off, Size: 64},
		})
	}
	partRes, err := c.Fetch(seq1, &imap.FetchOptions{BodySection: partialSecs}).Collect()
	if err != nil {
		t.Fatalf("multi-partial FETCH: %v", err)
	}
	var reassembled []byte
	for _, sec := range partialSecs {
		reassembled = append(reassembled, partRes[0].FindBodySection(sec)...)
	}
	if !bytes.Equal(reassembled, wantEnc) {
		t.Fatalf("reassembled partials len=%d != want len=%d", len(reassembled), len(wantEnc))
	}
	if acc.AttachmentFetchCount("msg-cap", "a1") != 1 {
		t.Fatalf("a1 fetch count = %d, want 1", acc.AttachmentFetchCount("msg-cap", "a1"))
	}

	// Slow-path partial must not retain a large backing array.
	slowOut := extractSinglePartSection(
		[]byte("Content-Type: text/plain\r\nX-Big: "+strings.Repeat("x", 4096)+"\r\n\r\n"),
		wantEnc,
		nil,
		&imap.FetchItemBodySection{
			Part:         []int{2},
			Specifier:    imap.PartSpecifierMIME,
			HeaderFields: []string{"X-Big"},
			Partial:      &imap.SectionPartial{Offset: 0, Size: 8},
		},
	)
	if len(slowOut) != 8 || cap(slowOut) > 256 {
		t.Fatalf("slow partial retained oversized backing array: len=%d cap=%d", len(slowOut), cap(slowOut))
	}

	// Full BODY[] assembly must enforce running actual-byte cap even with declared Size=0 and cached parts.
	fullSec := &imap.FetchItemBodySection{Peek: true}
	if _, err := c.Fetch(seq1, &imap.FetchOptions{BodySection: []*imap.FetchItemBodySection{fullSec}}).Collect(); err == nil {
		t.Fatal("expected full BODY[] assembly to fail running aggregate cap for 2x800B > 1024B")
	}

	// Transient fetch error on message/rfc822 must propagate out of BODYSTRUCTURE (never fabricate).
	var seq2 imap.SeqSet
	seq2.AddNum(2)
	if _, err := c.Fetch(seq2, &imap.FetchOptions{
		BodyStructure: &imap.FetchItemBodyStructure{Extended: true},
	}).Collect(); err == nil {
		t.Fatal("expected transient message/rfc822 error to propagate from BODYSTRUCTURE")
	}
}

func TestOutOfOrderUIDPublicationDoesNotMissUIDFetch(t *testing.T) {
	b := bridge.NewMemoryBackend()
	acc := bridge.NewMemoryAccount("user@example.org", "pw")
	b.AddAccount(acc)

	hub := bridge.NewAccountHub(b, bridge.HubOptions{
		BodyCacheBytes: 16 << 20,
		PollInterval:   time.Hour,
	})
	t.Cleanup(func() { _ = hub.Close() })
	c := startLazyIMAP(t, hub, Options{InsecureAuth: true})
	if err := c.Login("user@example.org", "pw").Wait(); err != nil {
		t.Fatalf("Login: %v", err)
	}
	if _, err := c.Select("INBOX", nil).Wait(); err != nil {
		t.Fatalf("Select empty INBOX: %v", err)
	}

	// Simulate APPEND pre-reserving UID 1 for msg-A before event publication, then B arriving before A.
	active, err := hub.Login(t.Context(), "user@example.org", "pw")
	if err != nil {
		t.Fatalf("hub.Login: %v", err)
	}
	uids, _, err := active.UIDs().AssignBatch(bridge.LabelInbox, []string{"msg-A"})
	if err != nil || len(uids) != 1 || uids[0] != 1 {
		t.Fatalf("AssignBatch(msg-A) = (%v, %v)", uids, err)
	}

	now := time.Date(2025, 4, 4, 12, 0, 0, 0, time.UTC)
	metaB := bridge.MessageMeta{ID: "msg-B", Subject: "B", Time: now, Size: 10, LabelIDs: []string{bridge.LabelInbox, bridge.LabelAllMail}}
	metaA := bridge.MessageMeta{ID: "msg-A", Subject: "A", Time: now.Add(time.Second), Size: 10, LabelIDs: []string{bridge.LabelInbox, bridge.LabelAllMail}}
	if err := active.ApplyEvents([]bridge.MessageEvent{{ID: "msg-B", Action: bridge.EventCreate, Meta: &metaB}}, nil); err != nil {
		t.Fatalf("ApplyEvents(B): %v", err)
	}
	if err := active.ApplyEvents([]bridge.MessageEvent{{ID: "msg-A", Action: bridge.EventCreate, Meta: &metaA}}, nil); err != nil {
		t.Fatalf("ApplyEvents(A): %v", err)
	}
	// Trigger NOOP so the client session learns about both arrivals ([seq1=UID2, seq2=UID1]).
	if err := c.Noop().Wait(); err != nil {
		t.Fatalf("NOOP: %v", err)
	}

	var u1 imap.UIDSet
	u1.AddNum(1)
	res, err := c.Fetch(u1, &imap.FetchOptions{UID: true}).Collect()
	if err != nil {
		t.Fatalf("UID FETCH 1: %v", err)
	}
	if len(res) != 1 || res[0].UID != 1 || res[0].SeqNum != 2 {
		t.Fatalf("UID FETCH 1 = %+v, want 1 match with UID=1 SeqNum=2", res)
	}

	// Mark both messages \Deleted and issue UID EXPUNGE *: must expunge max UID (UID 2, seq 1), not last row (UID 1).
	var allSeq imap.SeqSet
	allSeq.AddRange(1, 2)
	if err := c.Store(allSeq, &imap.StoreFlags{
		Op:     imap.StoreFlagsAdd,
		Silent: true,
		Flags:  []imap.Flag{imap.FlagDeleted},
	}, nil).Close(); err != nil {
		t.Fatalf("Store \\Deleted: %v", err)
	}
	var starUID imap.UIDSet
	starUID.AddRange(0, 0)
	if err := c.UIDExpunge(starUID).Close(); err != nil {
		t.Fatalf("UID EXPUNGE *: %v", err)
	}
	var allAfter imap.SeqSet
	allAfter.AddRange(1, 0)
	rem, err := c.Fetch(allAfter, &imap.FetchOptions{UID: true}).Collect()
	if err != nil {
		t.Fatalf("Fetch after UID EXPUNGE *: %v", err)
	}
	if len(rem) != 1 || rem[0].UID != 1 {
		t.Fatalf("remaining after UID EXPUNGE * = %+v, want only UID 1 surviving", rem)
	}
}

func TestOverlappingFetchSectionsSingleAttachmentDownloadUnderTinyCache(t *testing.T) {
	b := bridge.NewMemoryBackend()
	acc := bridge.NewMemoryAccount("user@example.org", "pw")
	now := time.Date(2025, 4, 5, 12, 0, 0, 0, time.UTC)

	inlineBytes := bytes.Repeat([]byte("I"), 800)
	regBytes := bytes.Repeat([]byte("R"), 800)
	mc := buildTestLazyMessage(
		t,
		"msg-overlap",
		[]bridge.AttachmentInfo{
			{ID: "att-in", Name: "in.bin", Size: int64(len(inlineBytes)), MIMEType: "application/octet-stream", Disposition: "inline", Inline: true},
		},
		[]bridge.AttachmentInfo{
			{ID: "att-reg", Name: "reg.bin", Size: int64(len(regBytes)), MIMEType: "application/octet-stream", Disposition: "attachment"},
		},
		"<p>overlap body</p>",
	)
	acc.AddLazyMessage(
		bridge.MessageMeta{ID: "msg-overlap", Subject: "Overlap", Time: now, Size: 2500, LabelIDs: []string{bridge.LabelInbox, bridge.LabelAllMail}},
		mc,
		map[string][]byte{"att-in": inlineBytes, "att-reg": regBytes},
		nil,
	)
	b.AddAccount(acc)

	// Cache smaller than the encoded attachments so BodyCache cannot mask duplicate downloads.
	hub := bridge.NewAccountHub(b, bridge.HubOptions{BodyCacheBytes: 128})
	t.Cleanup(func() { _ = hub.Close() })
	c := startLazyIMAP(t, hub, Options{InsecureAuth: true})
	if err := c.Login("user@example.org", "pw").Wait(); err != nil {
		t.Fatalf("Login: %v", err)
	}
	if _, err := c.Select("INBOX", nil).Wait(); err != nil {
		t.Fatalf("Select: %v", err)
	}

	var seq1 imap.SeqSet
	seq1.AddNum(1)

	// Case 1: BODY.PEEK[] + BODY.PEEK[2] + BODY.PEEK[1.2] + BODYSTRUCTURE together -> 1 fetch per attachment.
	fullSec := &imap.FetchItemBodySection{Peek: true}
	part2Sec := &imap.FetchItemBodySection{Part: []int{2}, Peek: true}
	part12Sec := &imap.FetchItemBodySection{Part: []int{1, 2}, Peek: true}
	res, err := c.Fetch(seq1, &imap.FetchOptions{
		BodyStructure: &imap.FetchItemBodyStructure{Extended: true},
		BodySection:   []*imap.FetchItemBodySection{fullSec, part2Sec, part12Sec},
	}).Collect()
	if err != nil {
		t.Fatalf("overlapping full FETCH: %v", err)
	}
	if !bytes.Equal(res[0].FindBodySection(part2Sec), bridge.EncodeAttachmentBody("application/octet-stream", regBytes)) {
		t.Fatal("part 2 payload mismatch in overlapping full FETCH")
	}
	if !bytes.Equal(res[0].FindBodySection(part12Sec), bridge.EncodeAttachmentBody("application/octet-stream", inlineBytes)) {
		t.Fatal("part 1.2 payload mismatch in overlapping full FETCH")
	}
	if acc.AttachmentFetchCount("msg-overlap", "att-in") != 1 || acc.AttachmentFetchCount("msg-overlap", "att-reg") != 1 {
		t.Fatalf("overlapping full FETCH counts: in=%d reg=%d, want 1 and 1",
			acc.AttachmentFetchCount("msg-overlap", "att-in"), acc.AttachmentFetchCount("msg-overlap", "att-reg"))
	}

	// Case 2: BODY.PEEK[1] + BODY.PEEK[1.2] + BODYSTRUCTURE together -> only +1 fetch for att-in, 0 for att-reg.
	part1Sec := &imap.FetchItemBodySection{Part: []int{1}, Peek: true}
	res2, err := c.Fetch(seq1, &imap.FetchOptions{
		BodyStructure: &imap.FetchItemBodyStructure{Extended: true},
		BodySection:   []*imap.FetchItemBodySection{part1Sec, part12Sec},
	}).Collect()
	if err != nil {
		t.Fatalf("overlapping related FETCH: %v", err)
	}
	if !bytes.Equal(res2[0].FindBodySection(part12Sec), bridge.EncodeAttachmentBody("application/octet-stream", inlineBytes)) {
		t.Fatal("part 1.2 payload mismatch in overlapping related FETCH")
	}
	if acc.AttachmentFetchCount("msg-overlap", "att-in") != 2 || acc.AttachmentFetchCount("msg-overlap", "att-reg") != 1 {
		t.Fatalf("overlapping related FETCH counts: in=%d reg=%d, want 2 and 1",
			acc.AttachmentFetchCount("msg-overlap", "att-in"), acc.AttachmentFetchCount("msg-overlap", "att-reg"))
	}
}

func TestResolveUIDSetBinarySearchParity(t *testing.T) {
	uids := []imap.UID{3, 7, 10, 11, 25, 42, 100, 101, 500}
	msgs := make([]bridge.FolderMsg, len(uids))
	for i, u := range uids {
		msgs[i] = bridge.FolderMsg{
			UID:  u,
			Meta: bridge.MessageMeta{ID: fmt.Sprintf("m-%d", u)},
		}
	}

	mbView := bridge.NewMailboxView(uint32(len(msgs) - 1)) // hide last msg (UID 500) from client view
	sessView := mbView.NewSession()
	defer sessView.Close()

	cases := []struct {
		name string
		set  imap.UIDSet
	}{
		{"single hit", imap.UIDSet{{Start: 25, Stop: 25}}},
		{"single miss", imap.UIDSet{{Start: 26, Stop: 26}}},
		{"reversed range", imap.UIDSet{{Start: 100, Stop: 10}}},
		{"unsorted overlapping", imap.UIDSet{{Start: 40, Stop: 200}, {Start: 5, Stop: 50}, {Start: 10, Stop: 11}}},
		{"star only", imap.UIDSet{{Start: 0, Stop: 0}}},
		{"open end", imap.UIDSet{{Start: 42, Stop: 0}}},
		{"open start", imap.UIDSet{{Start: 0, Stop: 42}}},
		{"below min", imap.UIDSet{{Start: 1, Stop: 2}}},
		{"above max", imap.UIDSet{{Start: 600, Stop: 900}}},
		{"max uint32", imap.UIDSet{{Start: 100, Stop: imap.UID(math.MaxUint32)}}},
	}

	maxUID := msgs[len(msgs)-1].UID
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := resolveNumSetLocked(tc.set, msgs, true, sessView)
			var gotUIDs []imap.UID
			for _, rm := range got {
				gotUIDs = append(gotUIDs, rm.uid)
			}

			var wantUIDs []imap.UID
			for i, m := range msgs {
				if !uidSetContains(tc.set, m.UID, maxUID) {
					continue
				}
				if sessView.EncodeSeqNum(uint32(i+1)) == 0 {
					continue
				}
				wantUIDs = append(wantUIDs, m.UID)
			}

			if !slices.Equal(gotUIDs, wantUIDs) {
				t.Fatalf("resolveNumSetLocked(%v) = %v, want %v", tc.set, gotUIDs, wantUIDs)
			}
		})
	}

	// Silence unused import check when imapclient is referenced indirectly via startTestIMAP.
	var _ *imapclient.Client
}
