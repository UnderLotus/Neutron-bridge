package proton

import (
	"bytes"
	"encoding/base64"
	"errors"
	"strings"
	"testing"

	"github.com/ProtonMail/gluon/rfc822"
	goproton "github.com/ProtonMail/go-proton-api"
	"github.com/ProtonMail/gopenpgp/v2/crypto"
	"github.com/emersion/go-imap/v2"
	"github.com/emersion/go-imap/v2/imapserver"

	"github.com/UnderLotus/Neutron-bridge/internal/bridge"
)

func testPGPKeyRing(t *testing.T) *crypto.KeyRing {
	t.Helper()
	key, err := crypto.GenerateKey("Test User", "test@proton.me", "x25519", 0)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	kr, err := crypto.NewKeyRing(key)
	if err != nil {
		t.Fatalf("NewKeyRing: %v", err)
	}
	return kr
}

func encryptBody(t *testing.T, kr *crypto.KeyRing, plain string) string {
	t.Helper()
	enc, err := kr.Encrypt(crypto.NewPlainMessageFromString(plain), nil)
	if err != nil {
		t.Fatalf("Encrypt body: %v", err)
	}
	armored, err := enc.GetArmored()
	if err != nil {
		t.Fatalf("GetArmored: %v", err)
	}
	return armored
}

func encryptSplitAtt(t *testing.T, kr *crypto.KeyRing, plain []byte) (keyPacketsB64 string, dataPacket []byte) {
	t.Helper()
	enc, err := kr.Encrypt(crypto.NewPlainMessage(plain), nil)
	if err != nil {
		t.Fatalf("Encrypt att: %v", err)
	}
	split, err := enc.SplitMessage()
	if err != nil {
		t.Fatalf("SplitMessage: %v", err)
	}
	return base64.StdEncoding.EncodeToString(split.KeyPacket), split.DataPacket
}

func TestBuildMessageContentParityWithGoProtonAPI(t *testing.T) {
	kr := testPGPKeyRing(t)

	bodyHTML := "<html><body><p>Hello lazy world = café</p><img src=\"cid:logo@example.org\"></body></html>"
	inlinePNG := bytes.Repeat([]byte{0x89, 'P', 'N', 'G', 0x0d, 0x0a, 0x1a, 0x0a}, 12)
	pdfBytes := []byte("%PDF-1.4\n%binary-payload-1234567890\n%%EOF\n")
	txtBytes := []byte("line1\nline2\n" + strings.Repeat("a", 120) + "\n")

	kpInline, dpInline := encryptSplitAtt(t, kr, inlinePNG)
	kpPDF, dpPDF := encryptSplitAtt(t, kr, pdfBytes)
	kpTXT, dpTXT := encryptSplitAtt(t, kr, txtBytes)

	msg := goproton.Message{
		MessageMetadata: goproton.MessageMetadata{
			ID:        "msg-parity",
			AddressID: "addr-1",
			Time:      1700000000,
		},
		Header: "From: Alice <alice@example.org>\r\n" +
			"To: Bob <bob@proton.me>\r\n" +
			"Subject: Parity Test\r\n" +
			"Date: Tue, 14 Nov 2023 22:13:20 +0000\r\n" +
			"Message-ID: <parity@example.org>\r\n" +
			"In-Reply-To: <parent@example.org>\r\n" +
			"References: <root@example.org> <parent@example.org>\r\n\r\n",
		Body:     encryptBody(t, kr, bodyHTML),
		MIMEType: rfc822.TextHTML,
		Attachments: []goproton.Attachment{
			{
				ID:          "att-inline",
				Name:        "logo.png",
				Size:        int64(len(inlinePNG)),
				MIMEType:    "image/png",
				Disposition: goproton.InlineDisposition,
				Headers: goproton.Headers{
					Order:  []string{"Content-Id"},
					Values: map[string][]string{"Content-Id": {"<logo@example.org>"}},
				},
				KeyPackets: kpInline,
			},
			{
				ID:          "att-pdf",
				Name:        "report.pdf",
				Size:        int64(len(pdfBytes)),
				MIMEType:    "application/pdf",
				Disposition: goproton.AttachmentDisposition,
				KeyPackets:  kpPDF,
			},
			{
				ID:          "att-txt",
				Name:        "notes.txt",
				Size:        int64(len(txtBytes)),
				MIMEType:    "text/plain",
				Disposition: goproton.AttachmentDisposition,
				KeyPackets:  kpTXT,
			},
		},
	}

	refRaw, err := goproton.BuildRFC822(kr, msg, map[string][]byte{
		"att-inline": dpInline,
		"att-pdf":    dpPDF,
		"att-txt":    dpTXT,
	})
	if err != nil {
		t.Fatalf("goproton.BuildRFC822: %v", err)
	}

	mc, err := buildMessageContent(kr, msg, DefaultMaxMessageCap)
	if err != nil {
		t.Fatalf("buildMessageContent: %v", err)
	}
	if mc.FullRFC822 != nil {
		t.Fatal("expected structured lazy MessageContent for message with attachments")
	}
	if len(mc.InlineAtts) != 1 || len(mc.RegularAtts) != 2 {
		t.Fatalf("inline=%d regular=%d, want 1 and 2", len(mc.InlineAtts), len(mc.RegularAtts))
	}

	assembled, err := bridge.AssembleFullRFC822(
		mc,
		[][]byte{bridge.EncodeAttachmentBody("image/png", inlinePNG)},
		[][]byte{
			bridge.EncodeAttachmentBody("application/pdf", pdfBytes),
			bridge.EncodeAttachmentBody("text/plain", txtBytes),
		},
	)
	if err != nil {
		t.Fatalf("AssembleFullRFC822: %v", err)
	}

	refBS := imapserver.ExtractBodyStructure(bytes.NewReader(refRaw))
	gotBS := imapserver.ExtractBodyStructure(bytes.NewReader(assembled))
	assertBodyStructureMatch(t, refBS, gotBS)

	for _, part := range [][]int{{1, 1}, {1, 2}, {2}, {3}} {
		sec := &imap.FetchItemBodySection{Part: part}
		want := imapserver.ExtractBodySection(bytes.NewReader(refRaw), sec)
		got := imapserver.ExtractBodySection(bytes.NewReader(assembled), sec)
		if !bytes.Equal(want, got) {
			t.Errorf("part %v mismatch:\nwant %q\ngot  %q", part, want, got)
		}
	}

	// Verify deterministic MIME identity across cache eviction / reload.
	mc2, err := buildMessageContent(kr, msg, DefaultMaxMessageCap)
	if err != nil {
		t.Fatalf("second buildMessageContent: %v", err)
	}
	if mc.MixedBoundary != mc2.MixedBoundary || mc.RelatedBoundary != mc2.RelatedBoundary || !bytes.Equal(mc.HeaderBytes, mc2.HeaderBytes) {
		t.Fatalf("non-deterministic MIME identity across reloads: bdy=(%q vs %q) rel=(%q vs %q)",
			mc.MixedBoundary, mc2.MixedBoundary, mc.RelatedBoundary, mc2.RelatedBoundary)
	}

	// Verify >25 MiB attachment does NOT fail buildMessageContent.
	msg.Attachments[1].Size = DefaultMaxMessageCap + 1024
	if _, err := buildMessageContent(kr, msg, DefaultMaxMessageCap); err != nil {
		t.Fatalf("buildMessageContent should allow oversized attachments until downloaded: %v", err)
	}
}

func TestBuildMessageContentSelfContainedPaths(t *testing.T) {
	kr := testPGPKeyRing(t)

	// 0-attachment message returns FullRFC822 directly.
	plainMsg := goproton.Message{
		MessageMetadata: goproton.MessageMetadata{ID: "msg-0", AddressID: "addr-1", Time: 1700000000},
		Header:          "From: a@b.c\r\nSubject: Plain\r\nDate: Tue, 14 Nov 2023 22:13:20 +0000\r\n\r\n",
		Body:            encryptBody(t, kr, "no attachments here"),
		MIMEType:        rfc822.TextPlain,
	}
	mc, err := buildMessageContent(kr, plainMsg, DefaultMaxMessageCap)
	if err != nil {
		t.Fatalf("buildMessageContent(0 atts): %v", err)
	}
	if mc.FullRFC822 == nil {
		t.Fatal("expected FullRFC822 for 0-attachment message")
	}
	mcAgain, err := buildMessageContent(kr, plainMsg, DefaultMaxMessageCap)
	if err != nil {
		t.Fatalf("second buildMessageContent(0 atts): %v", err)
	}
	if !bytes.Equal(mc.FullRFC822, mcAgain.FullRFC822) {
		t.Fatal("0-attachment FullRFC822 changed across reloads")
	}

	// Oversized message body itself still fails cap check.
	if _, err := buildMessageContent(kr, plainMsg, 10); !errors.Is(err, bridge.ErrMessageTooLarge) {
		t.Fatalf("expected ErrMessageTooLarge when header+body exceeds maxCap, got %v", err)
	}
}

func assertBodyStructureMatch(t *testing.T, want, got imap.BodyStructure) {
	t.Helper()
	switch w := want.(type) {
	case *imap.BodyStructureMultiPart:
		g, ok := got.(*imap.BodyStructureMultiPart)
		if !ok {
			t.Fatalf("got %T, want *BodyStructureMultiPart", got)
		}
		if w.Subtype != g.Subtype || len(w.Children) != len(g.Children) {
			t.Fatalf("multipart mismatch: want (%s, %d children), got (%s, %d children)",
				w.Subtype, len(w.Children), g.Subtype, len(g.Children))
		}
		for i := range w.Children {
			assertBodyStructureMatch(t, w.Children[i], g.Children[i])
		}
	case *imap.BodyStructureSinglePart:
		g, ok := got.(*imap.BodyStructureSinglePart)
		if !ok {
			t.Fatalf("got %T, want *BodyStructureSinglePart", got)
		}
		if w.Type != g.Type || w.Subtype != g.Subtype || w.ID != g.ID ||
			!strings.EqualFold(w.Encoding, g.Encoding) || w.Size != g.Size {
			t.Errorf("single part mismatch:\nwant %+v\ngot  %+v", w, g)
		}
		if (w.Text == nil) != (g.Text == nil) || (w.Text != nil && w.Text.NumLines != g.Text.NumLines) {
			t.Errorf("text lines mismatch: want %+v, got %+v", w.Text, g.Text)
		}
	default:
		t.Fatalf("unexpected BodyStructure type %T", want)
	}
}
