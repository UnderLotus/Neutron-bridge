package bridge

import (
	"bytes"
	"encoding/base64"
	"fmt"
	"mime"
	"strings"

	gomessage "github.com/emersion/go-message"
	"github.com/emersion/go-message/textproto"
)

const base64LineLen = 76

// IsEmbeddedRFC822 reports whether a MIME type is an embedded RFC822 message
// (sent unencoded rather than base64, matching go-proton-api BuildRFC822).
func IsEmbeddedRFC822(mimeType string) bool {
	mt := strings.ToLower(strings.TrimSpace(mimeType))
	return mt == "message/rfc822" || mt == "message/global"
}

// Base64EncodedSize returns the exact byte length produced by EncodeBase64Wrapped
// for rawSize input bytes (76-char lines separated by CRLF, no trailing CRLF).
func Base64EncodedSize(rawSize int64) int64 {
	if rawSize <= 0 {
		return 0
	}
	b64Len := ((rawSize + 2) / 3) * 4
	breaks := (b64Len - 1) / base64LineLen
	return b64Len + breaks*2
}

// Base64NumLines returns the number of LF bytes in EncodeBase64Wrapped output,
// matching imapserver.ExtractBodyStructure's bytes.Count(body, "\n") count.
func Base64NumLines(rawSize int64) int64 {
	if rawSize <= 0 {
		return 0
	}
	b64Len := ((rawSize + 2) / 3) * 4
	return (b64Len - 1) / base64LineLen
}

// EncodeAttachmentBody encodes raw decrypted attachment bytes for MIME transport.
func EncodeAttachmentBody(mimeType string, plain []byte) []byte {
	if IsEmbeddedRFC822(mimeType) {
		return plain
	}
	return encodeBase64Wrapped(plain)
}

// DecodedAttachmentSize returns the exact unencoded payload byte count of an
// encoded attachment body produced by EncodeAttachmentBody.
func DecodedAttachmentSize(mimeType string, enc []byte) int64 {
	if IsEmbeddedRFC822(mimeType) {
		return int64(len(enc))
	}
	var b64Chars int64
	var pad int64
	for _, b := range enc {
		if b == '\r' || b == '\n' {
			continue
		}
		b64Chars++
		if b == '=' {
			pad++
		}
	}
	if b64Chars == 0 {
		return 0
	}
	decoded := (b64Chars/4)*3 - pad
	if decoded < 0 {
		return 0
	}
	return decoded
}

func encodeBase64Wrapped(plain []byte) []byte {
	if len(plain) == 0 {
		return nil
	}
	encodedLen := base64.StdEncoding.EncodedLen(len(plain))
	b64 := make([]byte, encodedLen)
	base64.StdEncoding.Encode(b64, plain)

	breaks := (encodedLen - 1) / base64LineLen
	out := make([]byte, 0, encodedLen+breaks*2)
	for off := 0; off < encodedLen; off += base64LineLen {
		if off > 0 {
			out = append(out, '\r', '\n')
		}
		end := min(off+base64LineLen, encodedLen)
		out = append(out, b64[off:end]...)
	}
	return out
}

// BuildAttachmentPartHeader formats the MIME header block (ending with \r\n\r\n)
// matching go-proton-api's getAttachmentPartHeader.
func BuildAttachmentPartHeader(att AttachmentInfo, extraOrder []string, extraValues map[string][]string) ([]byte, error) {
	var header gomessage.Header
	for _, key := range extraOrder {
		for _, val := range extraValues[key] {
			header.Add(key, val)
		}
	}

	mimeType := strings.TrimSpace(att.MIMEType)
	if mimeType == "" {
		mimeType = "application/octet-stream"
	}
	disp := strings.TrimSpace(att.Disposition)
	if disp == "" {
		if att.Inline {
			disp = "inline"
		} else {
			disp = "attachment"
		}
	}
	encName := mime.QEncoding.Encode("utf-8", att.Name)
	header.SetContentType(mimeType, map[string]string{"name": encName})
	header.SetContentDisposition(disp, map[string]string{"filename": encName})
	if !IsEmbeddedRFC822(mimeType) {
		header.Set("Content-Transfer-Encoding", "base64")
	} else {
		header.Del("Content-Transfer-Encoding")
	}

	var buf bytes.Buffer
	if err := textproto.WriteHeader(&buf, header.Header); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

func RelatedHeaderBytes(boundary string) []byte {
	var header gomessage.Header
	header.SetContentType("multipart/related", map[string]string{"boundary": boundary})
	var buf bytes.Buffer
	_ = textproto.WriteHeader(&buf, header.Header)
	return buf.Bytes()
}

// AssembleRelatedBody writes the body of the multipart/related part (without its
// own Content-Type header), combining the text body and already-encoded inline parts.
func AssembleRelatedBody(mc *MessageContent, inlineEncoded [][]byte) []byte {
	var buf bytes.Buffer
	writePart := func(hdr, body []byte, first bool) {
		if !first {
			buf.WriteString("\r\n")
		}
		buf.WriteString("--")
		buf.WriteString(mc.RelatedBoundary)
		buf.WriteString("\r\n")
		buf.Write(hdr)
		buf.Write(body)
	}

	writePart(mc.TextHeaderBytes, mc.TextEncodedBody, true)
	for i, att := range mc.InlineAtts {
		writePart(att.HeaderBytes, inlineEncoded[i], false)
	}
	buf.WriteString("\r\n--")
	buf.WriteString(mc.RelatedBoundary)
	buf.WriteString("--\r\n")
	return buf.Bytes()
}

// AssembleFullRFC822 writes the complete multipart/mixed RFC822 message from
// structured MessageContent and already-encoded attachment payloads.
func AssembleFullRFC822(mc *MessageContent, inlineEncoded, regularEncoded [][]byte) ([]byte, error) {
	if mc.FullRFC822 != nil {
		return mc.FullRFC822, nil
	}
	if len(inlineEncoded) != len(mc.InlineAtts) || len(regularEncoded) != len(mc.RegularAtts) {
		return nil, fmt.Errorf("attachment payload count mismatch for message %s", mc.ID)
	}

	var buf bytes.Buffer
	buf.Write(mc.HeaderBytes)

	writeMixedPart := func(hdr, body []byte, first bool) {
		if !first {
			buf.WriteString("\r\n")
		}
		buf.WriteString("--")
		buf.WriteString(mc.MixedBoundary)
		buf.WriteString("\r\n")
		buf.Write(hdr)
		buf.Write(body)
	}

	if len(mc.InlineAtts) > 0 {
		relBody := AssembleRelatedBody(mc, inlineEncoded)
		writeMixedPart(RelatedHeaderBytes(mc.RelatedBoundary), relBody, true)
	} else {
		writeMixedPart(mc.TextHeaderBytes, mc.TextEncodedBody, true)
	}

	for i, att := range mc.RegularAtts {
		writeMixedPart(att.HeaderBytes, regularEncoded[i], false)
	}
	buf.WriteString("\r\n--")
	buf.WriteString(mc.MixedBoundary)
	buf.WriteString("--\r\n")
	return buf.Bytes(), nil
}
