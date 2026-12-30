package imap

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"io"
	"math"
	"strings"

	"github.com/emersion/go-imap/v2"
	"github.com/emersion/go-imap/v2/imapserver"
	gomessage "github.com/emersion/go-message"
	"github.com/emersion/go-message/textproto"

	"github.com/UnderLotus/Neutron-bridge/internal/bridge"
)

type prefetchedMessage struct {
	mc      *bridge.MessageContent
	fullRaw []byte
	relRaw  []byte
	atts    map[string][]byte
	bs      imap.BodyStructure
}

func preflightFetch(ctx context.Context, acc *bridge.ActiveAccount, msgID string, options *imap.FetchOptions) (*prefetchedMessage, error) {
	mc, err := acc.FetchMessage(ctx, msgID)
	if err != nil {
		return nil, err
	}
	pf := &prefetchedMessage{mc: mc}

	if mc.FullRFC822 != nil {
		pf.fullRaw = mc.FullRFC822
		if options.BodyStructure != nil {
			pf.bs = imapserver.ExtractBodyStructure(bytes.NewReader(mc.FullRFC822))
		}
		return pf, nil
	}

	wantsFull := false
	wantsRelated := false
	for _, sec := range options.BodySection {
		if sectionNeedsFullMessage(sec) {
			wantsFull = true
			break
		}
		if len(mc.InlineAtts) > 0 && len(sec.Part) == 1 && sec.Part[0] == 1 && sec.Specifier != imap.PartSpecifierMIME {
			wantsRelated = true
		}
	}
	if wantsFull {
		fullRaw, err := acc.AssembleFullRFC822(ctx, mc)
		if err != nil {
			return nil, err
		}
		pf.fullRaw = fullRaw
		if options.BodyStructure != nil {
			pf.bs = imapserver.ExtractBodyStructure(bytes.NewReader(pf.fullRaw))
		}
		return pf, nil
	}
	if wantsRelated {
		relRaw, err := acc.AssembleRelated(ctx, mc)
		if err != nil {
			return nil, err
		}
		pf.relRaw = relRaw
	}

	if options.BodyStructure != nil {
		bs, err := extractBodyStructureLazy(ctx, acc, mc, pf)
		if err != nil {
			return nil, err
		}
		pf.bs = bs
	}

	for _, sec := range options.BodySection {
		if len(sec.Part) == 0 {
			continue
		}
		first := sec.Part[0]
		rest := sec.Part[1:]
		if first == 1 && len(mc.InlineAtts) > 0 {
			if pf.relRaw != nil || len(rest) == 0 {
				continue
			}
			sub := rest[0]
			if sub >= 2 && sub-2 < len(mc.InlineAtts) {
				if len(rest) == 1 && sec.Specifier == imap.PartSpecifierMIME {
					continue
				}
				if _, err := pf.ensureAttachment(ctx, acc, mc.InlineAtts[sub-2]); err != nil {
					return nil, err
				}
			}
			continue
		}
		regIdx := first - 2
		if regIdx >= 0 && regIdx < len(mc.RegularAtts) {
			if len(rest) == 0 && sec.Specifier == imap.PartSpecifierMIME {
				continue
			}
			if _, err := pf.ensureAttachment(ctx, acc, mc.RegularAtts[regIdx]); err != nil {
				return nil, err
			}
		}
	}

	return pf, nil
}

func (pf *prefetchedMessage) ensureAttachment(ctx context.Context, acc *bridge.ActiveAccount, att bridge.AttachmentInfo) ([]byte, error) {
	if enc, ok := pf.atts[att.ID]; ok {
		return enc, nil
	}
	enc, err := acc.FetchAttachmentEncoded(ctx, pf.mc, att)
	if err != nil {
		return nil, err
	}
	if pf.atts == nil {
		pf.atts = make(map[string][]byte)
	}
	pf.atts[att.ID] = enc
	return enc, nil
}

func (pf *prefetchedMessage) extractSection(sec *imap.FetchItemBodySection) []byte {
	mc := pf.mc
	if pf.fullRaw != nil {
		if len(sec.Part) == 0 && sec.Specifier == imap.PartSpecifierNone {
			return applyPartial(pf.fullRaw, sec.Partial)
		}
		return shrinkIfPartial(imapserver.ExtractBodySection(bytes.NewReader(pf.fullRaw), sec), sec.Partial)
	}

	if len(sec.Part) == 0 {
		return shrinkIfPartial(imapserver.ExtractBodySection(bytes.NewReader(mc.HeaderBytes), sec), sec.Partial)
	}

	first := sec.Part[0]
	rest := sec.Part[1:]
	if first < 1 {
		return nil
	}

	if first == 1 {
		if len(mc.InlineAtts) == 0 {
			return extractSinglePartSection(mc.TextHeaderBytes, mc.TextEncodedBody, rest, sec)
		}
		if pf.relRaw != nil {
			relHdr := bridge.RelatedHeaderBytes(mc.RelatedBoundary)
			if len(rest) == 0 && sec.Specifier == imap.PartSpecifierMIME {
				return extractSinglePartSection(relHdr, nil, nil, sec)
			}
			return extractSinglePartSection(relHdr, pf.relRaw, rest, sec)
		}
		if len(rest) == 0 {
			relHdr := bridge.RelatedHeaderBytes(mc.RelatedBoundary)
			return extractSinglePartSection(relHdr, nil, nil, sec)
		}
		sub := rest[0]
		subRest := rest[1:]
		if sub == 1 {
			return extractSinglePartSection(mc.TextHeaderBytes, mc.TextEncodedBody, subRest, sec)
		}
		if sub >= 2 && sub-2 < len(mc.InlineAtts) {
			att := mc.InlineAtts[sub-2]
			if len(subRest) == 0 && sec.Specifier == imap.PartSpecifierMIME {
				return extractSinglePartSection(att.HeaderBytes, nil, nil, sec)
			}
			return extractSinglePartSection(att.HeaderBytes, pf.atts[att.ID], subRest, sec)
		}
		return nil
	}

	regIdx := first - 2
	if regIdx >= 0 && regIdx < len(mc.RegularAtts) {
		att := mc.RegularAtts[regIdx]
		if len(rest) == 0 && sec.Specifier == imap.PartSpecifierMIME {
			return extractSinglePartSection(att.HeaderBytes, nil, nil, sec)
		}
		return extractSinglePartSection(att.HeaderBytes, pf.atts[att.ID], rest, sec)
	}
	return nil
}

func extractEnvelopeFromContent(mc *bridge.MessageContent, meta bridge.MessageMeta) *imap.Envelope {
	if mc == nil {
		return envelopeFromMeta(meta)
	}
	if mc.FullRFC822 != nil {
		return extractEnvelopeOrFallback(mc.FullRFC822, meta)
	}
	return extractEnvelopeOrFallback(mc.HeaderBytes, meta)
}

func extractBodyStructureLazy(ctx context.Context, acc *bridge.ActiveAccount, mc *bridge.MessageContent, pf *prefetchedMessage) (imap.BodyStructure, error) {
	if mc.FullRFC822 != nil {
		return imapserver.ExtractBodyStructure(bytes.NewReader(mc.FullRFC822)), nil
	}

	rootRawHdr, err := textproto.ReadHeader(bufio.NewReader(bytes.NewReader(mc.HeaderBytes)))
	if err != nil {
		return nil, err
	}
	rootHdr := gomessage.Header{Header: rootRawHdr}
	_, rootParams, _ := rootHdr.ContentType()
	if rootParams == nil {
		rootParams = map[string]string{"boundary": mc.MixedBoundary}
	}

	textBS := imapserver.ExtractBodyStructure(io.MultiReader(
		bytes.NewReader(mc.TextHeaderBytes),
		bytes.NewReader(mc.TextEncodedBody),
	))

	var children []imap.BodyStructure
	if len(mc.InlineAtts) > 0 {
		if pf.relRaw != nil {
			relBS := imapserver.ExtractBodyStructure(io.MultiReader(
				bytes.NewReader(bridge.RelatedHeaderBytes(mc.RelatedBoundary)),
				bytes.NewReader(pf.relRaw),
			))
			children = append(children, relBS)
		} else {
			relChildren := make([]imap.BodyStructure, 0, 1+len(mc.InlineAtts))
			relChildren = append(relChildren, textBS)
			for _, att := range mc.InlineAtts {
				bs, err := attachmentBodyStructure(ctx, acc, mc, pf, att)
				if err != nil {
					return nil, err
				}
				relChildren = append(relChildren, bs)
			}
			children = append(children, &imap.BodyStructureMultiPart{
				Subtype:  "related",
				Children: relChildren,
				Extended: &imap.BodyStructureMultiPartExt{
					Params: map[string]string{"boundary": mc.RelatedBoundary},
				},
			})
		}
	} else {
		children = append(children, textBS)
	}

	for _, att := range mc.RegularAtts {
		bs, err := attachmentBodyStructure(ctx, acc, mc, pf, att)
		if err != nil {
			return nil, err
		}
		children = append(children, bs)
	}

	return &imap.BodyStructureMultiPart{
		Subtype:  "mixed",
		Children: children,
		Extended: &imap.BodyStructureMultiPartExt{
			Params:      rootParams,
			Disposition: headerDisposition(rootHdr),
			Language:    headerLanguage(rootHdr),
			Location:    rootHdr.Get("Content-Location"),
		},
	}, nil
}

func attachmentBodyStructure(ctx context.Context, acc *bridge.ActiveAccount, mc *bridge.MessageContent, pf *prefetchedMessage, att bridge.AttachmentInfo) (imap.BodyStructure, error) {
	rawHdr, err := textproto.ReadHeader(bufio.NewReader(bytes.NewReader(att.HeaderBytes)))
	if err != nil {
		return nil, err
	}
	hdr := gomessage.Header{Header: rawHdr}
	mediaType, typeParams, _ := hdr.ContentType()
	primaryType, subType, _ := strings.Cut(mediaType, "/")
	if primaryType == "" {
		primaryType = "application"
		subType = "octet-stream"
	}

	// RFC 3501 requires embedded message/rfc822 BODYSTRUCTURE entries to carry
	// the nested ENVELOPE and BODYSTRUCTURE; only oversized failures fall back.
	if bridge.IsEmbeddedRFC822(mediaType) {
		enc, fetchErr := pf.ensureAttachment(ctx, acc, att)
		if fetchErr == nil {
			return imapserver.ExtractBodyStructure(io.MultiReader(
				bytes.NewReader(att.HeaderBytes),
				bytes.NewReader(enc),
			)), nil
		}
		if !errors.Is(fetchErr, bridge.ErrMessageTooLarge) {
			return nil, fetchErr
		}
		return &imap.BodyStructureSinglePart{
			Type:        primaryType,
			Subtype:     subType,
			Params:      typeParams,
			ID:          hdr.Get("Content-Id"),
			Description: hdr.Get("Content-Description"),
			Encoding:    hdr.Get("Content-Transfer-Encoding"),
			Size:        clampUint32(att.Size),
			MessageRFC822: &imap.BodyStructureMessageRFC822{
				Envelope: &imap.Envelope{},
				BodyStructure: &imap.BodyStructureSinglePart{
					Type:     "application",
					Subtype:  "octet-stream",
					Encoding: "7bit",
					Size:     clampUint32(att.Size),
					Extended: &imap.BodyStructureSinglePartExt{},
				},
			},
			Extended: &imap.BodyStructureSinglePartExt{
				Disposition: headerDisposition(hdr),
				Language:    headerLanguage(hdr),
				Location:    hdr.Get("Content-Location"),
			},
		}, nil
	}

	encoding := hdr.Get("Content-Transfer-Encoding")
	var size uint32
	var numLines int64

	cached, hasCached := pf.atts[att.ID]
	if !hasCached {
		cached, hasCached = acc.BodyCache().GetAttachment(mc.ID, att.ID)
	}
	// Resolve omitted/unknown sizes (att.Size <= 0) once so cold and warm BODYSTRUCTURE
	// match the returned literal; propagate transient errors, fall back only on cap errors.
	if !hasCached && att.Size <= 0 {
		enc, fetchErr := pf.ensureAttachment(ctx, acc, att)
		if fetchErr == nil {
			cached, hasCached = enc, true
		} else if !errors.Is(fetchErr, bridge.ErrMessageTooLarge) {
			return nil, fetchErr
		}
	}

	if hasCached {
		size = clampUint32(int64(len(cached)))
		if primaryType == "text" {
			numLines = int64(bytes.Count(cached, []byte("\n")))
		}
	} else if strings.EqualFold(encoding, "base64") {
		size = clampUint32(bridge.Base64EncodedSize(att.Size))
		if primaryType == "text" {
			numLines = bridge.Base64NumLines(att.Size)
		}
	} else {
		size = clampUint32(att.Size)
	}

	bs := &imap.BodyStructureSinglePart{
		Type:        primaryType,
		Subtype:     subType,
		Params:      typeParams,
		ID:          hdr.Get("Content-Id"),
		Description: hdr.Get("Content-Description"),
		Encoding:    encoding,
		Size:        size,
		Extended: &imap.BodyStructureSinglePartExt{
			Disposition: headerDisposition(hdr),
			Language:    headerLanguage(hdr),
			Location:    hdr.Get("Content-Location"),
		},
	}
	if primaryType == "text" {
		bs.Text = &imap.BodyStructureText{NumLines: numLines}
	}
	return bs, nil
}

func headerDisposition(hdr gomessage.Header) *imap.BodyStructureDisposition {
	disp, params, _ := hdr.ContentDisposition()
	if disp == "" {
		return nil
	}
	return &imap.BodyStructureDisposition{Value: disp, Params: params}
}

func headerLanguage(hdr gomessage.Header) []string {
	v := hdr.Get("Content-Language")
	if v == "" {
		return nil
	}
	parts := strings.Split(v, ",")
	for i := range parts {
		parts[i] = strings.TrimSpace(parts[i])
	}
	return parts
}

func clampUint32(n int64) uint32 {
	if n <= 0 {
		return 0
	}
	if n > math.MaxUint32 {
		return math.MaxUint32
	}
	return uint32(n)
}

func sectionNeedsFullMessage(sec *imap.FetchItemBodySection) bool {
	return len(sec.Part) == 0 && (sec.Specifier == imap.PartSpecifierNone || sec.Specifier == imap.PartSpecifierText)
}

func applyPartial(b []byte, p *imap.SectionPartial) []byte {
	if p == nil {
		return b
	}
	if p.Offset < 0 || p.Offset > int64(len(b)) {
		return nil
	}
	size := int64(len(b)) - p.Offset
	if p.Size >= 0 && p.Size < size {
		size = p.Size
	}
	return b[p.Offset : p.Offset+size]
}

func shrinkIfPartial(b []byte, p *imap.SectionPartial) []byte {
	if p == nil || len(b) == 0 {
		return b
	}
	if cap(b) > len(b)*2 && cap(b) > 256 {
		return bytes.Clone(b)
	}
	return b
}

// extractSinglePartSection slices encoded leaves directly without copying;
// header filtering and nested message/rfc822 paths delegate to go-imap.
func extractSinglePartSection(partHeader, partBody []byte, rest []int, sec *imap.FetchItemBodySection) []byte {
	if len(rest) == 0 {
		if sec.Specifier == imap.PartSpecifierNone {
			return applyPartial(partBody, sec.Partial)
		}
		if sec.Specifier == imap.PartSpecifierMIME && len(sec.HeaderFields) == 0 && len(sec.HeaderFieldsNot) == 0 {
			return applyPartial(partHeader, sec.Partial)
		}
	}

	bdy := "nb-part-bdy"
	for bytes.Contains(partBody, []byte(bdy)) {
		var rnd [8]byte
		_, _ = rand.Read(rnd[:])
		bdy = "nb-part-" + hex.EncodeToString(rnd[:])
	}

	hdrSep := ""
	if !bytes.HasSuffix(partHeader, []byte("\r\n\r\n")) {
		if bytes.HasSuffix(partHeader, []byte("\r\n")) {
			hdrSep = "\r\n"
		} else {
			hdrSep = "\r\n\r\n"
		}
	}

	r := io.MultiReader(
		strings.NewReader("Content-Type: multipart/mixed; boundary=\""+bdy+"\"\r\n\r\n--"+bdy+"\r\n"),
		bytes.NewReader(partHeader),
		strings.NewReader(hdrSep),
		bytes.NewReader(partBody),
		strings.NewReader("\r\n--"+bdy+"--\r\n"),
	)
	subSec := *sec
	partPath := make([]int, 1+len(rest))
	partPath[0] = 1
	copy(partPath[1:], rest)
	subSec.Part = partPath
	return shrinkIfPartial(imapserver.ExtractBodySection(r, &subSec), sec.Partial)
}
