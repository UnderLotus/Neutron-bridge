package proton

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/ProtonMail/gluon/rfc822"
	goproton "github.com/ProtonMail/go-proton-api"
	"github.com/ProtonMail/gopenpgp/v2/crypto"

	"github.com/UnderLotus/Neutron-bridge/internal/bridge"
)

type RecipientKeyLookup func(ctx context.Context, email string) (goproton.PublicKeys, goproton.RecipientType, error)

// selectEncryptionKeyRing replaces PublicKeys.GetKeyRing, which ignores KeyStateActive,
// returning a single-entity KeyRing so obsolete/inactive keys never receive session keys.
func selectEncryptionKeyRing(keys goproton.PublicKeys) (*crypto.KeyRing, error) {
	for _, pk := range keys {
		if pk.Flags&goproton.KeyStateActive == 0 {
			continue
		}
		key, err := crypto.NewKeyFromArmored(pk.PublicKey)
		if err != nil {
			continue
		}
		if !key.CanEncrypt() || key.IsExpired() || key.IsRevoked() {
			continue
		}
		kr, err := crypto.NewKeyRing(key)
		if err != nil {
			continue
		}
		return kr, nil
	}
	return nil, fmt.Errorf("no active encryption-eligible public key")
}

func BuildSendDraftReq(
	ctx context.Context,
	addrKR *crypto.KeyRing,
	parsed *bridge.ParsedOutgoing,
	attKeys map[string]*crypto.SessionKey,
	lookup RecipientKeyLookup,
) (goproton.SendDraftReq, error) {
	if addrKR == nil {
		return goproton.SendDraftReq{}, fmt.Errorf("missing sender keyring")
	}
	mimeType := rfc822.TextPlain
	if parsed.BodyMIMEType == string(rfc822.TextHTML) {
		mimeType = rfc822.TextHTML
	}

	prefs := make(map[string]goproton.SendPreferences, len(parsed.AllRecipients))
	for _, rcpt := range parsed.AllRecipients {
		keys, rcptType, err := lookup(ctx, rcpt)
		// go-proton-api GetPublicKeys returns RecipientTypeExternal on error; fail closed.
		if err != nil {
			return goproton.SendDraftReq{}, fmt.Errorf("lookup recipient keys for %q: %w", rcpt, err)
		}

		switch rcptType {
		case goproton.RecipientTypeInternal:
			pubKR, err := selectEncryptionKeyRing(keys)
			if err != nil {
				return goproton.SendDraftReq{}, fmt.Errorf("internal recipient %q: %w", rcpt, err)
			}
			prefs[rcpt] = goproton.SendPreferences{
				Encrypt:          true,
				PubKey:           pubKR,
				SignatureType:    goproton.DetachedSignature,
				EncryptionScheme: goproton.InternalScheme,
				MIMEType:         mimeType,
			}
		case goproton.RecipientTypeExternal:
			// ClearScheme+DetachedSignature is rejected by go-proton-api on text/html.
			prefs[rcpt] = goproton.SendPreferences{
				Encrypt:          false,
				SignatureType:    goproton.NoSignature,
				EncryptionScheme: goproton.ClearScheme,
				MIMEType:         mimeType,
			}
		default:
			return goproton.SendDraftReq{}, fmt.Errorf("unexpected recipient type %d for %q", rcptType, rcpt)
		}
	}

	var sendReq goproton.SendDraftReq
	if err := sendReq.AddTextPackage(addrKR, parsed.Body, mimeType, prefs, attKeys); err != nil {
		return goproton.SendDraftReq{}, fmt.Errorf("build send package: %w", err)
	}
	return sendReq, nil
}

var sendReconcileDelay = 2 * time.Second

func (a *AccountAdapter) SendMessage(ctx context.Context, req bridge.SendRequest) (bridge.SendResult, error) {
	addrs, err := a.Addresses(ctx)
	if err != nil {
		return bridge.SendResult{}, err
	}
	parsed, err := bridge.ParseAndValidateOutgoing(req, addrs)
	if err != nil {
		return bridge.SendResult{}, err
	}

	opCtx, release, err := a.sess.beginOp(ctx)
	if err != nil {
		return bridge.SendResult{}, err
	}
	defer release()

	addrKR, ok := a.sess.ExactKeyRingForAddress(parsed.SenderAddr.ID)
	if !ok {
		return bridge.SendResult{}, fmt.Errorf("sender address %q (%s) has no unlocked keyring", parsed.SenderAddr.Email, parsed.SenderAddr.ID)
	}

	// Resolve and validate recipient keys before CreateDraft to avoid orphan drafts on failure.
	type resolvedRcpt struct {
		keys     goproton.PublicKeys
		rcptType goproton.RecipientType
	}
	resolvedKeys := make(map[string]resolvedRcpt, len(parsed.AllRecipients))
	for _, rcpt := range parsed.AllRecipients {
		keys, rcptType, err := a.sess.client.GetPublicKeys(opCtx, rcpt)
		if err := a.sess.checkResult(err, fmt.Sprintf("GetPublicKeys(%s)", rcpt)); err != nil {
			return bridge.SendResult{}, err
		}
		if rcptType == goproton.RecipientTypeInternal {
			if _, err := selectEncryptionKeyRing(keys); err != nil {
				return bridge.SendResult{}, fmt.Errorf("internal recipient %q: %w", rcpt, err)
			}
		}
		resolvedKeys[rcpt] = resolvedRcpt{keys: keys, rcptType: rcptType}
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
			return bridge.SendResult{}, degErr
		}
		if pErr == nil && len(parents) > 0 {
			draftReq.ParentID = parents[0].ID
			draftReq.Action = goproton.ReplyAction
		}
	}

	draft, err := a.sess.client.CreateDraft(opCtx, addrKR, draftReq)
	if err := a.sess.checkResult(err, "CreateDraft"); err != nil {
		return bridge.SendResult{}, err
	}
	cleanupDraft := func() {
		_ = a.sess.client.DeleteMessage(opCtx, draft.ID)
	}

	attKeys := make(map[string]*crypto.SessionKey, len(parsed.Attachments))
	for _, att := range parsed.Attachments {
		disp := goproton.AttachmentDisposition
		if att.Inline {
			disp = goproton.InlineDisposition
		}
		uploaded, err := a.sess.client.UploadAttachment(opCtx, addrKR, goproton.CreateAttachmentReq{
			MessageID:   draft.ID,
			Filename:    att.Filename,
			MIMEType:    rfc822.MIMEType(att.MIMEType),
			Disposition: disp,
			ContentID:   att.ContentID,
			Body:        att.Data,
		})
		if err := a.sess.checkResult(err, fmt.Sprintf("UploadAttachment(%s)", att.Filename)); err != nil {
			cleanupDraft()
			return bridge.SendResult{}, err
		}
		kp, err := base64.StdEncoding.DecodeString(uploaded.KeyPackets)
		if err != nil {
			cleanupDraft()
			return bridge.SendResult{}, fmt.Errorf("decode uploaded attachment key packets: %w", err)
		}
		sk, err := addrKR.DecryptSessionKey(kp)
		if err != nil {
			cleanupDraft()
			return bridge.SendResult{}, fmt.Errorf("decrypt uploaded attachment session key: %w", err)
		}
		attKeys[uploaded.ID] = sk
	}

	sendReq, err := BuildSendDraftReq(opCtx, addrKR, parsed, attKeys, func(_ context.Context, email string) (goproton.PublicKeys, goproton.RecipientType, error) {
		r := resolvedKeys[email]
		return r.keys, r.rcptType, nil
	})
	if err != nil {
		cleanupDraft()
		return bridge.SendResult{}, err
	}

	sent, err := a.sess.client.SendDraft(opCtx, draft.ID, sendReq)
	if err != nil {
		// Only a clear 4xx API rejection proves Proton did not commit the send.
		// Ambiguous 5xx responses (e.g. 502/504 gateway errors) and lost connections
		// must be reconciled by draft.ID before deciding whether retry is safe.
		var apiErr *goproton.APIError
		if errors.As(err, &apiErr) && apiErr.Status >= 400 && apiErr.Status < 500 {
			if apiErr.Status == http.StatusTooManyRequests || apiErr.Status == http.StatusRequestTimeout || apiErr.Status == http.StatusUnauthorized {
				return bridge.SendResult{}, fmt.Errorf("SendDraft: %w", err)
			}
			return bridge.SendResult{}, fmt.Errorf("%w: SendDraft rejected: %v", bridge.ErrInvalidMessage, err)
		}
		// Reconcile draft status with a brief delay before concluding, because Proton may
		// still be committing an interrupted SendDraft; if still ambiguous, return
		// ErrDeliveryUncertain rather than letting SMTP clients auto-retry into duplicates.
		for attempt := 0; attempt < 2; attempt++ {
			if attempt > 0 {
				if err := sleepContext(opCtx, sendReconcileDelay); err != nil {
					return bridge.SendResult{}, fmt.Errorf("%w: SendDraft outcome unconfirmed: %v", bridge.ErrDeliveryUncertain, err)
				}
			}
			reconciled, recErr := a.sess.client.GetMessage(opCtx, draft.ID)
			if recErr != nil || reconciled.ID != draft.ID {
				return bridge.SendResult{}, fmt.Errorf("%w: SendDraft outcome unconfirmed: %v", bridge.ErrDeliveryUncertain, err)
			}
			isSent := reconciled.Flags&goproton.MessageFlagSent != 0 ||
				slices.Contains(reconciled.LabelIDs, bridge.LabelSent) ||
				slices.Contains(reconciled.LabelIDs, bridge.LabelAllSent)
			if isSent {
				msgIDHdr := parsed.MessageID
				if msgIDHdr == "" && reconciled.ExternalID != "" {
					msgIDHdr = reconciled.ExternalID
				}
				return bridge.SendResult{
					SentMessageID:     reconciled.ID,
					MessageIDHeader:   msgIDHdr,
					Recipients:        parsed.AllRecipients,
					AttachmentDigests: parsed.AttachmentDigests,
					ContentHash:       parsed.ContentHash,
				}, nil
			}
			if !reconciled.IsDraft() {
				return bridge.SendResult{}, fmt.Errorf("%w: SendDraft reconciliation inconclusive for %s", bridge.ErrDeliveryUncertain, draft.ID)
			}
		}
		return bridge.SendResult{}, fmt.Errorf("%w: SendDraft status remained draft after interruption (%s)", bridge.ErrDeliveryUncertain, draft.ID)
	}
	// IMPORTANT: If SendDraft succeeded on Proton, NEVER report failure back to SMTP
	// even if a mid-request token refresh failed to persist. Future operations remain
	// blocked via beginOp -> DegradedErr().

	msgIDHdr := parsed.MessageID
	if msgIDHdr == "" && sent.ExternalID != "" {
		msgIDHdr = sent.ExternalID
	}
	return bridge.SendResult{
		SentMessageID:     sent.ID,
		MessageIDHeader:   msgIDHdr,
		Recipients:        parsed.AllRecipients,
		AttachmentDigests: parsed.AttachmentDigests,
		ContentHash:       parsed.ContentHash,
	}, nil
}
