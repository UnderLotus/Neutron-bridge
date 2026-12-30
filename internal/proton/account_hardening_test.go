package proton

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	goproton "github.com/ProtonMail/go-proton-api"
	"github.com/ProtonMail/gopenpgp/v2/crypto"

	"github.com/UnderLotus/Neutron-bridge/internal/bridge"
	"github.com/UnderLotus/Neutron-bridge/internal/store"
)

func openMockProtonAdapter(t *testing.T, handler http.HandlerFunc) (*AccountAdapter, func()) {
	t.Helper()
	passphrase := []byte("key-pass")
	saltedPass := []byte("key-pass")
	key, err := crypto.GenerateKey("Alice", "alice@proton.me", "x25519", 0)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	locked, err := key.Lock(passphrase)
	if err != nil {
		t.Fatalf("Lock: %v", err)
	}
	armoredKey, err := locked.Armor()
	if err != nil {
		t.Fatalf("Armor: %v", err)
	}

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/core/v4/users":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"Code": 1000,
				"User": map[string]any{
					"ID":   "user-1",
					"Name": "alice",
					"Keys": []map[string]any{{
						"ID":         "ukey-1",
						"Primary":    1,
						"Active":     1,
						"PrivateKey": armoredKey,
					}},
				},
			})
		case "/core/v4/addresses":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"Code": 1000,
				"Addresses": []map[string]any{{
					"ID":          "addr-1",
					"Email":       "alice@proton.me",
					"DisplayName": "Alice",
					"Status":      1,
					"Receive":     1,
					"Send":        1,
					"Type":        1,
					"Order":       1,
					"HasKeys":     1,
					"Keys": []map[string]any{{
						"ID":         "akey-1",
						"Primary":    1,
						"Active":     1,
						"Flags":      3,
						"PrivateKey": armoredKey,
					}},
				}},
			})
		case "/core/v4/keys/salts":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"Code":     1000,
				"KeySalts": []map[string]any{{"ID": "ukey-1", "KeySalt": ""}},
			})
		case "/core/v4/auth":
			_ = json.NewEncoder(w).Encode(map[string]any{"Code": 1000})
		default:
			handler(w, r)
		}
	}))

	s := store.New(t.TempDir())
	pw, err := s.Save("alice", store.SessionRecord{
		UID:           "uid-1",
		AccessToken:   "acc-1",
		RefreshToken:  "ref-1",
		PrimaryKeyID:  "ukey-1",
		SaltedKeyPass: saltedPass,
	})
	if err != nil {
		srv.Close()
		t.Fatalf("Save: %v", err)
	}
	be := NewBackend(s, Options{
		HostURL:       srv.URL,
		RateLimit:     1000,
		RateBurst:     1000,
		BaseTransport: srv.Client().Transport,
	})
	acc, err := be.OpenAccount(context.Background(), "alice", pw)
	if err != nil {
		srv.Close()
		t.Fatalf("OpenAccount: %v", err)
	}
	return acc.(*AccountAdapter), func() {
		_ = acc.Close()
		srv.Close()
	}
}

func TestEventsSinceDistinguishesContentUpdateFromFlagsUpdate(t *testing.T) {
	adapter, cleanup := openMockProtonAdapter(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/core/v4/events/ev-0" {
			_ = json.NewEncoder(w).Encode(map[string]any{
				"Code":    1000,
				"EventID": "ev-1",
				"More":    0,
				"Messages": []map[string]any{
					{
						"ID":     "draft-1",
						"Action": int(goproton.EventUpdate),
						"Message": map[string]any{
							"ID":       "draft-1",
							"LabelIDs": []string{bridge.LabelDrafts, bridge.LabelAllMail},
						},
					},
					{
						// Later flag update for the same ID in the same batch must not erase ContentChanged.
						"ID":     "draft-1",
						"Action": int(goproton.EventUpdateFlags),
						"Message": map[string]any{
							"ID":       "draft-1",
							"LabelIDs": []string{bridge.LabelDrafts, bridge.LabelAllMail},
							"Unread":   1,
						},
					},
					{
						"ID":     "msg-flags-only",
						"Action": int(goproton.EventUpdateFlags),
						"Message": map[string]any{
							"ID":       "msg-flags-only",
							"LabelIDs": []string{bridge.LabelInbox, bridge.LabelAllMail},
							"Unread":   0,
						},
					},
				},
			})
			return
		}
		w.WriteHeader(http.StatusNotFound)
	})
	defer cleanup()

	batch, err := adapter.EventsSince(context.Background(), "ev-0")
	if err != nil {
		t.Fatalf("EventsSince: %v", err)
	}
	if len(batch.Messages) != 2 {
		t.Fatalf("len(batch.Messages) = %d, want 2: %+v", len(batch.Messages), batch.Messages)
	}
	byID := make(map[string]bridge.MessageEvent, len(batch.Messages))
	for _, ev := range batch.Messages {
		byID[ev.ID] = ev
	}
	if !byID["draft-1"].ContentChanged {
		t.Fatal("draft-1 lost ContentChanged=true after same-batch EventUpdateFlags")
	}
	if byID["msg-flags-only"].ContentChanged {
		t.Fatal("msg-flags-only should have ContentChanged=false for EventUpdateFlags")
	}
}

func TestImportMessageDraftUsesCreateDraftAndImportFlagsMatchFolder(t *testing.T) {
	var createDraftCalled atomic.Int32
	var uploadAttCalled atomic.Int32
	var lastImportMeta atomic.Value
	var lastDraftReq atomic.Value

	adapter, cleanup := openMockProtonAdapter(t, func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/mail/v4/messages":
			if r.Method == http.MethodPost {
				var body map[string]any
				_ = json.NewDecoder(r.Body).Decode(&body)
				lastDraftReq.Store(body)
				createDraftCalled.Add(1)
				_ = json.NewEncoder(w).Encode(map[string]any{
					"Code":    1000,
					"Message": map[string]any{"ID": "created-draft-1"},
				})
				return
			}
		case "/mail/v4/attachments":
			if r.Method == http.MethodPost {
				uploadAttCalled.Add(1)
				_ = json.NewEncoder(w).Encode(map[string]any{
					"Code":       1000,
					"Attachment": map[string]any{"ID": "att-1"},
				})
				return
			}
		case "/mail/v4/messages/import":
			if r.Method == http.MethodPost {
				if err := r.ParseMultipartForm(1 << 20); err == nil {
					if metaStr := r.FormValue("Metadata"); metaStr != "" {
						lastImportMeta.Store(metaStr)
					}
				}
				_ = json.NewEncoder(w).Encode(map[string]any{
					"Code": 1000,
					"Responses": []map[string]any{{
						"Name":     "0",
						"Response": map[string]any{"Code": 1000, "MessageID": "imp-1"},
					}},
				})
				return
			}
		}
		w.WriteHeader(http.StatusNotFound)
	})
	defer cleanup()

	// 1. Draft APPEND uses CreateDraft + UploadAttachment and preserves addressing fields.
	draftMIME := "From: Alice <alice@proton.me>\r\n" +
		"To: Bob <bob@example.org>\r\n" +
		"Cc: Carol <carol@example.org>\r\n" +
		"Bcc: Dave <dave@example.org>\r\n" +
		"Subject: Draft with attachment\r\n" +
		"Message-ID: <draft-ext-1@proton.me>\r\n" +
		"MIME-Version: 1.0\r\n" +
		"Content-Type: multipart/mixed; boundary=\"b1\"\r\n\r\n" +
		"--b1\r\nContent-Type: text/plain; charset=utf-8\r\n\r\nDraft body\r\n" +
		"--b1\r\nContent-Type: application/pdf; name=\"doc.pdf\"\r\nContent-Disposition: attachment; filename=\"doc.pdf\"\r\n\r\n%PDF-1.4\r\n" +
		"--b1--\r\n"
	id, err := adapter.ImportMessage(context.Background(), "addr-1", bridge.LabelDrafts, false, []byte(draftMIME))
	if err != nil || id != "created-draft-1" {
		t.Fatalf("ImportMessage(Drafts) = (%q, %v), want (created-draft-1, nil)", id, err)
	}
	if createDraftCalled.Load() != 1 || uploadAttCalled.Load() != 1 {
		t.Fatalf("CreateDraft=%d UploadAttachment=%d, want 1 and 1", createDraftCalled.Load(), uploadAttCalled.Load())
	}
	reqBody, _ := lastDraftReq.Load().(map[string]any)
	msgObj, _ := reqBody["Message"].(map[string]any)
	if msgObj["Subject"] != "Draft with attachment" || msgObj["ExternalID"] != "draft-ext-1@proton.me" {
		t.Fatalf("unexpected draft request Message fields: %+v", msgObj)
	}
	senderObj, _ := msgObj["Sender"].(map[string]any)
	toList, _ := msgObj["ToList"].([]any)
	ccList, _ := msgObj["CCList"].([]any)
	bccList, _ := msgObj["BCCList"].([]any)
	if senderObj["Address"] != "alice@proton.me" || len(toList) != 1 || len(ccList) != 1 || len(bccList) != 1 {
		t.Fatalf("draft addressing lost: sender=%+v to=%+v cc=%+v bcc=%+v", senderObj, toList, ccList, bccList)
	}

	// Unmatched From, malformed To, and distinct Reply-To must fail before CreateDraft.
	badDrafts := []string{
		"From: Stranger <stranger@example.org>\r\nSubject: Bad From\r\n\r\nhi",
		"From: Alice <alice@proton.me>\r\nTo: invalid <not-closed\r\nSubject: Bad To\r\n\r\nhi",
		"From: Alice <alice@proton.me>\r\nReply-To: other@example.org\r\nSubject: Bad Reply-To\r\n\r\nhi",
	}
	for i, bad := range badDrafts {
		if _, err := adapter.ImportMessage(context.Background(), "addr-1", bridge.LabelDrafts, false, []byte(bad)); err == nil {
			t.Fatalf("badDrafts[%d] unexpectedly succeeded", i)
		}
	}
	if createDraftCalled.Load() != 1 {
		t.Fatalf("bad drafts invoked CreateDraft (count=%d, want 1)", createDraftCalled.Load())
	}

	// 2. Sent APPEND uses MessageFlagSent.
	_, err = adapter.ImportMessage(context.Background(), "addr-1", bridge.LabelSent, false,
		[]byte("From: bob@example.org\r\nTo: ext@example.org\r\nSubject: Sent\r\n\r\nhi"))
	if err != nil {
		t.Fatalf("ImportMessage(Sent): %v", err)
	}
	if meta, _ := lastImportMeta.Load().(string); !strings.Contains(meta, `"Flags":2`) {
		t.Fatalf("Sent import metadata = %s, want MessageFlagSent (2)", meta)
	}

	// 3. Archive APPEND checks From header against own addresses (own -> Sent=2, external -> Received=1).
	_, err = adapter.ImportMessage(context.Background(), "addr-1", bridge.LabelArchive, false,
		[]byte("From: Alice <alice@proton.me>\r\nTo: ext@example.org\r\nSubject: Own\r\n\r\nhi"))
	if err != nil {
		t.Fatalf("ImportMessage(Archive own): %v", err)
	}
	if meta, _ := lastImportMeta.Load().(string); !strings.Contains(meta, `"Flags":2`) {
		t.Fatalf("Archive own-sender import metadata = %s, want MessageFlagSent (2)", meta)
	}
	_, err = adapter.ImportMessage(context.Background(), "addr-1", bridge.LabelArchive, false,
		[]byte("From: External <ext@example.org>\r\nTo: alice@proton.me\r\nSubject: Ext\r\n\r\nhi"))
	if err != nil {
		t.Fatalf("ImportMessage(Archive ext): %v", err)
	}
	if meta, _ := lastImportMeta.Load().(string); !strings.Contains(meta, `"Flags":1`) {
		t.Fatalf("Archive external-sender import metadata = %s, want MessageFlagReceived (1)", meta)
	}
}

func TestSendMessageDelayedReconciliationPreventsDuplicateSend(t *testing.T) {
	origDelay := sendReconcileDelay
	sendReconcileDelay = 5 * time.Millisecond
	defer func() { sendReconcileDelay = origDelay }()

	var getCount atomic.Int32
	var stayDraft atomic.Bool

	adapter, cleanup := openMockProtonAdapter(t, func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/core/v4/keys":
			_ = json.NewEncoder(w).Encode(map[string]any{"Code": 1000, "RecipientType": 2, "Keys": []any{}})
		case "/mail/v4/messages":
			if r.Method == http.MethodPost {
				_ = json.NewEncoder(w).Encode(map[string]any{"Code": 1000, "Message": map[string]any{"ID": "d-ambig"}})
				return
			}
		case "/mail/v4/messages/d-ambig":
			if r.Method == http.MethodPost {
				w.WriteHeader(http.StatusBadGateway)
				_ = json.NewEncoder(w).Encode(map[string]any{"Code": 502, "Error": "Bad Gateway"})
				return
			}
			if r.Method == http.MethodGet {
				n := getCount.Add(1)
				if stayDraft.Load() || n == 1 {
					// Still draft on 1st poll (or always when stayDraft=true).
					_ = json.NewEncoder(w).Encode(map[string]any{
						"Code": 1000,
						"Message": map[string]any{
							"ID":       "d-ambig",
							"LabelIDs": []string{bridge.LabelDrafts, bridge.LabelAllMail},
							"Flags":    0,
						},
					})
					return
				}
				_ = json.NewEncoder(w).Encode(map[string]any{
					"Code": 1000,
					"Message": map[string]any{
						"ID":         "d-ambig",
						"ExternalID": "ambig@proton.me",
						"LabelIDs":   []string{bridge.LabelSent, bridge.LabelAllMail},
						"Flags":      int(goproton.MessageFlagSent),
					},
				})
				return
			}
		}
		w.WriteHeader(http.StatusNotFound)
	})
	defer cleanup()

	req := bridge.SendRequest{
		MailFrom: "alice@proton.me",
		RcptTo:   []string{"ext@example.org"},
		RawMIME:  []byte("From: alice@proton.me\r\nTo: ext@example.org\r\nSubject: Delayed\r\nMessage-ID: <ambig@proton.me>\r\n\r\nhi"),
	}

	// Case 1: 1st GET sees Draft, 2nd delayed GET sees Sent -> succeeds without duplicate retry.
	res, err := adapter.SendMessage(context.Background(), req)
	if err != nil || res.SentMessageID != "d-ambig" {
		t.Fatalf("delayed commit SendMessage = (%+v, %v), want SentMessageID=d-ambig", res, err)
	}
	if getCount.Load() != 2 {
		t.Fatalf("reconcile GET count = %d, want 2", getCount.Load())
	}

	// Case 2: Both GETs still see Draft -> returns ErrDeliveryUncertain (never invites blind retry).
	getCount.Store(0)
	stayDraft.Store(true)
	_, err = adapter.SendMessage(context.Background(), req)
	if err == nil || !strings.Contains(err.Error(), bridge.ErrDeliveryUncertain.Error()) {
		t.Fatalf("persistent draft after 502 = %v, want ErrDeliveryUncertain", err)
	}
	if getCount.Load() != 2 {
		t.Fatalf("reconcile GET count = %d, want 2", getCount.Load())
	}
}
