package proton

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	goproton "github.com/ProtonMail/go-proton-api"
	"github.com/ProtonMail/gopenpgp/v2/crypto"
	"github.com/emersion/go-sasl"
	gosmtp "github.com/emersion/go-smtp"

	"github.com/UnderLotus/Neutron-bridge/internal/bridge"
	nbsmtp "github.com/UnderLotus/Neutron-bridge/internal/smtp"
	"github.com/UnderLotus/Neutron-bridge/internal/store"
)

func generateUnlockedKeyRing(t *testing.T, name, email string) (*crypto.KeyRing, string) {
	t.Helper()
	key, err := crypto.GenerateKey(name, email, "x25519", 0)
	if err != nil {
		t.Fatalf("GenerateKey(%s): %v", email, err)
	}
	pub, err := key.GetArmoredPublicKey()
	if err != nil {
		t.Fatalf("GetArmoredPublicKey: %v", err)
	}
	kr, err := crypto.NewKeyRing(key)
	if err != nil {
		t.Fatalf("NewKeyRing: %v", err)
	}
	return kr, pub
}

func TestBuildSendDraftReqMixedInternalExternalHTMLAttachmentsAndBcc(t *testing.T) {
	senderKR, _ := generateUnlockedKeyRing(t, "Alice", "alice@proton.me")
	bobActiveKR, bobActivePub := generateUnlockedKeyRing(t, "Bob", "bob@proton.me")
	bobObsoleteKR, bobObsoletePub := generateUnlockedKeyRing(t, "Bob Old", "bob@proton.me")
	_, bccPub := generateUnlockedKeyRing(t, "Carol", "carol@proton.me")

	rawMIME := "From: Alice <alice@proton.me>\r\n" +
		"To: Bob <bob@proton.me>\r\n" +
		"Cc: User <User@Example.org>, user <user@example.org>\r\n" +
		"Reply-To: alice@proton.me\r\n" +
		"Subject: Mixed E2EE & External HTML\r\n" +
		"Message-ID: <mixed-1@proton.me>\r\n" +
		"MIME-Version: 1.0\r\n" +
		"Content-Type: multipart/mixed; boundary=\"mix\"\r\n" +
		"\r\n" +
		"--mix\r\n" +
		"Content-Type: multipart/related; boundary=\"rel\"\r\n" +
		"\r\n" +
		"--rel\r\n" +
		"Content-Type: text/html; charset=utf-8\r\n" +
		"Content-ID: <root-html>\r\n" +
		"\r\n" +
		"<p>Hello <img src=\"cid:logo1\"/></p>\r\n" +
		"--rel\r\n" +
		"Content-Type: image/png; name=\"logo.png\"\r\n" +
		"Content-ID: <logo1>\r\n" +
		"Content-Transfer-Encoding: base64\r\n" +
		"\r\n" +
		"iVBORw0KGgo=\r\n" +
		"--rel--\r\n" +
		"--mix\r\n" +
		"Content-Type: application/pdf; name=\"doc.pdf\"\r\n" +
		"Content-Disposition: attachment; filename=\"doc.pdf\"\r\n" +
		"Content-Transfer-Encoding: base64\r\n" +
		"\r\n" +
		"JVBERi0xLjQK\r\n" +
		"--mix--\r\n"

	addrs := []bridge.Address{{
		ID:          "addr-1",
		Email:       "alice@proton.me",
		DisplayName: "Alice",
		CanSend:     true,
		CanReceive:  true,
		Active:      true,
	}}
	parsed, err := bridge.ParseAndValidateOutgoing(bridge.SendRequest{
		MailFrom: "alice@proton.me",
		RcptTo:   []string{"bob@proton.me", "User@Example.org", "user@example.org", "carol@proton.me"},
		RawMIME:  []byte(rawMIME),
	}, addrs)
	if err != nil {
		t.Fatalf("ParseAndValidateOutgoing: %v", err)
	}

	if parsed.BodyMIMEType != "text/html" || parsed.Body == "" {
		t.Fatalf("HTML root with Content-ID lost: mime=%q body=%q", parsed.BodyMIMEType, parsed.Body)
	}
	if len(parsed.CCList) != 2 || parsed.CCList[0].Address != "User@example.org" || parsed.CCList[1].Address != "user@example.org" {
		t.Fatalf("case-sensitive local parts altered in CCList: %+v", parsed.CCList)
	}
	if len(parsed.BCCList) != 1 || parsed.BCCList[0].Address != "carol@proton.me" {
		t.Fatalf("BCCList = %+v", parsed.BCCList)
	}
	if len(parsed.Attachments) != 2 || !parsed.Attachments[0].Inline || parsed.Attachments[0].ContentID != "logo1" || parsed.Attachments[1].Inline {
		t.Fatalf("Attachments parsed wrong: %+v", parsed.Attachments)
	}

	sk, err := crypto.GenerateSessionKeyAlgo("aes256")
	if err != nil {
		t.Fatal(err)
	}
	attKeys := map[string]*crypto.SessionKey{"att-1": sk}

	sendReq, err := BuildSendDraftReq(context.Background(), senderKR, parsed, attKeys, func(_ context.Context, email string) (goproton.PublicKeys, goproton.RecipientType, error) {
		switch email {
		case "bob@proton.me":
			return goproton.PublicKeys{
				{Flags: goproton.KeyStateTrusted, PublicKey: bobObsoletePub},
				{Flags: goproton.KeyStateTrusted | goproton.KeyStateActive, PublicKey: bobActivePub},
			}, goproton.RecipientTypeInternal, nil
		case "carol@proton.me":
			return goproton.PublicKeys{
				{Flags: goproton.KeyStateTrusted | goproton.KeyStateActive, PublicKey: bccPub},
			}, goproton.RecipientTypeInternal, nil
		case "User@example.org", "user@example.org":
			return nil, goproton.RecipientTypeExternal, nil
		default:
			return nil, goproton.RecipientTypeExternal, errors.New("unexpected recipient: " + email)
		}
	})
	if err != nil {
		t.Fatalf("BuildSendDraftReq: %v", err)
	}
	pkg := sendReq.Packages[0]

	bobKP, err := base64.StdEncoding.DecodeString(pkg.Addresses["bob@proton.me"].BodyKeyPacket)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := bobActiveKR.DecryptSessionKey(bobKP); err != nil {
		t.Fatalf("active Bob key failed to decrypt BodyKeyPacket: %v", err)
	}
	if _, err := bobObsoleteKR.DecryptSessionKey(bobKP); err == nil {
		t.Fatal("obsolete Bob key was able to decrypt BodyKeyPacket!")
	}

	if pkg.Addresses["User@example.org"] == nil || pkg.Addresses["user@example.org"] == nil {
		t.Fatalf("case-sensitive external recipients missing from package: %+v", pkg.Addresses)
	}
}

func TestBuildSendDraftReqFailsClosedOnErrorAndInactiveKeys(t *testing.T) {
	senderKR, _ := generateUnlockedKeyRing(t, "Alice", "alice@proton.me")
	_, obsoletePub := generateUnlockedKeyRing(t, "Bob Old", "bob@proton.me")
	addrs := []bridge.Address{{ID: "addr-1", Email: "alice@proton.me", CanSend: true, Active: true}}
	parsed, err := bridge.ParseAndValidateOutgoing(bridge.SendRequest{
		MailFrom: "alice@proton.me",
		RcptTo:   []string{"bob@proton.me"},
		RawMIME:  []byte("From: alice@proton.me\r\nTo: bob@proton.me\r\nSubject: Hi\r\n\r\nsecret"),
	}, addrs)
	if err != nil {
		t.Fatal(err)
	}

	if _, err := BuildSendDraftReq(context.Background(), senderKR, parsed, nil, func(_ context.Context, _ string) (goproton.PublicKeys, goproton.RecipientType, error) {
		return nil, goproton.RecipientTypeExternal, errors.New("API timeout")
	}); err == nil {
		t.Fatal("BuildSendDraftReq downgraded on GetPublicKeys error")
	}

	if _, err := BuildSendDraftReq(context.Background(), senderKR, parsed, nil, func(_ context.Context, _ string) (goproton.PublicKeys, goproton.RecipientType, error) {
		return goproton.PublicKeys{{Flags: goproton.KeyStateTrusted, PublicKey: obsoletePub}}, goproton.RecipientTypeInternal, nil
	}); err == nil {
		t.Fatal("BuildSendDraftReq encrypted to obsolete-only internal key")
	}
}

func TestParseAndValidateOutgoingRejectsMismatchesDuplicatesAndDistinctReplyTo(t *testing.T) {
	addrs := []bridge.Address{{ID: "addr-1", Email: "alice@proton.me", CanSend: true, Active: true}}

	cases := []struct {
		name string
		req  bridge.SendRequest
	}{
		{
			name: "To absent from RCPT TO",
			req: bridge.SendRequest{
				MailFrom: "alice@proton.me",
				RcptTo:   []string{"bob@example.org"},
				RawMIME:  []byte("From: alice@proton.me\r\nTo: bob@example.org, eve@example.org\r\nSubject: x\r\n\r\nhi"),
			},
		},
		{
			name: "From mismatch",
			req: bridge.SendRequest{
				MailFrom: "alice@proton.me",
				RcptTo:   []string{"bob@example.org"},
				RawMIME:  []byte("From: spoof@proton.me\r\nTo: bob@example.org\r\nSubject: x\r\n\r\nhi"),
			},
		},
		{
			name: "Distinct Reply-To",
			req: bridge.SendRequest{
				MailFrom: "alice@proton.me",
				RcptTo:   []string{"bob@example.org"},
				RawMIME:  []byte("From: alice@proton.me\r\nReply-To: support@example.org\r\nTo: bob@example.org\r\nSubject: x\r\n\r\nhi"),
			},
		},
		{
			name: "Duplicate text/plain parts in multipart/mixed",
			req: bridge.SendRequest{
				MailFrom: "alice@proton.me",
				RcptTo:   []string{"bob@example.org"},
				RawMIME: []byte("From: alice@proton.me\r\nTo: bob@example.org\r\nSubject: dup\r\nMIME-Version: 1.0\r\n" +
					"Content-Type: multipart/mixed; boundary=\"m\"\r\n\r\n" +
					"--m\r\nContent-Type: text/plain\r\n\r\nfirst\r\n" +
					"--m\r\nContent-Type: text/plain\r\n\r\nsecond\r\n--m--\r\n"),
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := bridge.ParseAndValidateOutgoing(tc.req, addrs); !errors.Is(err, bridge.ErrInvalidMessage) {
				t.Fatalf("err = %v, want ErrInvalidMessage", err)
			}
		})
	}
}

func TestAccountAdapterSendMessageConfirmedDeliverySurvivesRefreshSaveFailAndMissingSenderKey(t *testing.T) {
	saltedPass := []byte("test-salted-pass-31-bytes-01234")
	armoredKey := generateTestUserKey(t, saltedPass)

	var sendCalls atomic.Int32
	var corruptPath atomic.Pointer[string]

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
						"ID": "ukey-1", "PrivateKey": armoredKey, "Primary": 1, "Active": 1,
					}},
				},
			})
		case "/core/v4/addresses":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"Code": 1000,
				"Addresses": []map[string]any{
					{
						"ID": "addr-1", "Email": "alice@proton.me", "Send": 1, "Receive": 1, "Status": 1,
						"Keys": []map[string]any{{"ID": "akey-1", "PrivateKey": armoredKey, "Primary": 1, "Active": 1}},
					},
					{
						"ID": "addr-2", "Email": "alias@proton.me", "Send": 1, "Receive": 1, "Status": 1,
						"Keys": []map[string]any{},
					},
				},
			})
		case "/core/v4/keys":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"Code":          1000,
				"RecipientType": 2,
				"Keys":          []any{},
			})
		case "/mail/v4/messages":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"Code":    1000,
				"Message": map[string]any{"ID": "draft-1"},
			})
		case "/mail/v4/messages/draft-1":
			// First attempt returns 401 to trigger refresh (whose disk save fails) before retry succeeds.
			if sendCalls.Add(1) == 1 {
				w.WriteHeader(http.StatusUnauthorized)
				_ = json.NewEncoder(w).Encode(map[string]any{"Code": 401, "Error": "Invalid access token"})
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"Code": 1000,
				"Sent": map[string]any{"ID": "sent-confirmed-1", "ExternalID": "mid-1@proton.me"},
			})
		case "/auth/v4/refresh":
			if p := corruptPath.Load(); p != nil && *p != "" {
				_ = os.Remove(*p)
				_ = os.Mkdir(*p, 0o700)
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"Code": 1000, "UID": "uid-1", "AccessToken": "acc-2", "RefreshToken": "ref-2",
			})
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	dir := t.TempDir()
	s := store.New(dir)
	pw, err := s.Save("alice", store.SessionRecord{
		UID: "uid-1", AccessToken: "acc-1", RefreshToken: "ref-1", PrimaryKeyID: "ukey-1", SaltedKeyPass: saltedPass,
	})
	if err != nil {
		t.Fatal(err)
	}
	be := NewBackend(s, Options{HostURL: srv.URL, RateLimit: 1000, RateBurst: 1000, BaseTransport: srv.Client().Transport})
	acc, err := be.OpenAccount(context.Background(), "alice", pw)
	if err != nil {
		t.Fatal(err)
	}
	defer acc.Close()

	if _, err := acc.SendMessage(context.Background(), bridge.SendRequest{
		MailFrom: "alias@proton.me",
		RcptTo:   []string{"ext@example.org"},
		RawMIME:  []byte("From: alias@proton.me\r\nTo: ext@example.org\r\nSubject: x\r\n\r\nhi"),
	}); err == nil {
		t.Fatal("SendMessage fell back to another address keyring instead of failing closed!")
	}

	p := s.Path()
	corruptPath.Store(&p)
	res, err := acc.SendMessage(context.Background(), bridge.SendRequest{
		MailFrom: "alice@proton.me",
		RcptTo:   []string{"ext@example.org"},
		RawMIME:  []byte("From: alice@proton.me\r\nTo: ext@example.org\r\nSubject: x\r\nMessage-ID: <mid-1@proton.me>\r\n\r\nhi"),
	})
	if err != nil || res.SentMessageID != "sent-confirmed-1" {
		t.Fatalf("confirmed SendDraft failed or lost ID: res=%+v err=%v", res, err)
	}
	if !errors.Is(acc.DegradedErr(), ErrSessionDegraded) {
		t.Fatalf("expected session degraded after refresh save failure, got %v", acc.DegradedErr())
	}
	if _, err := acc.Folders(context.Background()); !errors.Is(err, ErrSessionDegraded) {
		t.Fatalf("subsequent op after degraded send = %v, want ErrSessionDegraded", err)
	}
}

func TestMultipartAlternativeVsMultipartMixedSameLeaves(t *testing.T) {
	addrs := []bridge.Address{{ID: "addr-1", Email: "alice@proton.me", CanSend: true, Active: true}}
	makeMIME := func(container string) []byte {
		return []byte("From: alice@proton.me\r\n" +
			"To: bob@example.org\r\n" +
			"Subject: Container check\r\n" +
			"MIME-Version: 1.0\r\n" +
			"Content-Type: " + container + "; boundary=\"b\"\r\n\r\n" +
			"--b\r\nContent-Type: text/plain; charset=utf-8\r\n\r\nImportant instructions\r\n" +
			"--b\r\nContent-Type: text/html; charset=utf-8\r\n\r\n<p>Footer</p>\r\n" +
			"--b--\r\n")
	}

	alt, err := bridge.ParseAndValidateOutgoing(bridge.SendRequest{
		MailFrom: "alice@proton.me",
		RcptTo:   []string{"bob@example.org"},
		RawMIME:  makeMIME("multipart/alternative"),
	}, addrs)
	if err != nil {
		t.Fatalf("multipart/alternative rejected: %v", err)
	}
	if alt.BodyMIMEType != "text/html" || !strings.Contains(alt.Body, "Footer") {
		t.Fatalf("multipart/alternative body = (%q, %q)", alt.BodyMIMEType, alt.Body)
	}

	if _, err := bridge.ParseAndValidateOutgoing(bridge.SendRequest{
		MailFrom: "alice@proton.me",
		RcptTo:   []string{"bob@example.org"},
		RawMIME:  makeMIME("multipart/mixed"),
	}, addrs); !errors.Is(err, bridge.ErrInvalidMessage) {
		t.Fatalf("multipart/mixed with independent plain+html err = %v, want ErrInvalidMessage", err)
	}
}

func TestLostSendDraftResponseReconcilesOrFails554OverSMTP(t *testing.T) {
	saltedPass := []byte("test-salted-pass-31-bytes-01234")
	armoredKey := generateTestUserKey(t, saltedPass)

	const (
		postDropTCP int32 = iota
		postJSON502
		postPermanent422
	)
	const (
		reconcileSent int32 = iota
		reconcileFail502
		reconcileReceivedOnly
	)
	var postMode atomic.Int32
	var reconcileMode atomic.Int32
	var sendCount atomic.Int32

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/core/v4/users":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"Code": 1000,
				"User": map[string]any{
					"ID": "user-1", "Name": "alice",
					"Keys": []map[string]any{{"ID": "ukey-1", "PrivateKey": armoredKey, "Primary": 1, "Active": 1}},
				},
			})
		case "/core/v4/addresses":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"Code": 1000,
				"Addresses": []map[string]any{{
					"ID": "addr-1", "Email": "alice@proton.me", "Send": 1, "Receive": 1, "Status": 1,
					"Keys": []map[string]any{{"ID": "akey-1", "PrivateKey": armoredKey, "Primary": 1, "Active": 1}},
				}},
			})
		case "/core/v4/keys":
			_ = json.NewEncoder(w).Encode(map[string]any{"Code": 1000, "RecipientType": 2, "Keys": []any{}})
		case "/core/v4/events/latest":
			_ = json.NewEncoder(w).Encode(map[string]any{"Code": 1000, "EventID": "ev-1"})
		case "/core/v4/events/ev-1":
			_ = json.NewEncoder(w).Encode(map[string]any{"Code": 1000, "EventID": "ev-1", "More": 0})
		case "/mail/v4/messages":
			_ = json.NewEncoder(w).Encode(map[string]any{"Code": 1000, "Message": map[string]any{"ID": "draft-lost"}})
		case "/mail/v4/messages/draft-lost":
			if r.Method == http.MethodPost {
				sendCount.Add(1)
				if postMode.Load() == postPermanent422 {
					w.WriteHeader(http.StatusUnprocessableEntity)
					_ = json.NewEncoder(w).Encode(map[string]any{"Code": 2500, "Error": "Recipient rejected"})
					return
				}
				if postMode.Load() == postJSON502 {
					w.WriteHeader(http.StatusBadGateway)
					_ = json.NewEncoder(w).Encode(map[string]any{"Code": 502, "Error": "Bad Gateway"})
					return
				}
				if hj, ok := w.(http.Hijacker); ok {
					if conn, _, err := hj.Hijack(); err == nil {
						_ = conn.Close()
						return
					}
				}
			}
			if r.Method == http.MethodGet {
				switch reconcileMode.Load() {
				case reconcileFail502:
					w.WriteHeader(http.StatusBadGateway)
					return
				case reconcileReceivedOnly:
					_ = json.NewEncoder(w).Encode(map[string]any{
						"Code": 1000,
						"Message": map[string]any{
							"ID":         "draft-lost",
							"ExternalID": "lost-3@proton.me",
							"LabelIDs":   []string{bridge.LabelInbox},
							"Flags":      int(goproton.MessageFlagReceived),
						},
					})
					return
				default:
					_ = json.NewEncoder(w).Encode(map[string]any{
						"Code": 1000,
						"Message": map[string]any{
							"ID":         "draft-lost",
							"ExternalID": "lost-1@proton.me",
							"LabelIDs":   []string{bridge.LabelSent, bridge.LabelAllMail},
							"Flags":      int(goproton.MessageFlagSent),
						},
					})
					return
				}
			}
			w.WriteHeader(http.StatusNotFound)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	dir := t.TempDir()
	s := store.New(dir)
	pw, err := s.Save("alice", store.SessionRecord{
		UID: "uid-1", AccessToken: "acc-1", RefreshToken: "ref-1", PrimaryKeyID: "ukey-1", SaltedKeyPass: saltedPass,
	})
	if err != nil {
		t.Fatal(err)
	}
	be := NewBackend(s, Options{HostURL: srv.URL, RateLimit: 1000, RateBurst: 1000, BaseTransport: srv.Client().Transport})
	hub := bridge.NewAccountHub(be, bridge.HubOptions{PollInterval: time.Hour})
	defer hub.Close()

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	smtpSrv := nbsmtp.NewServer(hub, nbsmtp.Options{InsecureAuth: true})
	go func() { _ = smtpSrv.Serve(ln) }()
	defer smtpSrv.Close()

	sendOverSMTP := func(msgID string) error {
		c, err := gosmtp.Dial(ln.Addr().String())
		if err != nil {
			return err
		}
		defer c.Close()
		if err := c.Auth(sasl.NewPlainClient("", "alice", pw)); err != nil {
			return err
		}
		raw := "From: alice@proton.me\r\nTo: ext@example.org\r\nSubject: lost\r\nMessage-ID: <" + msgID + ">\r\n\r\nhi"
		if err := c.SendMail("alice@proton.me", []string{"ext@example.org"}, strings.NewReader(raw)); err != nil {
			return err
		}
		return c.Quit()
	}

	if err := sendOverSMTP("lost-1@proton.me"); err != nil {
		t.Fatalf("reconciled lost SendDraft returned error: %v", err)
	}
	if got := sendCount.Load(); got != 1 {
		t.Fatalf("POST SendDraft count = %d, want 1", got)
	}

	postMode.Store(postJSON502)
	reconcileMode.Store(reconcileSent)
	if err := sendOverSMTP("lost-502@proton.me"); err != nil {
		t.Fatalf("reconciled 502 SendDraft returned error: %v", err)
	}

	postMode.Store(postDropTCP)
	reconcileMode.Store(reconcileReceivedOnly)
	if err := sendOverSMTP("lost-rec@proton.me"); err == nil || !strings.Contains(err.Error(), "554") {
		t.Fatalf("inconclusive received-only reconciliation returned %v, want 554", err)
	}

	reconcileMode.Store(reconcileFail502)
	err = sendOverSMTP("lost-2@proton.me")
	if err == nil {
		t.Fatal("expected error when both SendDraft and reconciliation fail")
	}
	if !strings.Contains(err.Error(), "554") {
		t.Fatalf("uncertain SendDraft returned %q, want 554 (must not return 451 inviting blind retry)", err.Error())
	}
	if got := sendCount.Load(); got != 4 {
		t.Fatalf("POST SendDraft count = %d, want 4 (no replay)", got)
	}

	postMode.Store(postPermanent422)
	err = sendOverSMTP("perm-422@proton.me")
	if err == nil || !strings.Contains(err.Error(), "554") {
		t.Fatalf("permanent 422 SendDraft returned %v, want 554 (not 451)", err)
	}
}
