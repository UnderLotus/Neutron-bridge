package imap_test

import (
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"net"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/emersion/go-imap/v2"
	"github.com/emersion/go-imap/v2/imapclient"

	"github.com/UnderLotus/Neutron-bridge/internal/bridge"
	nbimap "github.com/UnderLotus/Neutron-bridge/internal/imap"
	"github.com/UnderLotus/Neutron-bridge/internal/tlsutil"
)

func startTestIMAP(t *testing.T, hub *bridge.AccountHub, opts nbimap.Options) (string, func()) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	srv := nbimap.NewServer(hub, opts)
	go func() {
		_ = srv.Serve(ln)
	}()
	return ln.Addr().String(), func() {
		_ = srv.Close()
		_ = ln.Close()
	}
}

func dialAndLogin(t *testing.T, addr, user, pw string, opts *imapclient.Options) *imapclient.Client {
	t.Helper()
	c, err := imapclient.DialInsecure(addr, opts)
	if err != nil {
		t.Fatalf("DialInsecure: %v", err)
	}
	if err := c.Login(user, pw).Wait(); err != nil {
		_ = c.Close()
		t.Fatalf("Login: %v", err)
	}
	return c
}

func TestGodwitTwoPassSyncAndBodyCacheEviction(t *testing.T) {
	b := bridge.NewDemoBackend()
	acc, _ := b.OpenAccount(t.Context(), bridge.DemoUsername, bridge.DemoPassword)
	memAcc := acc.(*bridge.MemoryAccount)

	hub := bridge.NewAccountHub(b, bridge.HubOptions{
		BodyCacheBytes: 64 << 20,
		PollInterval:   time.Hour,
	})
	defer hub.Close()

	addr, stop := startTestIMAP(t, hub, nbimap.Options{InsecureAuth: true})
	defer stop()

	c := dialAndLogin(t, addr, bridge.DemoUsername, bridge.DemoPassword, nil)
	defer c.Close()

	listRes, err := c.List("", "*", &imap.ListOptions{
		ReturnSpecialUse: true,
		ReturnStatus:     &imap.StatusOptions{NumMessages: true, UIDNext: true, UIDValidity: true, NumUnseen: true},
	}).Collect()
	if err != nil {
		t.Fatalf("LIST: %v", err)
	}
	var sawInbox, sawSent bool
	for _, m := range listRes {
		if m.Mailbox == "INBOX" {
			sawInbox = true
			if m.Status == nil || m.Status.NumMessages == nil || *m.Status.NumMessages != 2 {
				t.Fatalf("INBOX LIST-STATUS unexpected: %+v", m.Status)
			}
		}
		if m.Mailbox == "Sent" {
			sawSent = true
		}
	}
	if !sawInbox || !sawSent {
		t.Fatalf("expected INBOX and Sent in LIST, got %+v", listRes)
	}

	sel, err := c.Select("INBOX", nil).Wait()
	if err != nil {
		t.Fatalf("SELECT INBOX: %v", err)
	}
	if sel.NumMessages != 2 || sel.UIDValidity == 0 {
		t.Fatalf("SELECT unexpected: %+v", sel)
	}

	var allUIDs imap.UIDSet
	allUIDs.AddRange(1, 0)
	hdrSec := &imap.FetchItemBodySection{
		Specifier:    imap.PartSpecifierHeader,
		HeaderFields: []string{"Message-ID", "In-Reply-To", "References", "From", "To", "Subject", "Date"},
		Peek:         true,
	}
	pass1, err := c.Fetch(allUIDs, &imap.FetchOptions{
		UID:           true,
		Flags:         true,
		InternalDate:  true,
		RFC822Size:    true,
		BodyStructure: &imap.FetchItemBodyStructure{Extended: true},
		BodySection:   []*imap.FetchItemBodySection{hdrSec},
	}).Collect()
	if err != nil {
		t.Fatalf("Pass 1 FETCH: %v", err)
	}
	if len(pass1) != 2 {
		t.Fatalf("Pass 1 len = %d, want 2", len(pass1))
	}
	hdr2 := string(pass1[1].FindBodySection(hdrSec))
	if !strings.Contains(hdr2, "In-Reply-To: <welcome-1@example.org>") {
		t.Fatalf("Pass 1 missing In-Reply-To header: %q", hdr2)
	}

	part1 := &imap.FetchItemBodySection{Part: []int{1}, Peek: true}
	pass2, err := c.Fetch(allUIDs, &imap.FetchOptions{
		UID:         true,
		BodySection: []*imap.FetchItemBodySection{part1},
	}).Collect()
	if err != nil {
		t.Fatalf("Pass 2 FETCH: %v", err)
	}
	if body := string(pass2[0].FindBodySection(part1)); !strings.Contains(body, "Hello from Neutron-bridge") {
		t.Fatalf("Pass 2 body unexpected: %q", body)
	}
	if got := memAcc.FetchCount("msg-1"); got != 1 {
		t.Fatalf("msg-1 FetchCount = %d, want 1 (BodyCache should serve Pass 2)", got)
	}
	if got := memAcc.FetchCount("msg-2"); got != 1 {
		t.Fatalf("msg-2 FetchCount = %d, want 1", got)
	}
}

func TestTwoClientSeqNumSafetyDeferredExpungeAndMultiAddIdle(t *testing.T) {
	b := bridge.NewMemoryBackend()
	acc := bridge.NewMemoryAccount("alice@example.org", "pw")
	base := time.Unix(1_700_000_000, 0)
	acc.AddRawMessage("m1", []string{bridge.LabelInbox, bridge.LabelAllMail}, true, base.Add(1*time.Second), "Subject: One\r\n\r\n1")
	acc.AddRawMessage("m2", []string{bridge.LabelInbox, bridge.LabelAllMail}, true, base.Add(2*time.Second), "Subject: Two\r\n\r\n2")
	acc.AddRawMessage("m3", []string{bridge.LabelInbox, bridge.LabelAllMail}, true, base.Add(3*time.Second), "Subject: Three\r\n\r\n3")
	b.AddAccount(acc)

	hub := bridge.NewAccountHub(b, bridge.HubOptions{PollInterval: time.Hour})
	defer hub.Close()

	addr, stop := startTestIMAP(t, hub, nbimap.Options{InsecureAuth: true})
	defer stop()

	cA := dialAndLogin(t, addr, "alice@example.org", "pw", nil)
	defer cA.Close()

	existsCh := make(chan uint32, 10)
	cB := dialAndLogin(t, addr, "alice@example.org", "pw", &imapclient.Options{
		UnilateralDataHandler: &imapclient.UnilateralDataHandler{
			Mailbox: func(d *imapclient.UnilateralDataMailbox) {
				if d.NumMessages != nil {
					existsCh <- *d.NumMessages
				}
			},
		},
	})
	defer cB.Close()

	if _, err := cA.Select("INBOX", nil).Wait(); err != nil {
		t.Fatal(err)
	}
	if _, err := cB.Select("INBOX", nil).Wait(); err != nil {
		t.Fatal(err)
	}

	var seq1 imap.SeqSet
	seq1.AddNum(1)
	if err := cA.Store(seq1, &imap.StoreFlags{Op: imap.StoreFlagsAdd, Silent: true, Flags: []imap.Flag{imap.FlagDeleted}}, nil).Close(); err != nil {
		t.Fatal(err)
	}
	if err := cA.Expunge().Close(); err != nil {
		t.Fatal(err)
	}

	var seq2 imap.SeqSet
	seq2.AddNum(2)
	msgs, err := cB.Store(seq2, &imap.StoreFlags{Op: imap.StoreFlagsAdd, Flags: []imap.Flag{imap.FlagFlagged}}, nil).Collect()
	if err != nil {
		t.Fatalf("Client B STORE 2: %v", err)
	}
	if len(msgs) != 1 || msgs[0].UID != 2 {
		t.Fatalf("Client B STORE 2 affected %+v, want UID 2 (m2), NOT UID 3 (m3)!", msgs)
	}

	if err := cB.Noop().Wait(); err != nil {
		t.Fatal(err)
	}
	idleCmd, err := cB.Idle()
	if err != nil {
		t.Fatalf("IDLE: %v", err)
	}

	acc.AddRawMessage("m4", []string{bridge.LabelInbox, bridge.LabelAllMail}, true, base.Add(4*time.Second), "Subject: Four\r\n\r\n4")
	acc.AddRawMessage("m5", []string{bridge.LabelInbox, bridge.LabelAllMail}, true, base.Add(5*time.Second), "Subject: Five\r\n\r\n5")
	active, _ := hub.Login(t.Context(), "alice@example.org", "pw")
	if err := active.PollEventsOnce(t.Context()); err != nil {
		t.Fatalf("PollEventsOnce: %v", err)
	}

	deadline := time.After(2 * time.Second)
	var lastCount uint32
	for lastCount < 4 {
		select {
		case n := <-existsCh:
			lastCount = n
		case <-deadline:
			t.Fatalf("timed out waiting for IDLE EXISTS=4, last=%d", lastCount)
		}
	}
	if err := idleCmd.Close(); err != nil {
		t.Fatalf("IDLE close: %v", err)
	}
}

func TestReadOnlyAndExamineBlockImplicitSeenAndWrites(t *testing.T) {
	b := bridge.NewDemoBackend()
	hub := bridge.NewAccountHub(b, bridge.HubOptions{PollInterval: time.Hour})
	defer hub.Close()

	addrRO, stopRO := startTestIMAP(t, hub, nbimap.Options{ReadOnly: true, InsecureAuth: true})
	defer stopRO()

	c := dialAndLogin(t, addrRO, bridge.DemoUsername, bridge.DemoPassword, nil)
	defer c.Close()

	sel, err := c.Select("INBOX", nil).Wait()
	if err != nil {
		t.Fatal(err)
	}
	if !sel.ReadOnly {
		t.Fatal("expected ReadOnly=true on --read-only server")
	}

	var uid1 imap.UIDSet
	uid1.AddNum(1)
	if _, err := c.Fetch(uid1, &imap.FetchOptions{
		BodySection: []*imap.FetchItemBodySection{{Peek: false}},
	}).Collect(); err != nil {
		t.Fatalf("non-peek FETCH on read-only: %v", err)
	}
	check, err := c.Fetch(uid1, &imap.FetchOptions{Flags: true}).Collect()
	if err != nil {
		t.Fatal(err)
	}
	for _, fl := range check[0].Flags {
		if fl == imap.FlagSeen {
			t.Fatal("non-PEEK FETCH set \\Seen on --read-only server!")
		}
	}

	if err := c.Store(uid1, &imap.StoreFlags{Op: imap.StoreFlagsAdd, Flags: []imap.Flag{imap.FlagSeen}}, nil).Close(); err == nil {
		t.Fatal("STORE succeeded on --read-only server")
	}
	if err := c.Expunge().Close(); err == nil {
		t.Fatal("EXPUNGE succeeded on --read-only server")
	}
	if _, err := c.Copy(uid1, "Archive").Wait(); err == nil {
		t.Fatal("COPY succeeded on --read-only server")
	}
	if _, err := c.Move(uid1, "Archive").Wait(); err == nil {
		t.Fatal("MOVE succeeded on --read-only server")
	}
	appCmd := c.Append("INBOX", int64(len("Subject: x\r\n\r\nhi")), nil)
	_, _ = appCmd.Write([]byte("Subject: x\r\n\r\nhi"))
	_ = appCmd.Close()
	if _, err := appCmd.Wait(); err == nil {
		t.Fatal("APPEND succeeded on --read-only server")
	}

	addrRW, stopRW := startTestIMAP(t, hub, nbimap.Options{ReadOnly: false, InsecureAuth: true})
	defer stopRW()

	cEx := dialAndLogin(t, addrRW, bridge.DemoUsername, bridge.DemoPassword, nil)
	defer cEx.Close()
	if _, err := cEx.Select("INBOX", &imap.SelectOptions{ReadOnly: true}).Wait(); err != nil {
		t.Fatal(err)
	}
	if _, err := cEx.Fetch(uid1, &imap.FetchOptions{
		BodySection: []*imap.FetchItemBodySection{{Peek: false}},
	}).Collect(); err != nil {
		t.Fatal(err)
	}
	check2, err := cEx.Fetch(uid1, &imap.FetchOptions{Flags: true}).Collect()
	if err != nil {
		t.Fatal(err)
	}
	for _, fl := range check2[0].Flags {
		if fl == imap.FlagSeen {
			t.Fatal("EXAMINE non-PEEK FETCH set \\Seen!")
		}
	}
}

func TestSearchBodyTextAndBudgetLimit(t *testing.T) {
	b := bridge.NewMemoryBackend()
	acc := bridge.NewMemoryAccount("alice@example.org", "pw")
	base := time.Unix(1_700_000_000, 0)
	raw := "From: ada@example.org\r\n" +
		"To: alice@example.org\r\n" +
		"Subject: HeaderOnlyToken\r\n" +
		"MIME-Version: 1.0\r\n" +
		"Content-Type: text/plain; charset=utf-8\r\n" +
		"Content-Transfer-Encoding: base64\r\n" +
		"\r\n" +
		base64.StdEncoding.EncodeToString([]byte("SecretNeedle\n")) + "\r\n"
	acc.AddRawMessage("m1", []string{bridge.LabelInbox, bridge.LabelAllMail}, true, base, raw)
	b.AddAccount(acc)

	hub := bridge.NewAccountHub(b, bridge.HubOptions{PollInterval: time.Hour})
	defer hub.Close()

	addr, stop := startTestIMAP(t, hub, nbimap.Options{MaxBodySearch: 1, InsecureAuth: true})
	defer stop()

	c := dialAndLogin(t, addr, "alice@example.org", "pw", nil)
	defer c.Close()
	if _, err := c.Select("INBOX", nil).Wait(); err != nil {
		t.Fatal(err)
	}

	resBody, err := c.UIDSearch(&imap.SearchCriteria{Body: []string{"SecretNeedle"}}, nil).Wait()
	if err != nil || len(resBody.AllUIDs()) != 1 {
		t.Fatalf("SEARCH BODY base64 = (%v, %v), want 1 UID", resBody, err)
	}
	resBodyHdr, err := c.UIDSearch(&imap.SearchCriteria{Body: []string{"HeaderOnlyToken"}}, nil).Wait()
	if err != nil || len(resBodyHdr.AllUIDs()) != 0 {
		t.Fatalf("SEARCH BODY matched top-level header: %v", resBodyHdr)
	}
	resTextHdr, err := c.UIDSearch(&imap.SearchCriteria{Text: []string{"HeaderOnlyToken"}}, nil).Wait()
	if err != nil || len(resTextHdr.AllUIDs()) != 1 {
		t.Fatalf("SEARCH TEXT header = (%v, %v), want 1 UID", resTextHdr, err)
	}

	acc.AddRawMessage("m2", []string{bridge.LabelInbox, bridge.LabelAllMail}, true, base.Add(time.Second), "Subject: HeaderOnlyToken 2\r\n\r\nsecond")
	active, _ := hub.Login(t.Context(), "alice@example.org", "pw")
	if err := active.PollEventsOnce(t.Context()); err != nil {
		t.Fatalf("PollEventsOnce: %v", err)
	}
	if err := c.Noop().Wait(); err != nil {
		t.Fatal(err)
	}

	resMeta, err := c.UIDSearch(&imap.SearchCriteria{Header: []imap.SearchCriteriaHeaderField{{Key: "Subject", Value: "HeaderOnlyToken"}}}, nil).Wait()
	if err != nil || len(resMeta.AllUIDs()) != 2 {
		t.Fatalf("metadata SEARCH = (%v, %v), want 2 UIDs", resMeta, err)
	}
	if got := acc.FetchCount("m2"); got != 0 {
		t.Fatalf("metadata SEARCH fetched m2 body %d times, want 0", got)
	}

	_, err = c.UIDSearch(&imap.SearchCriteria{Body: []string{"SecretNeedle"}}, nil).Wait()
	var imapErr *imap.Error
	if !errors.As(err, &imapErr) || imapErr.Code != imap.ResponseCodeLimit {
		t.Fatalf("over-budget BODY SEARCH err = %v, want NO [LIMIT]", err)
	}
}

func TestRestartPreservesUIDValidityAndUIDsAndTLS(t *testing.T) {
	dir := t.TempDir()
	tlsCfg, certPath, err := tlsutil.LoadOrGenerate(dir)
	if err != nil {
		t.Fatal(err)
	}
	certPEM, _ := os.ReadFile(certPath)
	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(certPEM)

	b1 := bridge.NewDemoBackend()
	hub1 := bridge.NewAccountHub(b1, bridge.HubOptions{ConfigDir: dir, PollInterval: time.Hour})
	addr1, stop1 := startTestIMAP(t, hub1, nbimap.Options{TLSConfig: tlsCfg})

	c1, err := imapclient.DialStartTLS(addr1, &imapclient.Options{
		TLSConfig: &tls.Config{RootCAs: pool, ServerName: "127.0.0.1"},
	})
	if err != nil {
		t.Fatalf("DialStartTLS: %v", err)
	}
	if err := c1.Login(bridge.DemoUsername, bridge.DemoPassword).Wait(); err != nil {
		t.Fatal(err)
	}
	sel1, err := c1.Select("INBOX", nil).Wait()
	if err != nil {
		t.Fatal(err)
	}
	_ = c1.Close()
	stop1()
	_ = hub1.Close()

	b2 := bridge.NewDemoBackend()
	hub2 := bridge.NewAccountHub(b2, bridge.HubOptions{ConfigDir: dir, PollInterval: time.Hour})
	defer hub2.Close()

	ln, err := tls.Listen("tcp", "127.0.0.1:0", tlsCfg)
	if err != nil {
		t.Fatal(err)
	}
	srv2 := nbimap.NewServer(hub2, nbimap.Options{TLSConfig: tlsCfg})
	go func() { _ = srv2.Serve(ln) }()
	defer srv2.Close()

	c2, err := imapclient.DialTLS(ln.Addr().String(), &imapclient.Options{
		TLSConfig: &tls.Config{RootCAs: pool, ServerName: "127.0.0.1"},
	})
	if err != nil {
		t.Fatalf("DialTLS: %v", err)
	}
	defer c2.Close()
	if err := c2.Login(bridge.DemoUsername, bridge.DemoPassword).Wait(); err != nil {
		t.Fatal(err)
	}
	sel2, err := c2.Select("INBOX", nil).Wait()
	if err != nil {
		t.Fatal(err)
	}
	if sel2.UIDValidity != sel1.UIDValidity || sel2.UIDNext != sel1.UIDNext {
		t.Fatalf("restart changed UID state: before=(val=%d next=%d) after=(val=%d next=%d)",
			sel1.UIDValidity, sel1.UIDNext, sel2.UIDValidity, sel2.UIDNext)
	}
}

func TestSingleExpungeDeliveryMoveAndSilentClose(t *testing.T) {
	b := bridge.NewMemoryBackend()
	acc := bridge.NewMemoryAccount("alice@example.org", "pw")
	base := time.Unix(1_700_000_000, 0)
	acc.AddRawMessage("m1", []string{bridge.LabelInbox, bridge.LabelAllMail}, true, base.Add(1*time.Second), "Subject: 1\r\n\r\n1")
	acc.AddRawMessage("m2", []string{bridge.LabelInbox, bridge.LabelAllMail}, true, base.Add(2*time.Second), "Subject: 2\r\n\r\n2")
	acc.AddRawMessage("m3", []string{bridge.LabelInbox, bridge.LabelAllMail}, true, base.Add(3*time.Second), "Subject: 3\r\n\r\n3")
	acc.AddRawMessage("m4", []string{bridge.LabelInbox, bridge.LabelAllMail}, true, base.Add(4*time.Second), "Subject: 4\r\n\r\n4")
	b.AddAccount(acc)

	hub := bridge.NewAccountHub(b, bridge.HubOptions{PollInterval: time.Hour})
	defer hub.Close()
	addr, stop := startTestIMAP(t, hub, nbimap.Options{InsecureAuth: true})
	defer stop()

	var issuerExpunges, observerExpunges []uint32
	cIssuer := dialAndLogin(t, addr, "alice@example.org", "pw", &imapclient.Options{
		UnilateralDataHandler: &imapclient.UnilateralDataHandler{
			Expunge: func(seq uint32) { issuerExpunges = append(issuerExpunges, seq) },
		},
	})
	defer cIssuer.Close()
	cObs := dialAndLogin(t, addr, "alice@example.org", "pw", &imapclient.Options{
		UnilateralDataHandler: &imapclient.UnilateralDataHandler{
			Expunge: func(seq uint32) { observerExpunges = append(observerExpunges, seq) },
		},
	})
	defer cObs.Close()

	if _, err := cIssuer.Select("INBOX", nil).Wait(); err != nil {
		t.Fatal(err)
	}
	if _, err := cObs.Select("INBOX", nil).Wait(); err != nil {
		t.Fatal(err)
	}

	var seq1 imap.SeqSet
	seq1.AddNum(1)
	if err := cIssuer.Store(seq1, &imap.StoreFlags{Op: imap.StoreFlagsAdd, Silent: true, Flags: []imap.Flag{imap.FlagDeleted}}, nil).Close(); err != nil {
		t.Fatal(err)
	}
	expSeqs, err := cIssuer.Expunge().Collect()
	if err != nil {
		t.Fatal(err)
	}
	totalIssuerExp := len(expSeqs) + len(issuerExpunges)
	if totalIssuerExp != 1 {
		t.Fatalf("issuer received %d EXPUNGE responses (cmd=%v unilateral=%v), want exactly 1", totalIssuerExp, expSeqs, issuerExpunges)
	}
	if err := cObs.Noop().Wait(); err != nil {
		t.Fatal(err)
	}
	if len(observerExpunges) != 1 || observerExpunges[0] != 1 {
		t.Fatalf("observer received %v, want [1]", observerExpunges)
	}

	issuerExpunges = nil
	observerExpunges = nil
	var uid2 imap.UIDSet
	uid2.AddNum(2)
	if _, err := cIssuer.Move(uid2, "Archive").Wait(); err != nil {
		t.Fatalf("MOVE: %v", err)
	}
	if len(issuerExpunges) != 1 {
		t.Fatalf("MOVE issuer received %v EXPUNGEs, want exactly 1", issuerExpunges)
	}
	if err := cObs.Noop().Wait(); err != nil {
		t.Fatal(err)
	}
	if len(observerExpunges) != 1 {
		t.Fatalf("MOVE observer received %v EXPUNGEs, want exactly 1", observerExpunges)
	}

	issuerExpunges = nil
	if err := cIssuer.Store(seq1, &imap.StoreFlags{Op: imap.StoreFlagsAdd, Silent: true, Flags: []imap.Flag{imap.FlagDeleted}}, nil).Close(); err != nil {
		t.Fatal(err)
	}
	if err := cIssuer.UnselectAndExpunge().Wait(); err != nil {
		t.Fatalf("CLOSE: %v", err)
	}
	if len(issuerExpunges) != 0 {
		t.Fatalf("CLOSE emitted %v EXPUNGEs to issuer, want silent (0)", issuerExpunges)
	}
}

func TestDeferredTailDeletionDoesNotRetargetStoreStar(t *testing.T) {
	b := bridge.NewMemoryBackend()
	acc := bridge.NewMemoryAccount("alice@example.org", "pw")
	base := time.Unix(1_700_000_000, 0)
	acc.AddRawMessage("m1", []string{bridge.LabelInbox, bridge.LabelAllMail}, true, base.Add(1*time.Second), "Subject: 1\r\n\r\n1")
	acc.AddRawMessage("m2", []string{bridge.LabelInbox, bridge.LabelAllMail}, true, base.Add(2*time.Second), "Subject: 2\r\n\r\n2")
	b.AddAccount(acc)

	hub := bridge.NewAccountHub(b, bridge.HubOptions{PollInterval: time.Hour})
	defer hub.Close()
	addr, stop := startTestIMAP(t, hub, nbimap.Options{InsecureAuth: true})
	defer stop()

	cA := dialAndLogin(t, addr, "alice@example.org", "pw", nil)
	defer cA.Close()
	cB := dialAndLogin(t, addr, "alice@example.org", "pw", nil)
	defer cB.Close()

	if _, err := cA.Select("INBOX", nil).Wait(); err != nil {
		t.Fatal(err)
	}
	if _, err := cB.Select("INBOX", nil).Wait(); err != nil {
		t.Fatal(err)
	}

	var seq2 imap.SeqSet
	seq2.AddNum(2)
	if err := cA.Store(seq2, &imap.StoreFlags{Op: imap.StoreFlagsAdd, Silent: true, Flags: []imap.Flag{imap.FlagDeleted}}, nil).Close(); err != nil {
		t.Fatal(err)
	}
	if err := cA.Expunge().Close(); err != nil {
		t.Fatal(err)
	}

	var star imap.SeqSet
	star.AddRange(0, 0)
	res, err := cB.Store(star, &imap.StoreFlags{Op: imap.StoreFlagsAdd, Flags: []imap.Flag{imap.FlagFlagged}}, nil).Collect()
	if err != nil {
		t.Fatalf("STORE *: %v", err)
	}
	if len(res) != 0 {
		t.Fatalf("STORE * after deferred tail delete mutated %+v, want 0 messages!", res)
	}

	var uid1 imap.UIDSet
	uid1.AddNum(1)
	check, err := cA.Fetch(uid1, &imap.FetchOptions{Flags: true}).Collect()
	if err != nil {
		t.Fatal(err)
	}
	for _, fl := range check[0].Flags {
		if fl == imap.FlagFlagged {
			t.Fatal("UID 1 was falsely flagged by Client B's STORE *!")
		}
	}
}

func TestConcurrentFlagMutationsAcrossInboxAndAllMailRace(t *testing.T) {
	b := bridge.NewMemoryBackend()
	acc := bridge.NewMemoryAccount("alice@example.org", "pw")
	acc.AddRawMessage("m1", []string{bridge.LabelInbox, bridge.LabelAllMail}, true, time.Now(), "Subject: race\r\n\r\nhi")
	b.AddAccount(acc)

	hub := bridge.NewAccountHub(b, bridge.HubOptions{PollInterval: time.Hour})
	defer hub.Close()
	addr, stop := startTestIMAP(t, hub, nbimap.Options{InsecureAuth: true})
	defer stop()

	c1 := dialAndLogin(t, addr, "alice@example.org", "pw", nil)
	defer c1.Close()
	c2 := dialAndLogin(t, addr, "alice@example.org", "pw", nil)
	defer c2.Close()

	if _, err := c1.Select("INBOX", nil).Wait(); err != nil {
		t.Fatal(err)
	}
	if _, err := c2.Select("All Mail", nil).Wait(); err != nil {
		t.Fatal(err)
	}

	var seq1 imap.SeqSet
	seq1.AddNum(1)
	done := make(chan error, 2)
	go func() {
		for i := 0; i < 10; i++ {
			if err := c1.Store(seq1, &imap.StoreFlags{Op: imap.StoreFlagsAdd, Silent: true, Flags: []imap.Flag{imap.FlagFlagged}}, nil).Close(); err != nil {
				done <- err
				return
			}
			if err := c1.Store(seq1, &imap.StoreFlags{Op: imap.StoreFlagsDel, Silent: true, Flags: []imap.Flag{imap.FlagFlagged}}, nil).Close(); err != nil {
				done <- err
				return
			}
		}
		done <- nil
	}()
	go func() {
		for i := 0; i < 10; i++ {
			if err := c2.Store(seq1, &imap.StoreFlags{Op: imap.StoreFlagsAdd, Silent: true, Flags: []imap.Flag{imap.FlagSeen}}, nil).Close(); err != nil {
				done <- err
				return
			}
			if err := c2.Store(seq1, &imap.StoreFlags{Op: imap.StoreFlagsDel, Silent: true, Flags: []imap.Flag{imap.FlagSeen}}, nil).Close(); err != nil {
				done <- err
				return
			}
		}
		done <- nil
	}()
	for i := 0; i < 2; i++ {
		if err := <-done; err != nil {
			t.Fatalf("concurrent STORE err: %v", err)
		}
	}
}

func TestCopyAndMoveGuardsAndCopyUID(t *testing.T) {
	b := bridge.NewMemoryBackend()
	acc := bridge.NewMemoryAccount("alice@example.org", "pw")
	base := time.Unix(1_700_000_000, 0)
	acc.AddRawMessage("m1", []string{bridge.LabelInbox, bridge.LabelAllMail}, true, base.Add(1*time.Second), "Subject: First\r\n\r\n1")
	acc.AddRawMessage("m2", []string{bridge.LabelInbox, bridge.LabelAllMail}, true, base.Add(2*time.Second), "Subject: Second\r\n\r\n2")
	b.AddAccount(acc)

	hub := bridge.NewAccountHub(b, bridge.HubOptions{PollInterval: time.Hour})
	defer hub.Close()
	addr, stop := startTestIMAP(t, hub, nbimap.Options{InsecureAuth: true})
	defer stop()

	c := dialAndLogin(t, addr, "alice@example.org", "pw", nil)
	defer c.Close()

	var seq1, seq2, seq12, allSeq imap.SeqSet
	seq1.AddNum(1)
	seq2.AddNum(2)
	seq12.AddRange(1, 2)
	allSeq.AddRange(1, 0)

	if _, err := c.Select("INBOX", nil).Wait(); err != nil {
		t.Fatal(err)
	}
	if _, err := c.Copy(seq1, "Archive").Wait(); err == nil {
		t.Fatal("COPY INBOX -> exclusive Archive must fail")
	}
	if _, err := c.Copy(seq1, "INBOX").Wait(); err == nil {
		t.Fatal("same-mailbox COPY 1 INBOX must fail")
	}
	if st, err := c.Status("INBOX", &imap.StatusOptions{NumMessages: true}).Wait(); err != nil || *st.NumMessages != 2 {
		t.Fatalf("INBOX count after rejected COPY = %+v, want 2", st)
	}

	if _, err := c.Select("All Mail", nil).Wait(); err != nil {
		t.Fatal(err)
	}
	if _, err := c.Copy(allSeq, "Archive").Wait(); err == nil {
		t.Fatal("COPY All Mail -> exclusive Archive must fail")
	}
	if st, err := c.Status("INBOX", &imap.StatusOptions{NumMessages: true}).Wait(); err != nil || *st.NumMessages != 2 {
		t.Fatalf("INBOX count after rejected All Mail->Archive COPY = %+v, want 2", st)
	}

	if _, err := c.Select("Starred", nil).Wait(); err != nil {
		t.Fatal(err)
	}
	if _, err := c.Select("INBOX", nil).Wait(); err != nil {
		t.Fatal(err)
	}
	cp2, err := c.Copy(seq2, "Starred").Wait()
	if err != nil {
		t.Fatalf("COPY 2 Starred: %v", err)
	}
	if cp2 == nil || cp2.DestUIDs.String() != "1" {
		t.Fatalf("COPY 2 Starred COPYUID = %+v, want DestUIDs=1", cp2)
	}
	if st, err := c.Status("INBOX", &imap.StatusOptions{NumMessages: true}).Wait(); err != nil || *st.NumMessages != 2 {
		t.Fatalf("INBOX count after non-exclusive COPY = %+v, want 2", st)
	}
	if _, err := c.Copy(seq12, "Starred").Wait(); err == nil {
		t.Fatal("COPY 1:2 Starred must fail when m2 is already in Starred")
	}
	if st, err := c.Status("Starred", &imap.StatusOptions{NumMessages: true}).Wait(); err != nil || *st.NumMessages != 1 {
		t.Fatalf("Starred count after rejected overlapping COPY = %+v, want 1", st)
	}

	if _, err := c.Select("Starred", nil).Wait(); err != nil {
		t.Fatal(err)
	}
	if _, err := c.Move(seq1, "Starred").Wait(); err == nil {
		t.Fatal("same-mailbox MOVE Starred -> Starred must fail")
	}
	if st, err := c.Status("Starred", &imap.StatusOptions{NumMessages: true}).Wait(); err != nil || *st.NumMessages != 1 {
		t.Fatalf("Starred count after rejected same-mailbox MOVE = %+v, want 1", st)
	}

	if _, err := c.Select("INBOX", nil).Wait(); err != nil {
		t.Fatal(err)
	}
	mvRes, err := c.Move(seq12, "Starred").Wait()
	if err != nil {
		t.Fatalf("MOVE 1:2 Starred: %v", err)
	}
	if mvRes != nil && (mvRes.DestUIDs != nil || mvRes.SourceUIDs != nil) {
		t.Fatalf("reversed-order MOVE emitted lying COPYUID: %+v", mvRes)
	}

	// All Mail is a virtual view: COPY into, MOVE in/out, EXPUNGE, and APPEND must be rejected.
	if _, err := c.Copy(seq1, "All Mail").Wait(); err == nil {
		t.Fatal("COPY into All Mail must be rejected")
	}
	if _, err := c.Move(seq1, "All Mail").Wait(); err == nil {
		t.Fatal("MOVE into All Mail must be rejected")
	}
	appAll := c.Append("All Mail", int64(len("Subject: x\r\n\r\nhi")), nil)
	_, _ = appAll.Write([]byte("Subject: x\r\n\r\nhi"))
	_ = appAll.Close()
	if _, err := appAll.Wait(); err == nil {
		t.Fatal("APPEND into All Mail must be rejected")
	}
	selAll, err := c.Select("All Mail", nil).Wait()
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range selAll.PermanentFlags {
		if f == imap.FlagDeleted {
			t.Fatalf("All Mail must not advertise permanent \\Deleted flag: %v", selAll.PermanentFlags)
		}
	}
	if _, err := c.Move(seq1, "Archive").Wait(); err == nil {
		t.Fatal("MOVE out of All Mail must be rejected")
	}
	if err := c.Store(seq1, &imap.StoreFlags{Op: imap.StoreFlagsAdd, Silent: true, Flags: []imap.Flag{imap.FlagDeleted}}, nil).Close(); err == nil {
		t.Fatal("STORE +FLAGS (\\Deleted) in All Mail must be rejected")
	}
	// Ordinary non-destructive CLOSE on All Mail must succeed and leave selected state.
	if err := c.UnselectAndExpunge().Wait(); err != nil {
		t.Fatalf("CLOSE on All Mail failed: %v", err)
	}
	if _, err := c.Fetch(seq1, &imap.FetchOptions{UID: true}).Collect(); err == nil {
		t.Fatal("expected FETCH after CLOSE on All Mail to fail (unselected)")
	}
}

func TestExpungePermanentDeleteReverifiesLabelsAndProtectsRestoredMessage(t *testing.T) {
	b := bridge.NewMemoryBackend()
	acc := bridge.NewMemoryAccount("u@example.org", "pw")
	now := time.Date(2025, 6, 1, 12, 0, 0, 0, time.UTC)
	acc.AddRawMessage("m-keep", []string{bridge.LabelTrash, bridge.LabelAllMail}, false, now, "Subject: Restored\r\n\r\nkeep me")
	acc.AddRawMessage("m-gone", []string{bridge.LabelTrash, bridge.LabelAllMail}, false, now.Add(time.Second), "Subject: Gone\r\n\r\ndelete me")
	acc.AddRawMessage("m-spam", []string{bridge.LabelSpam, bridge.LabelAllMail}, false, now.Add(2*time.Second), "Subject: Spam\r\n\r\njunk")
	b.AddAccount(acc)

	hub := bridge.NewAccountHub(b, bridge.HubOptions{PollInterval: time.Hour})
	defer hub.Close()
	addr, stop := startTestIMAP(t, hub, nbimap.Options{InsecureAuth: true})
	defer stop()

	c := dialAndLogin(t, addr, "u@example.org", "pw", nil)
	defer c.Close()

	if _, err := c.Select("Trash", nil).Wait(); err != nil {
		t.Fatal(err)
	}
	// Warm BodyCache for m-keep to verify it is not evicted when skipped from permanent delete.
	var seq12 imap.SeqSet
	seq12.AddRange(1, 2)
	if _, err := c.Fetch(seq12, &imap.FetchOptions{
		BodySection: []*imap.FetchItemBodySection{{Peek: true}},
	}).Collect(); err != nil {
		t.Fatal(err)
	}
	if err := c.Store(seq12, &imap.StoreFlags{Op: imap.StoreFlagsAdd, Silent: true, Flags: []imap.Flag{imap.FlagDeleted}}, nil).Close(); err != nil {
		t.Fatal(err)
	}

	// Simulate another device restoring m-keep to INBOX before our next poll.
	acc.SetLabelsExternal("m-keep", []string{bridge.LabelInbox, bridge.LabelAllMail})

	if err := c.Expunge().Close(); err != nil {
		t.Fatalf("Expunge Trash: %v", err)
	}
	if !acc.HasMessage("m-keep") {
		t.Fatal("m-keep was permanently deleted despite having been restored to INBOX")
	}
	if acc.HasMessage("m-gone") {
		t.Fatal("m-gone should have been permanently deleted from Trash")
	}

	// Spam EXPUNGE must move to Trash instead of permanently deleting.
	if _, err := c.Select("Spam", nil).Wait(); err != nil {
		t.Fatal(err)
	}
	var seq1 imap.SeqSet
	seq1.AddNum(1)
	if err := c.Store(seq1, &imap.StoreFlags{Op: imap.StoreFlagsAdd, Silent: true, Flags: []imap.Flag{imap.FlagDeleted}}, nil).Close(); err != nil {
		t.Fatal(err)
	}
	if err := c.Expunge().Close(); err != nil {
		t.Fatalf("Expunge Spam: %v", err)
	}
	if !acc.HasMessage("m-spam") {
		t.Fatal("m-spam was permanently deleted instead of moved to Trash")
	}
	metas, err := acc.GetMessagesMetadata(t.Context(), []string{"m-spam"})
	if err != nil || len(metas) != 1 || !metas[0].HasLabel(bridge.LabelTrash) {
		t.Fatalf("m-spam metadata after Spam EXPUNGE = %+v (err=%v), want LabelTrash", metas, err)
	}
}

func TestDraftContentUpdateInvalidatesCacheAndReissuesUID(t *testing.T) {
	b := bridge.NewMemoryBackend()
	acc := bridge.NewMemoryAccount("u@example.org", "pw")
	now := time.Date(2025, 6, 2, 12, 0, 0, 0, time.UTC)
	acc.AddRawMessage("d1", []string{bridge.LabelDrafts, bridge.LabelAllMail}, false, now, "Subject: Draft v1\r\n\r\nbody-v1")
	b.AddAccount(acc)

	hub := bridge.NewAccountHub(b, bridge.HubOptions{PollInterval: time.Hour})
	defer hub.Close()
	addr, stop := startTestIMAP(t, hub, nbimap.Options{InsecureAuth: true})
	defer stop()

	c := dialAndLogin(t, addr, "u@example.org", "pw", nil)
	defer c.Close()

	if _, err := c.Select("Drafts", nil).Wait(); err != nil {
		t.Fatal(err)
	}
	var seq1 imap.SeqSet
	seq1.AddNum(1)
	fullSec := &imap.FetchItemBodySection{Peek: true}
	r1, err := c.Fetch(seq1, &imap.FetchOptions{UID: true, BodySection: []*imap.FetchItemBodySection{fullSec}}).Collect()
	if err != nil || len(r1) != 1 || !strings.Contains(string(r1[0].FindBodySection(fullSec)), "body-v1") {
		t.Fatalf("initial Draft fetch = %+v err=%v", r1, err)
	}
	uid1 := r1[0].UID

	// Update draft body externally (ContentChanged=true) followed by a flag update in the same poll.
	acc.UpdateExternalContent("d1", "Subject: Draft v2\r\n\r\nbody-v2", now.Add(time.Minute))
	_ = acc.SetRead(t.Context(), []string{"d1"}, false)

	active, err := hub.Login(t.Context(), "u@example.org", "pw")
	if err != nil {
		t.Fatal(err)
	}
	if err := active.PollEventsOnce(t.Context()); err != nil {
		t.Fatalf("PollEventsOnce: %v", err)
	}
	if err := c.Noop().Wait(); err != nil {
		t.Fatal(err)
	}

	r2, err := c.Fetch(seq1, &imap.FetchOptions{UID: true, BodySection: []*imap.FetchItemBodySection{fullSec}}).Collect()
	if err != nil || len(r2) != 1 {
		t.Fatalf("updated Draft fetch = %+v err=%v", r2, err)
	}
	if r2[0].UID <= uid1 {
		t.Fatalf("draft content update did not reissue UID: old=%d new=%d", uid1, r2[0].UID)
	}
	if !strings.Contains(string(r2[0].FindBodySection(fullSec)), "body-v2") {
		t.Fatalf("draft fetch returned stale body: %q", string(r2[0].FindBodySection(fullSec)))
	}

	// Regression: marking draft v2 deleted, editing externally to v3 before polling,
	// then issuing UID EXPUNGE <uid2> must NOT delete v3.
	uid2 := r2[0].UID
	if err := c.Store(seq1, &imap.StoreFlags{Op: imap.StoreFlagsAdd, Silent: true, Flags: []imap.Flag{imap.FlagDeleted}}, nil).Close(); err != nil {
		t.Fatal(err)
	}
	acc.UpdateExternalContent("d1", "Subject: Draft v3\r\n\r\nbody-v3", now.Add(2*time.Minute))
	var oldUIDSet imap.UIDSet
	oldUIDSet.AddNum(uid2)
	if err := c.UIDExpunge(oldUIDSet).Close(); err != nil {
		t.Fatalf("UID EXPUNGE old draft UID: %v", err)
	}
	if !acc.HasMessage("d1") {
		t.Fatal("UID EXPUNGE of stale draft UID deleted newer draft v3")
	}
	r3, err := c.Fetch(seq1, &imap.FetchOptions{UID: true, BodySection: []*imap.FetchItemBodySection{fullSec}}).Collect()
	if err != nil || len(r3) != 1 || r3[0].UID <= uid2 || !strings.Contains(string(r3[0].FindBodySection(fullSec)), "body-v3") {
		t.Fatalf("draft v3 fetch after safe UID EXPUNGE = %+v err=%v", r3, err)
	}

	// Regression: warm draft edited externally followed by ReloadFolder (RefreshMail path)
	// must reissue UID and serve the updated body, never stale cache.
	uid3 := r3[0].UID
	acc.UpdateExternalContent("d1", "Subject: Draft v4\r\n\r\nbody-v4", now.Add(3*time.Minute))
	if err := active.ReloadFolder(t.Context(), bridge.LabelDrafts); err != nil {
		t.Fatalf("ReloadFolder(Drafts): %v", err)
	}
	if err := c.Noop().Wait(); err != nil {
		t.Fatal(err)
	}
	r4, err := c.Fetch(seq1, &imap.FetchOptions{UID: true, BodySection: []*imap.FetchItemBodySection{fullSec}}).Collect()
	if err != nil || len(r4) != 1 || r4[0].UID <= uid3 || !strings.Contains(string(r4[0].FindBodySection(fullSec)), "body-v4") {
		t.Fatalf("draft v4 fetch after ReloadFolder = %+v err=%v", r4, err)
	}

	// Drain the already-reloaded v4 event so the mid-IO test actually reaches GetMessagesMetadata.
	if err := active.PollEventsOnce(t.Context()); err != nil {
		t.Fatal(err)
	}
	if err := c.Noop().Wait(); err != nil {
		t.Fatal(err)
	}
	r4Cur, err := c.Fetch(seq1, &imap.FetchOptions{UID: true}).Collect()
	if err != nil || len(r4Cur) != 1 {
		t.Fatalf("r4Cur = %+v err=%v", r4Cur, err)
	}
	uid4 := r4Cur[0].UID
	if err := c.Store(seq1, &imap.StoreFlags{Op: imap.StoreFlagsAdd, Silent: true, Flags: []imap.Flag{imap.FlagDeleted}}, nil).Close(); err != nil {
		t.Fatal(err)
	}
	hookFired := false
	acc.SetOnGetMessagesMetadata(func(_ []string) {
		acc.SetOnGetMessagesMetadata(nil)
		hookFired = true
		// Same timestamp, same byte length, same subject, 0 attachments as v4.
		acc.UpdateExternalContent("d1", "Subject: Draft v4\r\n\r\nbody-v5", now.Add(3*time.Minute))
		_ = active.PollEventsOnce(t.Context())
	})
	var uid4Set imap.UIDSet
	uid4Set.AddNum(uid4)
	if err := c.UIDExpunge(uid4Set).Close(); err != nil {
		t.Fatalf("UID EXPUNGE during mid-IO edit: %v", err)
	}
	if !hookFired {
		t.Fatal("expected GetMessagesMetadata hook to run during UID EXPUNGE")
	}
	if !acc.HasMessage("d1") {
		t.Fatal("UID EXPUNGE deleted replacement draft published during metadata I/O")
	}
	r5, err := c.Fetch(seq1, &imap.FetchOptions{UID: true, BodySection: []*imap.FetchItemBodySection{fullSec}}).Collect()
	if err != nil || len(r5) != 1 || r5[0].UID <= uid4 || !strings.Contains(string(r5[0].FindBodySection(fullSec)), "body-v5") {
		t.Fatalf("replacement draft v5 after mid-IO UID EXPUNGE = uid:%d (want >%d) body:%q err=%v",
			r5[0].UID, uid4, string(r5[0].FindBodySection(fullSec)), err)
	}

	// Regression: destructive EXPUNGE must fail closed when event drain stops with More=true.
	if err := c.Store(seq1, &imap.StoreFlags{Op: imap.StoreFlagsAdd, Silent: true, Flags: []imap.Flag{imap.FlagDeleted}}, nil).Close(); err != nil {
		t.Fatal(err)
	}
	acc.SetForceEventMore(true)
	if err := c.Expunge().Close(); err == nil {
		t.Fatal("expected permanent EXPUNGE to fail closed when event stream stops with More=true")
	}
	acc.SetForceEventMore(false)
	if !acc.HasMessage("d1") {
		t.Fatal("d1 was deleted despite incomplete event drain")
	}
	// Clear \Deleted before testing STORE -> CLOSE replacement isolation.
	if err := c.Store(seq1, &imap.StoreFlags{Op: imap.StoreFlagsDel, Silent: true, Flags: []imap.Flag{imap.FlagDeleted}}, nil).Close(); err != nil {
		t.Fatal(err)
	}

	// Regression: UID STORE +FLAGS.SILENT (\Seen \Deleted) on an old draft UID while a
	// concurrent edit + poll replaces it during SetRead must NOT mark the new UID
	// \Deleted, so a subsequent CLOSE leaves the replacement draft untouched.
	uid5 := r5[0].UID
	storeHookFired := false
	acc.SetOnSetRead(func(_ []string) {
		acc.SetOnSetRead(nil)
		storeHookFired = true
		acc.UpdateExternalContent("d1", "Subject: Draft v6\r\n\r\nbody-v6-keep", now.Add(4*time.Minute))
		_ = active.PollEventsOnce(t.Context())
	})
	var uid5Set imap.UIDSet
	uid5Set.AddNum(uid5)
	if err := c.Store(uid5Set, &imap.StoreFlags{
		Op:     imap.StoreFlagsAdd,
		Silent: true,
		Flags:  []imap.Flag{imap.FlagSeen, imap.FlagDeleted},
	}, nil).Close(); err != nil {
		t.Fatalf("UID STORE during replacement: %v", err)
	}
	if !storeHookFired {
		t.Fatal("expected SetRead hook to run during UID STORE")
	}
	if err := c.UnselectAndExpunge().Wait(); err != nil {
		t.Fatalf("CLOSE after replaced UID STORE: %v", err)
	}
	if !acc.HasMessage("d1") {
		t.Fatal("CLOSE permanently deleted replacement draft v6 after UID STORE on old UID")
	}
	if _, err := c.Select("Drafts", nil).Wait(); err != nil {
		t.Fatal(err)
	}
	r6, err := c.Fetch(seq1, &imap.FetchOptions{UID: true, Flags: true, BodySection: []*imap.FetchItemBodySection{fullSec}}).Collect()
	if err != nil || len(r6) != 1 || r6[0].UID <= uid5 || !strings.Contains(string(r6[0].FindBodySection(fullSec)), "body-v6-keep") {
		t.Fatalf("draft v6 after STORE->CLOSE = %+v err=%v", r6, err)
	}
	for _, f := range r6[0].Flags {
		if f == imap.FlagDeleted {
			t.Fatalf("replacement draft v6 inherited \\Deleted flag: %v", r6[0].Flags)
		}
	}
}

func TestColdDraftFolderReissuesUIDOnUnloadedEditAndRestartWhileKeepingInboxStable(t *testing.T) {
	cfgDir := t.TempDir()
	now := time.Date(2025, 6, 3, 12, 0, 0, 0, time.UTC)

	// Run 1: cold-load Drafts (d1 -> UID 1) and INBOX (m1 -> UID 1), persisted to cfgDir.
	b1 := bridge.NewMemoryBackend()
	acc1 := bridge.NewMemoryAccount("u@example.org", "pw")
	acc1.AddRawMessage("d1", []string{bridge.LabelDrafts, bridge.LabelAllMail}, false, now, "Subject: Draft\r\n\r\ndraft-v1")
	acc1.AddRawMessage("m1", []string{bridge.LabelInbox, bridge.LabelAllMail}, false, now, "Subject: Mail\r\n\r\nmail-v1")
	b1.AddAccount(acc1)

	hub1 := bridge.NewAccountHub(b1, bridge.HubOptions{ConfigDir: cfgDir, PollInterval: time.Hour})
	addr1, stop1 := startTestIMAP(t, hub1, nbimap.Options{InsecureAuth: true})
	c1 := dialAndLogin(t, addr1, "u@example.org", "pw", nil)
	if _, err := c1.Select("Drafts", nil).Wait(); err != nil {
		t.Fatal(err)
	}
	var seq1 imap.SeqSet
	seq1.AddNum(1)
	dRun1, err := c1.Fetch(seq1, &imap.FetchOptions{UID: true}).Collect()
	if err != nil || len(dRun1) != 1 || dRun1[0].UID != 1 {
		t.Fatalf("run1 Drafts = %+v err=%v", dRun1, err)
	}
	if _, err := c1.Select("INBOX", nil).Wait(); err != nil {
		t.Fatal(err)
	}
	mRun1, err := c1.Fetch(seq1, &imap.FetchOptions{UID: true}).Collect()
	if err != nil || len(mRun1) != 1 || mRun1[0].UID != 1 {
		t.Fatalf("run1 INBOX = %+v err=%v", mRun1, err)
	}
	_ = c1.Close()
	stop1()
	_ = hub1.Close()

	// Run 2 (live edit while Drafts is unloaded + offline edit across restart):
	// Select ONLY All Mail, edit d1 -> v2, poll events, then cold-load Drafts and INBOX.
	b2 := bridge.NewMemoryBackend()
	acc2 := bridge.NewMemoryAccount("u@example.org", "pw")
	acc2.AddRawMessage("d1", []string{bridge.LabelDrafts, bridge.LabelAllMail}, false, now, "Subject: Draft\r\n\r\ndraft-v1")
	acc2.AddRawMessage("m1", []string{bridge.LabelInbox, bridge.LabelAllMail}, false, now, "Subject: Mail\r\n\r\nmail-v1")
	b2.AddAccount(acc2)

	hub2 := bridge.NewAccountHub(b2, bridge.HubOptions{ConfigDir: cfgDir, PollInterval: time.Hour})
	addr2, stop2 := startTestIMAP(t, hub2, nbimap.Options{InsecureAuth: true})
	c2 := dialAndLogin(t, addr2, "u@example.org", "pw", nil)
	if _, err := c2.Select("All Mail", nil).Wait(); err != nil {
		t.Fatal(err)
	}
	acc2.UpdateExternalContent("d1", "Subject: Draft\r\n\r\ndraft-v2", now.Add(time.Minute))
	active2, err := hub2.Login(t.Context(), "u@example.org", "pw")
	if err != nil {
		t.Fatal(err)
	}
	if err := active2.PollEventsOnce(t.Context()); err != nil {
		t.Fatalf("PollEventsOnce while Drafts unloaded: %v", err)
	}

	if _, err := c2.Select("Drafts", nil).Wait(); err != nil {
		t.Fatal(err)
	}
	fullSec := &imap.FetchItemBodySection{Peek: true}
	dRun2, err := c2.Fetch(seq1, &imap.FetchOptions{UID: true, BodySection: []*imap.FetchItemBodySection{fullSec}}).Collect()
	if err != nil || len(dRun2) != 1 || dRun2[0].UID <= 1 || !strings.Contains(string(dRun2[0].FindBodySection(fullSec)), "draft-v2") {
		t.Fatalf("run2 cold Drafts after unloaded edit = %+v err=%v, want UID > 1 and draft-v2", dRun2, err)
	}
	if _, err := c2.Select("INBOX", nil).Wait(); err != nil {
		t.Fatal(err)
	}
	mRun2, err := c2.Fetch(seq1, &imap.FetchOptions{UID: true}).Collect()
	if err != nil || len(mRun2) != 1 || mRun2[0].UID != 1 {
		t.Fatalf("run2 INBOX should retain stable UID 1, got %+v err=%v", mRun2, err)
	}
	uidRun2 := dRun2[0].UID
	_ = c2.Close()
	stop2()
	_ = hub2.Close()

	// Run 3 (offline draft edit with no replayable event):
	// Drafts must reissue UID (> uidRun2) on cold load while INBOX still retains UID 1.
	b3 := bridge.NewMemoryBackend()
	acc3 := bridge.NewMemoryAccount("u@example.org", "pw")
	acc3.AddRawMessage("d1", []string{bridge.LabelDrafts, bridge.LabelAllMail}, false, now.Add(2*time.Minute), "Subject: Draft\r\n\r\ndraft-v3-offline")
	acc3.AddRawMessage("m1", []string{bridge.LabelInbox, bridge.LabelAllMail}, false, now, "Subject: Mail\r\n\r\nmail-v1")
	b3.AddAccount(acc3)

	hub3 := bridge.NewAccountHub(b3, bridge.HubOptions{ConfigDir: cfgDir, PollInterval: time.Hour})
	defer hub3.Close()
	addr3, stop3 := startTestIMAP(t, hub3, nbimap.Options{InsecureAuth: true})
	defer stop3()
	c3 := dialAndLogin(t, addr3, "u@example.org", "pw", nil)
	defer c3.Close()

	if _, err := c3.Select("Drafts", nil).Wait(); err != nil {
		t.Fatal(err)
	}
	dRun3, err := c3.Fetch(seq1, &imap.FetchOptions{UID: true, BodySection: []*imap.FetchItemBodySection{fullSec}}).Collect()
	if err != nil || len(dRun3) != 1 || dRun3[0].UID <= uidRun2 || !strings.Contains(string(dRun3[0].FindBodySection(fullSec)), "draft-v3-offline") {
		t.Fatalf("run3 cold Drafts after offline edit = %+v err=%v, want UID > %d and draft-v3-offline", dRun3, err, uidRun2)
	}
	if _, err := c3.Select("INBOX", nil).Wait(); err != nil {
		t.Fatal(err)
	}
	mRun3, err := c3.Fetch(seq1, &imap.FetchOptions{UID: true}).Collect()
	if err != nil || len(mRun3) != 1 || mRun3[0].UID != 1 {
		t.Fatalf("run3 INBOX should retain stable UID 1, got %+v err=%v", mRun3, err)
	}
}
