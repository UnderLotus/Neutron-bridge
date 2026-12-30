package smtp_test

import (
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"net"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/emersion/go-imap/v2"
	"github.com/emersion/go-imap/v2/imapclient"
	"github.com/emersion/go-sasl"
	gosmtp "github.com/emersion/go-smtp"

	"github.com/UnderLotus/Neutron-bridge/internal/bridge"
	nbimap "github.com/UnderLotus/Neutron-bridge/internal/imap"
	nbsmtp "github.com/UnderLotus/Neutron-bridge/internal/smtp"
	"github.com/UnderLotus/Neutron-bridge/internal/tlsutil"
)

func startSMTP(t *testing.T, hub *bridge.AccountHub, opts nbsmtp.Options) (string, func()) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen SMTP: %v", err)
	}
	srv := nbsmtp.NewServer(hub, opts)
	go func() { _ = srv.Serve(ln) }()
	return ln.Addr().String(), func() {
		_ = srv.Close()
		_ = ln.Close()
	}
}

func startIMAP(t *testing.T, hub *bridge.AccountHub, opts nbimap.Options) (string, func()) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen IMAP: %v", err)
	}
	srv := nbimap.NewServer(hub, opts)
	go func() { _ = srv.Serve(ln) }()
	return ln.Addr().String(), func() {
		_ = srv.Close()
		_ = ln.Close()
	}
}

func sendPlainSMTP(addr string, auth sasl.Client, from string, to []string, body string) error {
	c, err := gosmtp.Dial(addr)
	if err != nil {
		return err
	}
	defer c.Close()
	if auth != nil {
		if err := c.Auth(auth); err != nil {
			return err
		}
	}
	if err := c.SendMail(from, to, strings.NewReader(body)); err != nil {
		return err
	}
	return c.Quit()
}

func TestSMTPSubmissionAndSentAppendDeduplication(t *testing.T) {
	b := bridge.NewDemoBackend()
	hub := bridge.NewAccountHub(b, bridge.HubOptions{PollInterval: time.Hour})
	defer hub.Close()

	smtpAddr, stopSMTP := startSMTP(t, hub, nbsmtp.Options{InsecureAuth: true})
	defer stopSMTP()
	imapAddr, stopIMAP := startIMAP(t, hub, nbimap.Options{InsecureAuth: true})
	defer stopIMAP()

	cBad, err := gosmtp.Dial(smtpAddr)
	if err != nil {
		t.Fatal(err)
	}
	if err := cBad.Auth(sasl.NewPlainClient("", bridge.DemoUsername, "wrong")); err == nil {
		t.Fatal("expected bad SMTP password to fail")
	}
	_ = cBad.Close()

	cUnauth, err := gosmtp.Dial(smtpAddr)
	if err != nil {
		t.Fatal(err)
	}
	if err := cUnauth.Mail(bridge.DemoUsername, nil); err == nil {
		t.Fatal("expected unauthenticated MAIL FROM to fail")
	}
	_ = cUnauth.Close()

	raw := "From: Demo User <demo@neutron.local>\r\n" +
		"To: Demo User <demo@neutron.local>\r\n" +
		"Subject: Sent via SMTP\r\n" +
		"Message-ID: <sent-smtp-1@neutron.local>\r\n" +
		"MIME-Version: 1.0\r\n" +
		"Content-Type: multipart/mixed; boundary=\"b1\"\r\n" +
		"\r\n" +
		"--b1\r\n" +
		"Content-Type: text/plain; charset=utf-8\r\n" +
		"\r\n" +
		"Body text\r\n" +
		"--b1\r\n" +
		"Content-Type: text/plain; name=\"a.txt\"\r\n" +
		"Content-Disposition: attachment; filename=\"a.txt\"\r\n" +
		"\r\n" +
		"attachment-v1\r\n" +
		"--b1--\r\n"

	auth := sasl.NewPlainClient("", bridge.DemoUsername, bridge.DemoPassword)
	if err := sendPlainSMTP(smtpAddr, auth, bridge.DemoUsername, []string{bridge.DemoUsername}, raw); err != nil {
		t.Fatalf("sendPlainSMTP: %v", err)
	}

	ic, err := imapclient.DialInsecure(imapAddr, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer ic.Close()
	if err := ic.Login(bridge.DemoUsername, bridge.DemoPassword).Wait(); err != nil {
		t.Fatal(err)
	}

	appendSent := func(body string) (*imap.AppendData, error) {
		cmd := ic.Append("Sent", int64(len(body)), &imap.AppendOptions{Flags: []imap.Flag{imap.FlagSeen}})
		_, _ = cmd.Write([]byte(body))
		_ = cmd.Close()
		return cmd.Wait()
	}

	if _, err := appendSent(raw); err != nil {
		t.Fatalf("pre-load deduplicated APPEND Sent: %v", err)
	}
	if _, err := ic.Select("Sent", nil).Wait(); err != nil {
		t.Fatal(err)
	}
	appData1, err := appendSent(raw)
	if err != nil {
		t.Fatalf("deduplicated APPEND Sent: %v", err)
	}
	if appData1 == nil || appData1.UID == 0 {
		t.Fatalf("expected real mapped APPENDUID on deduplicated Sent APPEND, got %+v", appData1)
	}
	if st, err := ic.Status("Sent", &imap.StatusOptions{NumMessages: true}).Wait(); err != nil || *st.NumMessages != 1 {
		t.Fatalf("Sent count after deduplicated APPEND = %+v, want 1", st)
	}

	modified := strings.Replace(raw, "attachment-v1", "attachment-v2-modified", 1)
	if _, err := appendSent(modified); err != nil {
		t.Fatalf("modified APPEND Sent: %v", err)
	}
	if st, err := ic.Status("Sent", &imap.StatusOptions{NumMessages: true}).Wait(); err != nil || *st.NumMessages != 2 {
		t.Fatalf("Sent count after modified-attachment APPEND = %+v, want 2", st)
	}

	editedBody := strings.Replace(raw, "Body text", "Corrected body text", 1)
	if _, err := appendSent(editedBody); err != nil {
		t.Fatalf("edited-body APPEND Sent: %v", err)
	}
	if st, err := ic.Status("Sent", &imap.StatusOptions{NumMessages: true}).Wait(); err != nil || *st.NumMessages != 3 {
		t.Fatalf("Sent count after edited-body APPEND = %+v, want 3", st)
	}

	badHdr := "From: Demo User <demo@neutron.local>\r\nTo: someone-else@example.org\r\nSubject: bad\r\n\r\nhi"
	if err := sendPlainSMTP(smtpAddr, auth, bridge.DemoUsername, []string{bridge.DemoUsername}, badHdr); err == nil {
		t.Fatal("expected envelope/To mismatch to be rejected over SMTP")
	} else if !strings.Contains(err.Error(), "554") {
		t.Fatalf("expected 554 permanent error on invalid input, got %v", err)
	}
}

func TestSMTPReadOnlyMaxSizeAndTLS(t *testing.T) {
	dir := t.TempDir()
	tlsCfg, certPath, err := tlsutil.LoadOrGenerate(dir)
	if err != nil {
		t.Fatal(err)
	}
	certPEM, _ := os.ReadFile(certPath)
	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(certPEM)

	b := bridge.NewDemoBackend()
	hub := bridge.NewAccountHub(b, bridge.HubOptions{PollInterval: time.Hour})
	defer hub.Close()

	roAddr, stopRO := startSMTP(t, hub, nbsmtp.Options{ReadOnly: true, InsecureAuth: true})
	defer stopRO()
	auth := sasl.NewPlainClient("", bridge.DemoUsername, bridge.DemoPassword)
	if err := sendPlainSMTP(roAddr, auth, bridge.DemoUsername, []string{bridge.DemoUsername}, "Subject: x\r\n\r\nhi"); err == nil {
		t.Fatal("expected SMTP submission to fail in read-only mode")
	}

	smallAddr, stopSmall := startSMTP(t, hub, nbsmtp.Options{MaxMessageBytes: 64, InsecureAuth: true})
	defer stopSmall()
	big := "From: demo@neutron.local\r\nTo: demo@neutron.local\r\nSubject: big\r\n\r\n" + strings.Repeat("A", 200)
	if err := sendPlainSMTP(smallAddr, auth, bridge.DemoUsername, []string{bridge.DemoUsername}, big); err == nil {
		t.Fatal("expected oversized DATA to fail")
	}

	tlsAddr, stopTLS := startSMTP(t, hub, nbsmtp.Options{TLSConfig: tlsCfg})
	defer stopTLS()
	c, err := gosmtp.DialStartTLS(tlsAddr, &tls.Config{RootCAs: pool, ServerName: "127.0.0.1"})
	if err != nil {
		t.Fatalf("DialStartTLS: %v", err)
	}
	if err := c.Auth(auth); err != nil {
		t.Fatalf("STARTTLS Auth: %v", err)
	}
	_ = c.Quit()

	// Debug logs must never leak message bodies, recipient addresses, or credentials on rejection.
	var dbg bytes.Buffer
	dbgAddr, stopDbg := startSMTP(t, hub, nbsmtp.Options{InsecureAuth: true, DebugLog: &dbg})
	defer stopDbg()
	badAuth := sasl.NewPlainClient("", bridge.DemoUsername, "SUPER_SECRET_WRONG_PASS")
	_ = sendPlainSMTP(dbgAddr, badAuth, bridge.DemoUsername, []string{bridge.DemoUsername}, "Subject: x\r\n\r\nx")
	malformedMIME := "From: demo@neutron.local\r\nTo: demo@neutron.local\r\nContent-Type: multipart/mixed; boundary=b\r\n\r\n--b\r\nPRIVATE_BODY_LINE\r\n\r\nhi\r\n--b--\r\n"
	_ = sendPlainSMTP(dbgAddr, auth, bridge.DemoUsername, []string{bridge.DemoUsername}, malformedMIME)
	mismatchTo := "From: demo@neutron.local\r\nTo: secret-rcpt@example.org\r\nSubject: SECRET_SUBJECT\r\n\r\nhi"
	_ = sendPlainSMTP(dbgAddr, auth, bridge.DemoUsername, []string{bridge.DemoUsername}, mismatchTo)
	logs := dbg.String()
	for _, secret := range []string{"SUPER_SECRET_WRONG_PASS", "PRIVATE_BODY_LINE", "secret-rcpt@example.org", "SECRET_SUBJECT"} {
		if strings.Contains(logs, secret) {
			t.Fatalf("SMTP debug log leaked %q:\n%s", secret, logs)
		}
	}
	if !strings.Contains(logs, "reason=invalid_message") || !strings.Contains(logs, "reason=unauthorized") {
		t.Fatalf("expected allowlisted reason codes in debug log, got:\n%s", logs)
	}
}
