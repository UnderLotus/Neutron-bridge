package smtp

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"log"
	"time"

	"github.com/emersion/go-sasl"
	gosmtp "github.com/emersion/go-smtp"

	"github.com/UnderLotus/Neutron-bridge/internal/bridge"
)

const (
	DefaultMaxMessageBytes = 25 << 20
	DefaultMaxRecipients   = 100
)

type Options struct {
	ReadOnly        bool
	Domain          string
	MaxMessageBytes int64
	MaxRecipients   int
	TLSConfig       *tls.Config
	InsecureAuth    bool
	Logger          gosmtp.Logger
	DebugLog        io.Writer
}

type Server = gosmtp.Server

func NewServer(hub *bridge.AccountHub, opts Options) *Server {
	if opts.Domain == "" {
		opts.Domain = "localhost"
	}
	if opts.MaxMessageBytes <= 0 {
		opts.MaxMessageBytes = DefaultMaxMessageBytes
	}
	if opts.MaxRecipients <= 0 {
		opts.MaxRecipients = DefaultMaxRecipients
	}
	if opts.Logger == nil {
		opts.Logger = log.Default()
	}

	be := &backend{hub: hub, opts: opts}
	s := gosmtp.NewServer(be)
	s.Domain = opts.Domain
	s.MaxMessageBytes = opts.MaxMessageBytes
	s.MaxRecipients = opts.MaxRecipients
	s.AllowInsecureAuth = opts.InsecureAuth
	s.TLSConfig = opts.TLSConfig
	s.ErrorLog = opts.Logger
	s.ReadTimeout = 60 * time.Second
	s.WriteTimeout = 60 * time.Second
	// s.Debug intentionally nil so credentials/bodies never leak to logs.
	return s
}

type backend struct {
	hub  *bridge.AccountHub
	opts Options
}

func (b *backend) NewSession(_ *gosmtp.Conn) (gosmtp.Session, error) {
	return &session{
		hub:  b.hub,
		opts: b.opts,
	}, nil
}

type session struct {
	hub  *bridge.AccountHub
	opts Options

	account  *bridge.ActiveAccount
	mailFrom string
	rcptTo   []string
}

var _ gosmtp.AuthSession = (*session)(nil)

func (s *session) AuthMechanisms() []string {
	return []string{sasl.Plain, sasl.Login}
}

func (s *session) debugf(format string, args ...any) {
	if s.opts.DebugLog == nil {
		return
	}
	fmt.Fprintf(s.opts.DebugLog, "[smtp] "+format+"\n", args...)
}

func (s *session) Auth(mech string) (sasl.Server, error) {
	authenticate := func(username, password string) error {
		if s.opts.ReadOnly {
			s.debugf("auth rejected: read-only mode")
			return &gosmtp.SMTPError{
				Code:         550,
				EnhancedCode: gosmtp.EnhancedCode{5, 7, 1},
				Message:      "Bridge is running in read-only mode",
			}
		}
		acc, err := s.hub.Login(context.Background(), username, password)
		if err != nil {
			if errors.Is(err, bridge.ErrUnauthorized) {
				s.debugf("auth failed (reason=unauthorized)")
				return &gosmtp.SMTPError{
					Code:         535,
					EnhancedCode: gosmtp.EnhancedCode{5, 7, 8},
					Message:      "Authentication failed",
				}
			}
			s.debugf("auth failed (reason=backend_error)")
			return &gosmtp.SMTPError{
				Code:         454,
				EnhancedCode: gosmtp.EnhancedCode{4, 7, 0},
				Message:      err.Error(),
			}
		}
		s.account = acc
		s.debugf("auth ok (mech=%s)", mech)
		return nil
	}

	switch mech {
	case sasl.Plain:
		return sasl.NewPlainServer(func(identity, username, password string) error {
			if identity != "" && identity != username {
				return errors.New("authorization identity must match username")
			}
			return authenticate(username, password)
		}), nil
	case sasl.Login:
		return &loginServer{auth: authenticate}, nil
	default:
		return nil, gosmtp.ErrAuthUnknownMechanism
	}
}

type loginServer struct {
	auth     func(username, password string) error
	step     int
	username string
}

func (l *loginServer) Next(response []byte) (challenge []byte, done bool, err error) {
	switch l.step {
	case 0:
		l.step = 1
		if len(response) > 0 {
			l.username = string(response)
			l.step = 2
			return []byte("Password:"), false, nil
		}
		return []byte("Username:"), false, nil
	case 1:
		l.username = string(response)
		l.step = 2
		return []byte("Password:"), false, nil
	case 2:
		l.step = 3
		return nil, true, l.auth(l.username, string(response))
	default:
		return nil, true, errors.New("unexpected SASL LOGIN state")
	}
}

func (s *session) Mail(from string, _ *gosmtp.MailOptions) error {
	if s.opts.ReadOnly {
		return &gosmtp.SMTPError{
			Code:         550,
			EnhancedCode: gosmtp.EnhancedCode{5, 7, 1},
			Message:      "Bridge is running in read-only mode",
		}
	}
	if s.account == nil {
		return gosmtp.ErrAuthRequired
	}
	if from == "" {
		return &gosmtp.SMTPError{
			Code:         553,
			EnhancedCode: gosmtp.EnhancedCode{5, 1, 7},
			Message:      "Null reverse-path is not allowed for mail submission",
		}
	}
	s.mailFrom = from
	s.rcptTo = nil
	return nil
}

func (s *session) Rcpt(to string, _ *gosmtp.RcptOptions) error {
	if s.opts.ReadOnly {
		return &gosmtp.SMTPError{
			Code:         550,
			EnhancedCode: gosmtp.EnhancedCode{5, 7, 1},
			Message:      "Bridge is running in read-only mode",
		}
	}
	if s.account == nil {
		return gosmtp.ErrAuthRequired
	}
	if to == "" {
		return &gosmtp.SMTPError{
			Code:         553,
			EnhancedCode: gosmtp.EnhancedCode{5, 1, 3},
			Message:      "Empty recipient address",
		}
	}
	s.rcptTo = append(s.rcptTo, to)
	return nil
}

func (s *session) Data(r io.Reader) error {
	if s.opts.ReadOnly {
		_, _ = io.Copy(io.Discard, r)
		return &gosmtp.SMTPError{
			Code:         550,
			EnhancedCode: gosmtp.EnhancedCode{5, 7, 1},
			Message:      "Bridge is running in read-only mode",
		}
	}
	if s.account == nil {
		_, _ = io.Copy(io.Discard, r)
		return gosmtp.ErrAuthRequired
	}
	if len(s.rcptTo) == 0 {
		_, _ = io.Copy(io.Discard, r)
		return &gosmtp.SMTPError{
			Code:         503,
			EnhancedCode: gosmtp.EnhancedCode{5, 5, 1},
			Message:      "RCPT TO required before DATA",
		}
	}

	raw, err := io.ReadAll(io.LimitReader(r, s.opts.MaxMessageBytes+1))
	if err != nil {
		return err
	}
	if int64(len(raw)) > s.opts.MaxMessageBytes {
		return &gosmtp.SMTPError{
			Code:         552,
			EnhancedCode: gosmtp.EnhancedCode{5, 3, 4},
			Message:      fmt.Sprintf("Message exceeds maximum size of %d bytes", s.opts.MaxMessageBytes),
		}
	}

	s.debugf("DATA received bytes=%d rcpts=%d", len(raw), len(s.rcptTo))
	ctx := context.Background()
	res, err := s.account.Account().SendMessage(ctx, bridge.SendRequest{
		MailFrom: s.mailFrom,
		RcptTo:   s.rcptTo,
		RawMIME:  raw,
	})
	if err != nil {
		if errors.Is(err, bridge.ErrInvalidMessage) {
			s.debugf("send rejected (code=554 reason=invalid_message)")
			return &gosmtp.SMTPError{
				Code:         554,
				EnhancedCode: gosmtp.EnhancedCode{5, 6, 0},
				Message:      err.Error(),
			}
		}
		if errors.Is(err, bridge.ErrDeliveryUncertain) {
			s.debugf("send uncertain (code=554 reason=delivery_uncertain)")
			return &gosmtp.SMTPError{
				Code:         554,
				EnhancedCode: gosmtp.EnhancedCode{5, 3, 0},
				Message:      err.Error(),
			}
		}
		s.debugf("send failed (code=451 reason=transient)")
		return &gosmtp.SMTPError{
			Code:         451,
			EnhancedCode: gosmtp.EnhancedCode{4, 4, 0},
			Message:      err.Error(),
		}
	}
	s.debugf("send ok sent_id=%s", res.SentMessageID)

	// Correlate confirmed Proton Sent ID synchronously, then trigger a non-blocking
	// event poll so an unrelated IMAP scan or 429 cooldown never stalls SMTP 250 OK.
	s.account.SentLog().Record(res)
	go func(acc *bridge.ActiveAccount) {
		pollCtx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()
		_ = acc.PollEventsOnce(pollCtx)
	}(s.account)
	return nil
}

func (s *session) Reset() {
	s.mailFrom = ""
	s.rcptTo = nil
}

func (s *session) Logout() error {
	s.Reset()
	return nil
}
