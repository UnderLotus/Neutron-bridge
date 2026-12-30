package main

import (
	"bufio"
	"context"
	"crypto/tls"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	goproton "github.com/ProtonMail/go-proton-api"
	"golang.org/x/term"

	"github.com/UnderLotus/Neutron-bridge/internal/bridge"
	nbimap "github.com/UnderLotus/Neutron-bridge/internal/imap"
	"github.com/UnderLotus/Neutron-bridge/internal/proton"
	nbsmtp "github.com/UnderLotus/Neutron-bridge/internal/smtp"
	"github.com/UnderLotus/Neutron-bridge/internal/store"
	"github.com/UnderLotus/Neutron-bridge/internal/tlsutil"
)

const usageText = `usage: neutron-bridge [global flags] <command> [args]

Commands:
  auth [--no-browser] <username>     Log in to Proton Mail and save an encrypted session
  serve [flags]                      Run IMAP + SMTP bridge (use --read-only or --disable-smtp to restrict)
  imap [flags]                       Run IMAP server only
  smtp [flags]                       Run SMTP submission server only
  demo [flags]                       Run IMAP + SMTP against an in-memory demo mailbox
  status                             List saved sessions
  logout <username>                  Remove a saved session
  export-cert [--tls-hosts ...] [out.pem]
                                     Export self-signed TLS certificate PEM
  probe <username>                   Live opt-in verification: open -> unlock -> list -> fetch -> reopen
  healthcheck                        Check active IMAP/SMTP listeners (for Docker/NAS HEALTHCHECK)

Environment variables (CLI flags override env vars):
  NEUTRON_CONFIG_DIR, NEUTRON_API_URL, NEUTRON_APP_VERSION, NEUTRON_RATE_LIMIT,
  NEUTRON_RATE_BURST, NEUTRON_DEBUG, NEUTRON_NO_BROWSER, NEUTRON_BIND,
  NEUTRON_IMAP_PORT, NEUTRON_IMAPS_PORT, NEUTRON_SMTP_PORT, NEUTRON_SMTPS_PORT,
  NEUTRON_DISABLE_IMAP, NEUTRON_DISABLE_SMTP, NEUTRON_TLS, NEUTRON_TLS_HOSTS,
  NEUTRON_TLS_AUTO_HOSTS, NEUTRON_READ_ONLY, NEUTRON_NO_SYNC_SEEN,
  NEUTRON_POLL_INTERVAL, NEUTRON_BODY_CACHE_MB, NEUTRON_MAX_BODY_SEARCH
`

type globalConfig struct {
	ConfigDir string
	Proton    proton.Options
}

type serveConfig struct {
	Bind          string
	IMAPPort      int
	IMAPSPort     int
	SMTPPort      int
	SMTPSPort     int
	DisableIMAP   bool
	DisableSMTP   bool
	EnableTLS     bool
	TLSHosts      []string
	TLSAutoHosts  bool
	ReadOnly      bool
	NoSyncSeen    bool
	PollInterval  time.Duration
	BodyCacheMB   int
	MaxBodySearch int
	Debug         bool
}

func main() {
	gcfg, rest, showHelp, err := parseGlobalConfig(os.Args[1:], os.Getenv, os.Stderr)
	if err != nil {
		fatal(err)
	}
	if showHelp {
		return
	}

	if gcfg.ConfigDir == "" {
		gcfg.ConfigDir, err = store.DefaultConfigDir()
		if err != nil {
			fatal(err)
		}
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	cmd := ""
	var args []string
	if len(rest) > 0 {
		cmd = rest[0]
		args = rest[1:]
	}

	switch cmd {
	case "auth":
		err = cmdAuth(ctx, gcfg.ConfigDir, gcfg.Proton, args)
	case "serve":
		err = cmdServe(ctx, gcfg.ConfigDir, gcfg.Proton, args, true, true, false)
	case "imap":
		err = cmdServe(ctx, gcfg.ConfigDir, gcfg.Proton, args, true, false, false)
	case "smtp":
		err = cmdServe(ctx, gcfg.ConfigDir, gcfg.Proton, args, false, true, false)
	case "demo":
		err = cmdServe(ctx, gcfg.ConfigDir, gcfg.Proton, args, true, true, true)
	case "status":
		err = cmdStatus(gcfg.ConfigDir)
	case "logout":
		err = cmdLogout(gcfg.ConfigDir, args)
	case "export-cert":
		err = cmdExportCert(gcfg.ConfigDir, args, os.Getenv)
	case "probe":
		err = cmdProbe(ctx, gcfg.ConfigDir, gcfg.Proton, args)
	case "healthcheck":
		err = cmdHealthcheck(args, os.Getenv)
	case "", "help", "-h", "--help":
		_, _, _, _ = parseGlobalConfig([]string{"-h"}, os.Getenv, os.Stderr)
		return
	default:
		err = fmt.Errorf("unknown command %q (run with -h for usage)", cmd)
	}
	if err != nil {
		fatal(err)
	}
}

func parseGlobalConfig(args []string, getenv func(string) string, out io.Writer) (globalConfig, []string, bool, error) {
	defRateLimit, err := envFloat(getenv, "NEUTRON_RATE_LIMIT", proton.DefaultRateLimit)
	if err != nil {
		return globalConfig{}, nil, false, err
	}
	defRateBurst, err := envInt(getenv, "NEUTRON_RATE_BURST", proton.DefaultRateBurst)
	if err != nil {
		return globalConfig{}, nil, false, err
	}
	defDebug, err := envBool(getenv, "NEUTRON_DEBUG", false)
	if err != nil {
		return globalConfig{}, nil, false, err
	}

	fs := flag.NewFlagSet("neutron-bridge", flag.ContinueOnError)
	fs.SetOutput(out)
	var cfg globalConfig
	fs.StringVar(&cfg.ConfigDir, "config-dir", envString(getenv, "NEUTRON_CONFIG_DIR", ""), "Configuration directory (default: OS user config dir; env: NEUTRON_CONFIG_DIR)")
	fs.StringVar(&cfg.Proton.HostURL, "api-url", envString(getenv, "NEUTRON_API_URL", ""), "Override Proton API base URL (env: NEUTRON_API_URL)")
	fs.StringVar(&cfg.Proton.AppVersion, "app-version", envString(getenv, "NEUTRON_APP_VERSION", proton.DefaultAppVersion), "Proton X-Pm-Appversion header (env: NEUTRON_APP_VERSION)")
	fs.Float64Var(&cfg.Proton.RateLimit, "rate-limit", defRateLimit, "Max Proton API requests per second (env: NEUTRON_RATE_LIMIT)")
	fs.IntVar(&cfg.Proton.RateBurst, "rate-burst", defRateBurst, "Proton API token-bucket burst (env: NEUTRON_RATE_BURST)")
	fs.BoolVar(&cfg.Proton.Debug, "debug", defDebug, "Enable allowlisted request metadata debug logging (env: NEUTRON_DEBUG)")
	fs.Usage = func() {
		fmt.Fprint(out, usageText)
		fs.PrintDefaults()
	}

	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return globalConfig{}, nil, true, nil
		}
		return globalConfig{}, nil, false, err
	}
	return cfg, fs.Args(), false, nil
}

func parseServeConfig(args []string, wantIMAP, wantSMTP, defaultDebug bool, getenv func(string) string, out io.Writer) (serveConfig, error) {
	defIMAPPort, err := envInt(getenv, "NEUTRON_IMAP_PORT", 1143)
	if err != nil {
		return serveConfig{}, err
	}
	defIMAPSPort, err := envInt(getenv, "NEUTRON_IMAPS_PORT", 1993)
	if err != nil {
		return serveConfig{}, err
	}
	defSMTPPort, err := envInt(getenv, "NEUTRON_SMTP_PORT", 1025)
	if err != nil {
		return serveConfig{}, err
	}
	defSMTPSPort, err := envInt(getenv, "NEUTRON_SMTPS_PORT", 1465)
	if err != nil {
		return serveConfig{}, err
	}
	defDisableIMAP, err := envBool(getenv, "NEUTRON_DISABLE_IMAP", !wantIMAP)
	if err != nil {
		return serveConfig{}, err
	}
	defDisableSMTP, err := envBool(getenv, "NEUTRON_DISABLE_SMTP", !wantSMTP)
	if err != nil {
		return serveConfig{}, err
	}
	defTLS, err := envBool(getenv, "NEUTRON_TLS", false)
	if err != nil {
		return serveConfig{}, err
	}
	defTLSAutoHosts, err := envBool(getenv, "NEUTRON_TLS_AUTO_HOSTS", true)
	if err != nil {
		return serveConfig{}, err
	}
	defReadOnly, err := envBool(getenv, "NEUTRON_READ_ONLY", false)
	if err != nil {
		return serveConfig{}, err
	}
	defNoSyncSeen, err := envBool(getenv, "NEUTRON_NO_SYNC_SEEN", false)
	if err != nil {
		return serveConfig{}, err
	}
	defPollInterval, err := envDuration(getenv, "NEUTRON_POLL_INTERVAL", 120*time.Second)
	if err != nil {
		return serveConfig{}, err
	}
	defBodyCacheMB, err := envInt(getenv, "NEUTRON_BODY_CACHE_MB", 128)
	if err != nil {
		return serveConfig{}, err
	}
	defMaxBodySearch, err := envInt(getenv, "NEUTRON_MAX_BODY_SEARCH", nbimap.DefaultMaxBodySearch)
	if err != nil {
		return serveConfig{}, err
	}

	fs := flag.NewFlagSet("serve", flag.ContinueOnError)
	fs.SetOutput(out)
	var (
		cfg      serveConfig
		tlsHosts string
	)
	fs.StringVar(&cfg.Bind, "bind", envString(getenv, "NEUTRON_BIND", "127.0.0.1"), "Bind address (non-loopback requires --tls; env: NEUTRON_BIND)")
	fs.IntVar(&cfg.IMAPPort, "imap-port", defIMAPPort, "Plaintext / STARTTLS IMAP port (loopback only; env: NEUTRON_IMAP_PORT)")
	fs.IntVar(&cfg.IMAPSPort, "imaps-port", defIMAPSPort, "Implicit TLS IMAPS port (enabled with --tls; env: NEUTRON_IMAPS_PORT)")
	fs.IntVar(&cfg.SMTPPort, "smtp-port", defSMTPPort, "Plaintext / STARTTLS SMTP port (loopback only; env: NEUTRON_SMTP_PORT)")
	fs.IntVar(&cfg.SMTPSPort, "smtps-port", defSMTPSPort, "Implicit TLS SMTPS port (enabled with --tls; env: NEUTRON_SMTPS_PORT)")
	fs.BoolVar(&cfg.DisableIMAP, "disable-imap", defDisableIMAP, "Disable IMAP listener (env: NEUTRON_DISABLE_IMAP)")
	fs.BoolVar(&cfg.DisableSMTP, "disable-smtp", defDisableSMTP, "Disable SMTP listener (env: NEUTRON_DISABLE_SMTP)")
	fs.BoolVar(&cfg.EnableTLS, "tls", defTLS, "Enable TLS (STARTTLS on plain loopback ports + implicit TLS on 1993/1465; env: NEUTRON_TLS)")
	fs.StringVar(&tlsHosts, "tls-hosts", envString(getenv, "NEUTRON_TLS_HOSTS", ""), "Comma-separated extra IP/DNS SANs for self-generated TLS cert (env: NEUTRON_TLS_HOSTS)")
	fs.BoolVar(&cfg.TLSAutoHosts, "tls-auto-hosts", defTLSAutoHosts, "Auto-discover local LAN/Tailscale IPs and hostname as SANs on non-loopback self-signed certs (env: NEUTRON_TLS_AUTO_HOSTS)")
	fs.BoolVar(&cfg.ReadOnly, "read-only", defReadOnly, "Enforce strict read-only mode (blocks IMAP writes, implicit \\Seen, and disables SMTP; env: NEUTRON_READ_ONLY)")
	fs.BoolVar(&cfg.NoSyncSeen, "no-sync-seen", defNoSyncSeen, "Do not sync \\Seen flag changes back to Proton (env: NEUTRON_NO_SYNC_SEEN)")
	fs.DurationVar(&cfg.PollInterval, "poll-interval", defPollInterval, "Event stream polling interval (env: NEUTRON_POLL_INTERVAL)")
	fs.IntVar(&cfg.BodyCacheMB, "body-cache-mb", defBodyCacheMB, "In-memory RFC822 body cache limit in MiB (env: NEUTRON_BODY_CACHE_MB)")
	fs.IntVar(&cfg.MaxBodySearch, "max-body-search", defMaxBodySearch, "Max folder size for uncached BODY/TEXT SEARCH (env: NEUTRON_MAX_BODY_SEARCH)")
	fs.BoolVar(&cfg.Debug, "debug", defaultDebug, "Enable allowlisted debug logging across Proton, bridge, IMAP, and SMTP (env: NEUTRON_DEBUG)")

	if err := fs.Parse(args); err != nil {
		return serveConfig{}, err
	}
	parsedHosts, err := tlsutil.ParseHosts(tlsHosts)
	if err != nil {
		return serveConfig{}, err
	}
	cfg.TLSHosts = parsedHosts
	if !wantIMAP {
		cfg.DisableIMAP = true
	}
	if !wantSMTP || cfg.ReadOnly {
		cfg.DisableSMTP = true
	}
	return cfg, nil
}

func envString(getenv func(string) string, key, fallback string) string {
	if v := strings.TrimSpace(getenv(key)); v != "" {
		return v
	}
	return fallback
}

func envBool(getenv func(string) string, key string, fallback bool) (bool, error) {
	v := strings.TrimSpace(getenv(key))
	if v == "" {
		return fallback, nil
	}
	b, err := strconv.ParseBool(v)
	if err != nil {
		return false, fmt.Errorf("invalid %s=%q: %w", key, v, err)
	}
	return b, nil
}

func envInt(getenv func(string) string, key string, fallback int) (int, error) {
	v := strings.TrimSpace(getenv(key))
	if v == "" {
		return fallback, nil
	}
	n, err := strconv.Atoi(v)
	if err != nil {
		return 0, fmt.Errorf("invalid %s=%q: %w", key, v, err)
	}
	return n, nil
}

func envFloat(getenv func(string) string, key string, fallback float64) (float64, error) {
	v := strings.TrimSpace(getenv(key))
	if v == "" {
		return fallback, nil
	}
	f, err := strconv.ParseFloat(v, 64)
	if err != nil {
		return 0, fmt.Errorf("invalid %s=%q: %w", key, v, err)
	}
	return f, nil
}

func envDuration(getenv func(string) string, key string, fallback time.Duration) (time.Duration, error) {
	v := strings.TrimSpace(getenv(key))
	if v == "" {
		return fallback, nil
	}
	d, err := time.ParseDuration(v)
	if err != nil {
		return 0, fmt.Errorf("invalid %s=%q: %w", key, v, err)
	}
	return d, nil
}

func cmdServe(ctx context.Context, configDir string, protonOpts proton.Options, args []string, wantIMAP, wantSMTP, demo bool) error {
	cfg, err := parseServeConfig(args, wantIMAP, wantSMTP, protonOpts.Debug, os.Getenv, os.Stderr)
	if err != nil {
		return err
	}

	if cfg.DisableIMAP && cfg.DisableSMTP {
		return fmt.Errorf("nothing to serve (both IMAP and SMTP are disabled)")
	}

	ip := net.ParseIP(cfg.Bind)
	if ip == nil {
		return fmt.Errorf("invalid --bind IP address %q", cfg.Bind)
	}
	loopback := ip.IsLoopback()
	if !loopback && !cfg.EnableTLS {
		return fmt.Errorf("--bind %s is non-loopback: --tls is required", cfg.Bind)
	}

	// Acquire config-dir lock BEFORE TLS generation (including demo --tls).
	if !demo || cfg.EnableTLS {
		lock, err := store.AcquireLock(configDir)
		if err != nil {
			return err
		}
		defer lock.Release()
	}

	var tlsCfg *tls.Config
	if cfg.EnableTLS {
		var autoHosts []string
		if !loopback && cfg.TLSAutoHosts {
			autoHosts = tlsutil.DiscoverLocalHosts()
		}
		var certPath string
		tlsCfg, certPath, err = tlsutil.LoadOrGenerateWithOptions(configDir, tlsutil.CertOptions{
			ExtraHosts: cfg.TLSHosts,
			AutoHosts:  autoHosts,
		})
		if err != nil {
			return err
		}
		log.Printf("TLS enabled using %s", certPath)
	}

	protonOpts.Debug = cfg.Debug
	var debugOut io.Writer
	if cfg.Debug {
		debugOut = os.Stderr
		log.Println("Debug logging enabled (allowlisted metadata only; no credentials, subjects, or bodies)")
	}

	var backend bridge.Backend
	hubCfgDir := ""
	if demo {
		backend = bridge.NewDemoBackend()
		log.Printf("Demo mode: login with username=%q password=%q", bridge.DemoUsername, bridge.DemoPassword)
	} else {
		backend = proton.NewBackend(store.New(configDir), protonOpts)
		hubCfgDir = configDir
	}

	hub := bridge.NewAccountHub(backend, bridge.HubOptions{
		ConfigDir:      hubCfgDir,
		BodyCacheBytes: int64(cfg.BodyCacheMB) << 20,
		PollInterval:   cfg.PollInterval,
		PollJitter:     15 * time.Second,
		DebugLog:       debugOut,
	})
	defer hub.Close()

	var (
		imapSrv *nbimap.Server
		smtpSrv *nbsmtp.Server
		closers []io.Closer
		wg      sync.WaitGroup
		errCh   = make(chan error, 4)
		cleanup = func() {
			for _, c := range closers {
				_ = c.Close()
			}
		}
	)

	if !cfg.DisableIMAP {
		imapSrv = nbimap.NewServer(hub, nbimap.Options{
			ReadOnly:      cfg.ReadOnly,
			NoSyncSeen:    cfg.NoSyncSeen,
			MaxBodySearch: cfg.MaxBodySearch,
			TLSConfig:     tlsCfg,
			InsecureAuth:  loopback,
			DebugLog:      debugOut,
		})
		closers = append(closers, imapSrv)

		if loopback {
			ln, err := net.Listen("tcp", net.JoinHostPort(cfg.Bind, fmt.Sprintf("%d", cfg.IMAPPort)))
			if err != nil {
				cleanup()
				return fmt.Errorf("listen IMAP: %w", err)
			}
			closers = append(closers, ln)
			log.Printf("IMAP listening on %s (read-only=%v)", ln.Addr(), cfg.ReadOnly)
			wg.Add(1)
			go func(l net.Listener) {
				defer wg.Done()
				if err := imapSrv.Serve(l); err != nil && !errors.Is(err, net.ErrClosed) {
					errCh <- err
				}
			}(ln)
		}
		if cfg.EnableTLS {
			ln, err := tls.Listen("tcp", net.JoinHostPort(cfg.Bind, fmt.Sprintf("%d", cfg.IMAPSPort)), tlsCfg)
			if err != nil {
				cleanup()
				return fmt.Errorf("listen IMAPS: %w", err)
			}
			closers = append(closers, ln)
			log.Printf("IMAPS listening on %s (read-only=%v)", ln.Addr(), cfg.ReadOnly)
			wg.Add(1)
			go func(l net.Listener) {
				defer wg.Done()
				if err := imapSrv.Serve(l); err != nil && !errors.Is(err, net.ErrClosed) {
					errCh <- err
				}
			}(ln)
		}
	}

	if !cfg.DisableSMTP {
		smtpSrv = nbsmtp.NewServer(hub, nbsmtp.Options{
			ReadOnly:     cfg.ReadOnly,
			TLSConfig:    tlsCfg,
			InsecureAuth: loopback,
			DebugLog:     debugOut,
		})
		closers = append(closers, smtpSrv)

		if loopback {
			ln, err := net.Listen("tcp", net.JoinHostPort(cfg.Bind, fmt.Sprintf("%d", cfg.SMTPPort)))
			if err != nil {
				cleanup()
				return fmt.Errorf("listen SMTP: %w", err)
			}
			closers = append(closers, ln)
			log.Printf("SMTP listening on %s", ln.Addr())
			wg.Add(1)
			go func(l net.Listener) {
				defer wg.Done()
				if err := smtpSrv.Serve(l); err != nil && !errors.Is(err, net.ErrClosed) {
					errCh <- err
				}
			}(ln)
		}
		if cfg.EnableTLS {
			ln, err := tls.Listen("tcp", net.JoinHostPort(cfg.Bind, fmt.Sprintf("%d", cfg.SMTPSPort)), tlsCfg)
			if err != nil {
				cleanup()
				return fmt.Errorf("listen SMTPS: %w", err)
			}
			closers = append(closers, ln)
			log.Printf("SMTPS listening on %s", ln.Addr())
			wg.Add(1)
			go func(l net.Listener) {
				defer wg.Done()
				if err := smtpSrv.Serve(l); err != nil && !errors.Is(err, net.ErrClosed) {
					errCh <- err
				}
			}(ln)
		}
	}

	var serveErr error
	select {
	case <-ctx.Done():
		log.Println("Shutting down...")
	case serveErr = <-errCh:
	}

	cleanup()
	wg.Wait()
	return serveErr
}

func parseAuthArgs(args []string, getenv func(string) string, out io.Writer) (username string, noBrowser bool, err error) {
	defNoBrowser, err := envBool(getenv, "NEUTRON_NO_BROWSER", false)
	if err != nil {
		return "", false, err
	}
	// Go's flag.FlagSet stops at the first positional argument; hoist flags before
	// positional args (respecting `--`) so both `auth --no-browser <user>` and
	// `auth <user> --no-browser` work while rejecting unexpected extra positionals.
	var flagArgs, posArgs []string
	afterTerm := false
	for _, a := range args {
		if !afterTerm && a == "--" {
			afterTerm = true
			continue
		}
		if !afterTerm && strings.HasPrefix(a, "-") {
			flagArgs = append(flagArgs, a)
		} else {
			posArgs = append(posArgs, a)
		}
	}
	fs := flag.NewFlagSet("auth", flag.ContinueOnError)
	fs.SetOutput(out)
	fs.BoolVar(&noBrowser, "no-browser", defNoBrowser, "Disable local browser auto-open for CAPTCHA (print URL and wait for Enter in terminal; env: NEUTRON_NO_BROWSER)")
	if err := fs.Parse(flagArgs); err != nil {
		return "", false, err
	}
	if len(posArgs) != 1 || strings.TrimSpace(posArgs[0]) == "" {
		return "", false, fmt.Errorf("usage: neutron-bridge auth [--no-browser] <username> (use --no-browser=false for explicit false)")
	}
	return strings.TrimSpace(posArgs[0]), noBrowser, nil
}

func cmdAuth(ctx context.Context, configDir string, opts proton.Options, args []string) error {
	username, noBrowser, err := parseAuthArgs(args, os.Getenv, os.Stderr)
	if err != nil {
		return err
	}

	lock, err := store.AcquireLock(configDir)
	if err != nil {
		return err
	}
	defer lock.Release()

	reader := bufio.NewReader(os.Stdin)
	promptLine := func(label string) (string, error) {
		return readPromptLine(reader, os.Stderr, label)
	}

	rec, err := proton.Authenticate(ctx, opts, username, proton.AuthPrompts{
		LoginPassword:   func() ([]byte, error) { return promptPassword("Proton password: ") },
		MailboxPassword: func() ([]byte, error) { return promptPassword("Mailbox password: ") },
		TOTP:            promptLine,
		HV: func(ctx context.Context, details *goproton.APIHVDetails) (*goproton.APIHVDetails, error) {
			return proton.ResolveHVWithOptions(ctx, details, promptLine, os.Stderr, proton.HVOptions{
				NoBrowser: noBrowser,
			})
		},
	})
	if err != nil {
		return err
	}
	defer store.ZeroBytes(rec.SaltedKeyPass)

	s := store.New(configDir)
	bridgePassword, err := s.Save(username, rec)
	if err != nil {
		return err
	}

	fmt.Println("Login successful. Encrypted session saved (no raw login/mailbox password stored).")
	fmt.Println("Bridge password (save this; it is not stored on disk):")
	fmt.Println("  " + bridgePassword)
	return nil
}

func cmdStatus(configDir string) error {
	s := store.New(configDir)
	users, err := s.ListUsernames()
	if err != nil {
		return err
	}
	if len(users) == 0 {
		fmt.Println("No saved sessions.")
		return nil
	}
	fmt.Printf("%d saved session(s):\n", len(users))
	for _, u := range users {
		fmt.Printf("  - %s\n", u)
	}
	return nil
}

func cmdLogout(configDir string, args []string) error {
	if len(args) < 1 || strings.TrimSpace(args[0]) == "" {
		return fmt.Errorf("usage: neutron-bridge logout <username>")
	}
	lock, err := store.AcquireLock(configDir)
	if err != nil {
		return err
	}
	defer lock.Release()

	removed, err := store.New(configDir).Remove(strings.TrimSpace(args[0]))
	if err != nil {
		return err
	}
	if !removed {
		return fmt.Errorf("no saved session for %q", args[0])
	}
	fmt.Printf("Removed session for %s.\n", args[0])
	return nil
}

func cmdExportCert(configDir string, args []string, getenv func(string) string) error {
	fs := flag.NewFlagSet("export-cert", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	var tlsHosts string
	fs.StringVar(&tlsHosts, "tls-hosts", envString(getenv, "NEUTRON_TLS_HOSTS", ""), "Comma-separated extra IP/DNS SANs for self-generated TLS cert (env: NEUTRON_TLS_HOSTS)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	hosts, err := tlsutil.ParseHosts(tlsHosts)
	if err != nil {
		return err
	}

	lock, err := store.AcquireLock(configDir)
	if err != nil {
		return err
	}
	defer lock.Release()

	out := ""
	if fs.NArg() > 0 {
		out = fs.Arg(0)
	}
	p, err := tlsutil.ExportCertPEMWithHosts(configDir, out, hosts)
	if err != nil {
		return err
	}
	fmt.Printf("Certificate PEM written to %s\n", p)
	return nil
}

func cmdProbe(ctx context.Context, configDir string, opts proton.Options, args []string) error {
	if len(args) < 1 || strings.TrimSpace(args[0]) == "" {
		return fmt.Errorf("usage: neutron-bridge probe <username>")
	}
	username := strings.TrimSpace(args[0])

	lock, err := store.AcquireLock(configDir)
	if err != nil {
		return err
	}
	defer lock.Release()

	bridgePassword := os.Getenv("NEUTRON_BRIDGE_PASS")
	if bridgePassword == "" {
		b, err := promptPassword("Bridge password: ")
		if err != nil {
			return err
		}
		bridgePassword = string(b)
		store.ZeroBytes(b)
	}

	s := store.New(configDir)
	sess, err := proton.OpenSession(ctx, opts, s, username, bridgePassword)
	if err != nil {
		return err
	}
	fmt.Printf("[1/4] Opened & unlocked user %q (%d addresses)\n", sess.User().Name, len(sess.Addresses()))

	labels, err := sess.GetLabels(ctx, goproton.LabelTypeFolder, goproton.LabelTypeLabel)
	if err != nil {
		_ = sess.Close()
		return fmt.Errorf("GetLabels: %w", err)
	}
	metas, err := sess.GetMessageMetadataPage(ctx, 0, 10, goproton.MessageFilter{LabelID: "0", Desc: true})
	if err != nil {
		_ = sess.Close()
		return fmt.Errorf("GetMessageMetadataPage: %w", err)
	}
	fmt.Printf("[2/4] Listed %d custom folders/labels and %d recent INBOX messages\n", len(labels), len(metas))

	if len(metas) > 0 {
		mc, err := sess.FetchMessage(ctx, metas[0].ID)
		if err != nil {
			_ = sess.Close()
			return fmt.Errorf("FetchMessage(%s): %w", metas[0].ID, err)
		}
		fmt.Printf("[3/4] Fetched & decrypted newest INBOX message (%d bytes, %d attachments)\n", mc.ByteSize(), len(mc.InlineAtts)+len(mc.RegularAtts))
	} else {
		fmt.Println("[3/4] INBOX empty; skipped message decrypt check")
	}

	_ = sess.Close()

	sess2, err := proton.OpenSession(ctx, opts, s, username, bridgePassword)
	if err != nil {
		return fmt.Errorf("reopen failed: %w", err)
	}
	_ = sess2.Close()
	fmt.Println("[4/4] Reopen from encrypted sessions.json succeeded.")
	return nil
}

func cmdHealthcheck(args []string, getenv func(string) string) error {
	cfg, err := parseServeConfig(args, true, true, false, getenv, os.Stderr)
	if err != nil {
		return err
	}
	if cfg.DisableIMAP && cfg.DisableSMTP {
		return fmt.Errorf("nothing to check (both IMAP and SMTP are disabled)")
	}
	ip := net.ParseIP(cfg.Bind)
	if ip == nil {
		return fmt.Errorf("invalid --bind IP address %q", cfg.Bind)
	}
	host := cfg.Bind
	if ip.IsUnspecified() {
		if ip.To4() != nil {
			host = "127.0.0.1"
		} else {
			host = "::1"
		}
	}

	type checkTarget struct {
		name  string
		port  int
		useLS bool
		quit  string
	}
	var targets []checkTarget
	if !cfg.DisableIMAP {
		if cfg.EnableTLS {
			targets = append(targets, checkTarget{name: "IMAPS", port: cfg.IMAPSPort, useLS: true, quit: "A1 LOGOUT\r\n"})
		} else {
			targets = append(targets, checkTarget{name: "IMAP", port: cfg.IMAPPort, quit: "A1 LOGOUT\r\n"})
		}
	}
	if !cfg.DisableSMTP {
		if cfg.EnableTLS {
			targets = append(targets, checkTarget{name: "SMTPS", port: cfg.SMTPSPort, useLS: true, quit: "QUIT\r\n"})
		} else {
			targets = append(targets, checkTarget{name: "SMTP", port: cfg.SMTPPort, quit: "QUIT\r\n"})
		}
	}

	dialer := &net.Dialer{Timeout: 3 * time.Second}
	for _, tgt := range targets {
		addr := net.JoinHostPort(host, strconv.Itoa(tgt.port))
		var conn net.Conn
		if tgt.useLS {
			// Local liveness probe against own listener; server cert validity is enforced by real clients.
			conn, err = tls.DialWithDialer(dialer, "tcp", addr, &tls.Config{InsecureSkipVerify: true})
		} else {
			conn, err = dialer.Dial("tcp", addr)
		}
		if err != nil {
			return fmt.Errorf("%s healthcheck (%s) failed: %w", tgt.name, addr, err)
		}
		_ = conn.SetDeadline(time.Now().Add(2 * time.Second))
		r := bufio.NewReader(conn)
		line, rErr := r.ReadString('\n')
		_, _ = io.WriteString(conn, tgt.quit)
		// Drain the server's BYE/221 reply before closing so imapserver/smtp do not log broken pipe.
		_, _ = io.Copy(io.Discard, io.LimitReader(r, 4096))
		_ = conn.Close()
		if rErr != nil || strings.TrimSpace(line) == "" {
			return fmt.Errorf("%s healthcheck (%s) greeting failed: %v", tgt.name, addr, rErr)
		}
	}
	return nil
}

func readPromptLine(r *bufio.Reader, out io.Writer, label string) (string, error) {
	fmt.Fprint(out, label)
	line, err := r.ReadString('\n')
	if err != nil {
		if errors.Is(err, io.EOF) && len(line) == 0 {
			return "", io.EOF
		}
		if !errors.Is(err, io.EOF) {
			return "", err
		}
	}
	return strings.TrimSpace(line), nil
}

func promptPassword(prompt string) ([]byte, error) {
	fmt.Fprint(os.Stderr, prompt)
	fd := int(os.Stdin.Fd())
	if term.IsTerminal(fd) {
		b, err := term.ReadPassword(fd)
		fmt.Fprintln(os.Stderr)
		return b, err
	}
	line, err := bufio.NewReader(os.Stdin).ReadString('\n')
	if err != nil && err != io.EOF {
		return nil, err
	}
	return []byte(strings.TrimRight(line, "\r\n")), nil
}

func fatal(err error) {
	fmt.Fprintf(os.Stderr, "error: %v\n", err)
	os.Exit(1)
}
