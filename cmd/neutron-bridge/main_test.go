package main

import (
	"bufio"
	"context"
	"errors"
	"io"
	"net"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/UnderLotus/Neutron-bridge/internal/proton"
)

func mapEnv(m map[string]string) func(string) string {
	return func(k string) string { return m[k] }
}

func TestParseGlobalConfigEnvAndOverride(t *testing.T) {
	env := mapEnv(map[string]string{
		"NEUTRON_CONFIG_DIR":  "/data",
		"NEUTRON_API_URL":     "https://api.example.test",
		"NEUTRON_APP_VERSION": "custom-app",
		"NEUTRON_RATE_LIMIT":  "1.5",
		"NEUTRON_RATE_BURST":  "3",
		"NEUTRON_DEBUG":       "true",
	})

	cfg, rest, showHelp, err := parseGlobalConfig([]string{"--rate-burst", "7", "serve", "--tls"}, env, io.Discard)
	if err != nil || showHelp {
		t.Fatalf("parseGlobalConfig: err=%v showHelp=%v", err, showHelp)
	}
	if cfg.ConfigDir != "/data" || cfg.Proton.HostURL != "https://api.example.test" || cfg.Proton.AppVersion != "custom-app" {
		t.Fatalf("unexpected global config: %+v", cfg)
	}
	if cfg.Proton.RateLimit != 1.5 || cfg.Proton.RateBurst != 7 || !cfg.Proton.Debug {
		t.Fatalf("expected env defaults + CLI override for rate-burst=7, got %+v", cfg.Proton)
	}
	if len(rest) != 2 || rest[0] != "serve" || rest[1] != "--tls" {
		t.Fatalf("unexpected remaining args: %v", rest)
	}

	if _, _, _, err := parseGlobalConfig(nil, mapEnv(map[string]string{"NEUTRON_RATE_BURST": "nope"}), io.Discard); err == nil {
		t.Fatal("expected malformed NEUTRON_RATE_BURST to error")
	}
}

func TestParseServeConfigEnvAndOverride(t *testing.T) {
	env := mapEnv(map[string]string{
		"NEUTRON_BIND":            "0.0.0.0",
		"NEUTRON_IMAPS_PORT":      "2993",
		"NEUTRON_TLS":             "true",
		"NEUTRON_TLS_HOSTS":       "192.168.1.50,nas.local",
		"NEUTRON_READ_ONLY":       "true",
		"NEUTRON_POLL_INTERVAL":   "60s",
		"NEUTRON_BODY_CACHE_MB":   "32",
		"NEUTRON_MAX_BODY_SEARCH": "100",
		"NEUTRON_IMAP_PORT":       "",
	})

	cfg, err := parseServeConfig([]string{"--poll-interval", "90s"}, true, true, false, env, io.Discard)
	if err != nil {
		t.Fatalf("parseServeConfig: %v", err)
	}
	if cfg.Bind != "0.0.0.0" || cfg.IMAPPort != 1143 || cfg.IMAPSPort != 2993 || !cfg.EnableTLS {
		t.Fatalf("unexpected bind/port/tls: %+v", cfg)
	}
	if !cfg.ReadOnly || !cfg.DisableSMTP {
		t.Fatalf("expected ReadOnly=true to force DisableSMTP=true: %+v", cfg)
	}
	if cfg.PollInterval != 90*time.Second || cfg.BodyCacheMB != 32 || cfg.MaxBodySearch != 100 {
		t.Fatalf("unexpected tuning fields: %+v", cfg)
	}
	if len(cfg.TLSHosts) != 2 || cfg.TLSHosts[0] != "192.168.1.50" || cfg.TLSHosts[1] != "nas.local" {
		t.Fatalf("unexpected TLSHosts: %v", cfg.TLSHosts)
	}

	// Explicit --debug opt-out and opt-in must work in both global and subcommand positions.
	envDebugOn := mapEnv(map[string]string{"NEUTRON_DEBUG": "true"})
	gOn, _, _, err := parseGlobalConfig([]string{"demo", "--debug=false"}, envDebugOn, io.Discard)
	if err != nil {
		t.Fatalf("parseGlobalConfig debug env: %v", err)
	}
	sOff, err := parseServeConfig([]string{"--debug=false"}, true, true, gOn.Proton.Debug, envDebugOn, io.Discard)
	if err != nil || sOff.Debug {
		t.Fatalf("NEUTRON_DEBUG=true with demo --debug=false -> Debug=%v err=%v, want false", sOff.Debug, err)
	}
	gOff, _, _, err := parseGlobalConfig([]string{"--debug=false", "demo"}, envDebugOn, io.Discard)
	if err != nil {
		t.Fatalf("parseGlobalConfig --debug=false: %v", err)
	}
	sInheritedOff, err := parseServeConfig(nil, true, true, gOff.Proton.Debug, envDebugOn, io.Discard)
	if err != nil || sInheritedOff.Debug {
		t.Fatalf("NEUTRON_DEBUG=true with --debug=false demo -> Debug=%v err=%v, want false", sInheritedOff.Debug, err)
	}
	gFlagOn, _, _, err := parseGlobalConfig([]string{"--debug", "demo"}, mapEnv(nil), io.Discard)
	if err != nil {
		t.Fatalf("parseGlobalConfig --debug: %v", err)
	}
	sInheritedOn, err := parseServeConfig(nil, true, true, gFlagOn.Proton.Debug, mapEnv(nil), io.Discard)
	if err != nil || !sInheritedOn.Debug {
		t.Fatalf("global --debug demo -> Debug=%v err=%v, want true", sInheritedOn.Debug, err)
	}
	sSubOn, err := parseServeConfig([]string{"--debug"}, true, true, false, mapEnv(nil), io.Discard)
	if err != nil || !sSubOn.Debug {
		t.Fatalf("demo --debug -> Debug=%v err=%v, want true", sSubOn.Debug, err)
	}

	bothEnabled := mapEnv(map[string]string{
		"NEUTRON_DISABLE_IMAP": "false",
		"NEUTRON_DISABLE_SMTP": "false",
	})
	imapOnly, err := parseServeConfig(nil, true, false, false, bothEnabled, io.Discard)
	if err != nil {
		t.Fatalf("parseServeConfig imap: %v", err)
	}
	if imapOnly.DisableIMAP || !imapOnly.DisableSMTP {
		t.Fatalf("expected imap subcommand to keep DisableSMTP=true even with env=false, got %+v", imapOnly)
	}
	smtpOnly, err := parseServeConfig(nil, false, true, false, bothEnabled, io.Discard)
	if err != nil {
		t.Fatalf("parseServeConfig smtp: %v", err)
	}
	if !smtpOnly.DisableIMAP || smtpOnly.DisableSMTP {
		t.Fatalf("expected smtp subcommand to keep DisableIMAP=true even with env=false, got %+v", smtpOnly)
	}
	if _, err := parseServeConfig(nil, true, true, false, mapEnv(map[string]string{"NEUTRON_TLS": "maybe"}), io.Discard); err == nil {
		t.Fatal("expected malformed NEUTRON_TLS to error")
	}
	if _, err := parseServeConfig(nil, true, true, false, mapEnv(map[string]string{"NEUTRON_TLS_HOSTS": "bad/host"}), io.Discard); err == nil {
		t.Fatal("expected invalid NEUTRON_TLS_HOSTS to error")
	}
}

func TestCmdServeRejectsEmptyListenerSet(t *testing.T) {
	t.Setenv("NEUTRON_DISABLE_IMAP", "false")
	t.Setenv("NEUTRON_DISABLE_SMTP", "false")
	t.Setenv("NEUTRON_READ_ONLY", "true")

	err := cmdServe(context.Background(), t.TempDir(), proton.Options{}, nil, false, true, true)
	if err == nil || !strings.Contains(err.Error(), "nothing to serve") {
		t.Fatalf("expected empty listener rejection for smtp + read-only, got %v", err)
	}
}

func TestParseAuthArgsFlagOrder(t *testing.T) {
	u1, nb1, err := parseAuthArgs([]string{"--no-browser", "alice@proton.me"}, mapEnv(nil), io.Discard)
	if err != nil || u1 != "alice@proton.me" || !nb1 {
		t.Fatalf("flag before user = (%q, %v, %v)", u1, nb1, err)
	}
	u2, nb2, err := parseAuthArgs([]string{"alice@proton.me", "--no-browser"}, mapEnv(nil), io.Discard)
	if err != nil || u2 != "alice@proton.me" || !nb2 {
		t.Fatalf("flag after user = (%q, %v, %v)", u2, nb2, err)
	}
	u3, nb3, err := parseAuthArgs([]string{"alice@proton.me"}, mapEnv(map[string]string{"NEUTRON_NO_BROWSER": "true"}), io.Discard)
	if err != nil || u3 != "alice@proton.me" || !nb3 {
		t.Fatalf("env NEUTRON_NO_BROWSER = (%q, %v, %v)", u3, nb3, err)
	}
	u4, nb4, err := parseAuthArgs([]string{"--no-browser=false", "--", "-alice@proton.me"}, mapEnv(map[string]string{"NEUTRON_NO_BROWSER": "true"}), io.Discard)
	if err != nil || u4 != "-alice@proton.me" || nb4 {
		t.Fatalf("explicit false + -- = (%q, %v, %v)", u4, nb4, err)
	}
	if _, _, err := parseAuthArgs([]string{"--no-browser", "false", "alice@proton.me"}, mapEnv(nil), io.Discard); err == nil {
		t.Fatal("expected extra positional argument to fail")
	}

	if _, err := readPromptLine(bufio.NewReader(strings.NewReader("")), io.Discard, "> "); !errors.Is(err, io.EOF) {
		t.Fatalf("closed stdin err = %v, want io.EOF", err)
	}
	if got, err := readPromptLine(bufio.NewReader(strings.NewReader("\n")), io.Discard, "> "); err != nil || got != "" {
		t.Fatalf("blank Enter line = (%q, %v), want (\"\", nil)", got, err)
	}
}

func TestCmdHealthcheckLiveListener(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	srvErr := make(chan error, 1)
	go func() {
		c, err := ln.Accept()
		if err != nil {
			srvErr <- err
			return
		}
		defer c.Close()
		_, _ = io.WriteString(c, "* OK ready\r\n")
		line, err := bufio.NewReader(c).ReadString('\n')
		if err != nil || !strings.Contains(line, "LOGOUT") {
			srvErr <- err
			return
		}
		_, err = io.WriteString(c, "* BYE logging out\r\nA1 OK done\r\n")
		srvErr <- err
	}()

	port := strconv.Itoa(ln.Addr().(*net.TCPAddr).Port)
	env := mapEnv(map[string]string{
		"NEUTRON_BIND":         "127.0.0.1",
		"NEUTRON_IMAP_PORT":    port,
		"NEUTRON_DISABLE_SMTP": "true",
	})
	if err := cmdHealthcheck(nil, env); err != nil {
		t.Fatalf("cmdHealthcheck live IMAP listener: %v", err)
	}
	if err := <-srvErr; err != nil {
		t.Fatalf("server write after LOGOUT failed (broken pipe): %v", err)
	}
	if err := cmdHealthcheck(nil, mapEnv(map[string]string{
		"NEUTRON_BIND":         "127.0.0.1",
		"NEUTRON_IMAP_PORT":    "1",
		"NEUTRON_DISABLE_SMTP": "true",
	})); err == nil {
		t.Fatal("expected healthcheck against closed port to fail")
	}
}
