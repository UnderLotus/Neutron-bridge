package proton

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"strings"
	"testing"

	goproton "github.com/ProtonMail/go-proton-api"
)

func TestHVStubOpenerProcessHelper(t *testing.T) {
	if os.Getenv("NEUTRON_TEST_HV_OPENER_EXIT1") == "1" {
		os.Exit(1)
	}
}

func TestResolveHVLocalBrowserCallbackAndFallback(t *testing.T) {
	details := &goproton.APIHVDetails{
		Methods: []string{"captcha"},
		Token:   "hv-init-tok",
	}

	// 1. Desktop local browser callback flow (with CSRF nonce check).
	res, err := ResolveHVWithOptions(context.Background(), details, func(string) (string, error) {
		t.Fatal("stdin prompt must not be called when browser helper opens successfully")
		return "", nil
	}, io.Discard, HVOptions{
		OpenBrowser: func(localURL string) error {
			u, err := url.Parse(localURL)
			if err != nil {
				return err
			}
			nonce := u.Query().Get("nonce")
			if nonce == "" {
				return errors.New("missing nonce")
			}

			go func() {
				// Invalid nonce on /verify and /callback must be rejected with 403.
				badVerify, err := http.Get(u.Scheme + "://" + u.Host + "/verify?nonce=wrong")
				if err == nil {
					_ = badVerify.Body.Close()
					if badVerify.StatusCode != http.StatusForbidden {
						t.Errorf("GET /verify wrong nonce status = %d, want 403", badVerify.StatusCode)
					}
				}
				badCB, err := http.Post(u.Scheme+"://"+u.Host+"/callback", "application/json",
					strings.NewReader(`{"nonce":"wrong","token":"stolen"}`))
				if err == nil {
					_ = badCB.Body.Close()
					if badCB.StatusCode != http.StatusForbidden {
						t.Errorf("POST /callback wrong nonce status = %d, want 403", badCB.StatusCode)
					}
				}

				// Valid /verify serves HTML containing JSON.parse for Proton's stringified postMessage
				// plus the non-embedded external fallback URL.
				okVerify, err := http.Get(localURL)
				if err == nil {
					body, _ := io.ReadAll(okVerify.Body)
					_ = okVerify.Body.Close()
					if okVerify.StatusCode != http.StatusOK ||
						!bytes.Contains(body, []byte("HUMAN_VERIFICATION_SUCCESS")) ||
						!bytes.Contains(body, []byte("JSON.parse")) ||
						!bytes.Contains(body, []byte("https://verify.proton.me/?methods=captcha&amp;token=hv-init-tok")) {
						t.Errorf("GET /verify status=%d missing expected HV template fields", okVerify.StatusCode)
					}
				}

				// Valid JSON callback delivers token.
				okCB, err := http.Post(u.Scheme+"://"+u.Host+"/callback", "application/json",
					strings.NewReader(`{"nonce":"`+nonce+`","token":"test-token"}`))
				if err == nil {
					_ = okCB.Body.Close()
					if okCB.StatusCode != http.StatusOK {
						t.Errorf("POST /callback valid status = %d, want 200", okCB.StatusCode)
					}
				}
			}()
			return nil
		},
	})
	if err != nil {
		t.Fatalf("ResolveHVWithOptions browser flow: %v", err)
	}
	if res.Token != "test-token" || len(res.Methods) != 1 || res.Methods[0] != "captcha" {
		t.Fatalf("unexpected HV result: %+v", res)
	}

	// 2. Browser launch failure falls back cleanly to terminal paste.
	var out bytes.Buffer
	res2, err := ResolveHVWithOptions(context.Background(), details, func(string) (string, error) {
		return "pasted-tok-456", nil
	}, &out, HVOptions{
		OpenBrowser: func(string) error { return errors.New("no browser") },
	})
	if err != nil || res2.Token != "pasted-tok-456" {
		t.Fatalf("fallback flow = (%+v, %v), want token pasted-tok-456", res2, err)
	}
	if !strings.Contains(out.String(), "https://verify.proton.me/?") {
		t.Fatalf("expected direct verify.proton.me URL on fallback, got:\n%s", out.String())
	}

	// 3. NoBrowser skips browser opener; pressing Enter (empty line) redeems initial details.Token.
	var out3 bytes.Buffer
	res3, err := ResolveHVWithOptions(context.Background(), details, func(string) (string, error) {
		return "", nil
	}, &out3, HVOptions{
		NoBrowser: true,
		OpenBrowser: func(string) error {
			t.Fatal("OpenBrowser must not be called with NoBrowser=true")
			return nil
		},
	})
	if err != nil || res3.Token != "hv-init-tok" {
		t.Fatalf("NoBrowser Enter-to-redeem flow = (%+v, %v), want initial token hv-init-tok", res3, err)
	}
	if strings.Contains(out3.String(), "embed=1") {
		t.Fatalf("NoBrowser external URL must omit embed=1 so verify.proton.me redeems token, got:\n%s", out3.String())
	}

	// 4. Opener process that starts cleanly (cmd.Start == nil) but exits 1 falls back to terminal paste.
	var out4 bytes.Buffer
	res4, err := ResolveHVWithOptions(context.Background(), details, func(string) (string, error) {
		return "exit1-fallback-tok", nil
	}, &out4, HVOptions{
		startCmd: func(string) (*exec.Cmd, error) {
			cmd := exec.Command(os.Args[0], "-test.run=^TestHVStubOpenerProcessHelper$")
			cmd.Env = append(os.Environ(), "NEUTRON_TEST_HV_OPENER_EXIT1=1")
			return cmd, nil
		},
	})
	if err != nil || res4.Token != "exit1-fallback-tok" {
		t.Fatalf("exit-1 opener fallback = (%+v, %v), want exit1-fallback-tok", res4, err)
	}
	if !strings.Contains(out4.String(), "https://verify.proton.me/?") {
		t.Fatalf("expected fallback verify.proton.me URL after nonzero opener exit, got:\n%s", out4.String())
	}
}
