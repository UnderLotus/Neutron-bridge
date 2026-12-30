package proton

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"html/template"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"runtime"
	"slices"
	"strings"
	"sync"
	"time"

	goproton "github.com/ProtonMail/go-proton-api"
)

type PromptFunc func(prompt string) (string, error)

type HVOptions struct {
	NoBrowser   bool
	OpenBrowser func(targetURL string) error
	startCmd    func(targetURL string) (*exec.Cmd, error)
}

func ResolveHV(ctx context.Context, details *goproton.APIHVDetails, prompt PromptFunc, out io.Writer) (*goproton.APIHVDetails, error) {
	return ResolveHVWithOptions(ctx, details, prompt, out, HVOptions{NoBrowser: true})
}

func ResolveHVWithOptions(ctx context.Context, details *goproton.APIHVDetails, prompt PromptFunc, out io.Writer, opts HVOptions) (*goproton.APIHVDetails, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if details == nil {
		return nil, fmt.Errorf("missing human verification details")
	}
	if out == nil {
		out = io.Discard
	}

	fmt.Fprintf(out, "\nProton requires human verification (methods: %v).\n", details.Methods)

	for _, method := range []string{"email", "sms"} {
		if slices.Contains(details.Methods, method) {
			fmt.Fprintf(out, "Enter the %s verification code from Proton (press Ctrl+C if none arrived).\n", method)
			code, err := prompt("Enter verification code: ")
			if err != nil {
				return nil, err
			}
			code = strings.TrimSpace(code)
			if code == "" {
				return nil, fmt.Errorf("empty verification code")
			}
			return &goproton.APIHVDetails{
				Methods: []string{method},
				Token:   code,
			}, nil
		}
	}

	if !slices.Contains(details.Methods, "captcha") {
		return nil, fmt.Errorf("unsupported human verification methods: %v", details.Methods)
	}

	// Proton's verify.proton.me has two distinct flows (WebClients Verify.tsx):
	// 1. Embedded (embed=1 inside an iframe): emits a JSON-stringified postMessage
	//    {"type":"HUMAN_VERIFICATION_SUCCESS","payload":{"token":"...","type":"captcha"}}.
	// 2. External browser (NO embed=1): calls POST core/v4/verification/captcha/<details.Token>
	//    on Proton itself, marking details.Token redeemable on retry without copying a token.
	embedQ := url.Values{}
	embedQ.Set("methods", "captcha")
	embedQ.Set("embed", "1")
	embedQ.Set("token", details.Token)
	embedURL := "https://verify.proton.me/?" + embedQ.Encode()

	extQ := url.Values{}
	extQ.Set("methods", "captcha")
	extQ.Set("token", details.Token)
	externalURL := "https://verify.proton.me/?" + extQ.Encode()

	useBrowser := !opts.NoBrowser && (opts.OpenBrowser != nil || opts.startCmd != nil || !isHeadlessEnv())
	if useBrowser {
		launcher := browserLauncher(opts)
		tok, opened, err := resolveCaptchaViaLocalBrowser(ctx, embedURL, externalURL, details.Token, launcher, out)
		if err != nil {
			return nil, err
		}
		if opened {
			return &goproton.APIHVDetails{
				Methods: []string{"captcha"},
				Token:   tok,
			}, nil
		}
	}

	fmt.Fprintf(out, "\nOpen this URL in any browser and complete the CAPTCHA manually:\n  %s\n\n", externalURL)
	fmt.Fprintf(out, "When the browser says verification succeeded, press Enter to continue\n")
	fmt.Fprintf(out, "(or paste an explicit solved CAPTCHA token if you have one):\n")

	tok, err := prompt("Press Enter to continue (or paste token): ")
	if err != nil {
		return nil, err
	}
	tok = strings.TrimSpace(tok)
	if tok == "" {
		// In non-embedded mode verify.proton.me redeems details.Token directly on Proton's server.
		tok = details.Token
	}
	return &goproton.APIHVDetails{
		Methods: []string{"captcha"},
		Token:   tok,
	}, nil
}

func isHeadlessEnv() bool {
	if os.Getenv("SSH_CONNECTION") != "" || os.Getenv("SSH_TTY") != "" || os.Getenv("SSH_CLIENT") != "" {
		return true
	}
	if runtime.GOOS == "linux" && os.Getenv("DISPLAY") == "" && os.Getenv("WAYLAND_DISPLAY") == "" {
		return true
	}
	return false
}

type browserLaunchFn func(targetURL string) (<-chan error, error)

func browserLauncher(opts HVOptions) browserLaunchFn {
	if opts.OpenBrowser != nil {
		return func(targetURL string) (<-chan error, error) {
			return nil, opts.OpenBrowser(targetURL)
		}
	}
	cmdFn := opts.startCmd
	if cmdFn == nil {
		cmdFn = systemBrowserCmd
	}
	return func(targetURL string) (<-chan error, error) {
		cmd, err := cmdFn(targetURL)
		if err != nil {
			return nil, err
		}
		if err := cmd.Start(); err != nil {
			return nil, err
		}
		done := make(chan error, 1)
		go func() {
			done <- cmd.Wait()
		}()
		return done, nil
	}
}

func systemBrowserCmd(targetURL string) (*exec.Cmd, error) {
	switch runtime.GOOS {
	case "darwin":
		return exec.Command("open", targetURL), nil
	case "windows":
		return exec.Command("rundll32", "url.dll,FileProtocolHandler", targetURL), nil
	default:
		return exec.Command("xdg-open", targetURL), nil
	}
}

var hvPageTmpl = template.Must(template.New("hv").Parse(`<!doctype html>
<html lang="en"><head><meta charset="utf-8"><title>Neutron-bridge Human Verification</title>
<style>
body{font-family:system-ui,sans-serif;max-width:560px;margin:24px auto;padding:0 16px;color:#222}
iframe{width:100%;height:540px;border:1px solid #ccc;border-radius:6px}
.box{margin-top:16px;padding:12px;border:1px solid #ddd;border-radius:6px;background:#fafafa}
input[type=text]{width:100%;box-sizing:border-box;padding:8px;margin:8px 0}
button{padding:8px 14px;cursor:pointer}
#status{margin:12px 0;font-weight:600}
</style></head><body>
<h2>Proton Human Verification</h2>
<p>Complete the verification below. Neutron-bridge never automates or bypasses CAPTCHAs.</p>
<div id="status">Waiting for manual verification...</div>
<iframe src="{{.EmbedURL}}" sandbox="allow-scripts allow-same-origin allow-forms allow-popups"></iframe>
<div class="box">
  <p>If the frame does not load, <a href="{{.ExternalURL}}" target="_blank" rel="noopener">open verify.proton.me in a new tab</a>, finish the CAPTCHA there, then click Continue:</p>
  <form method="POST" action="/callback">
    <input type="hidden" name="nonce" value="{{.Nonce}}">
    <input type="hidden" name="token" value="{{.InitialToken}}">
    <button type="submit">I finished CAPTCHA in the new tab — Continue</button>
  </form>
</div>
<script>
const nonce = {{.NonceJS}};
let submitted = false;
window.addEventListener("message", async (ev) => {
  if (submitted || ev.origin !== "https://verify.proton.me") return;
  let d = ev.data;
  // Proton WebClients broadcast.ts sends JSON-stringified messages on web.
  if (typeof d === "string") {
    try { d = JSON.parse(d); } catch (_) { return; }
  }
  if (!d || typeof d !== "object" || d.type !== "HUMAN_VERIFICATION_SUCCESS") return;
  const tok = d.payload && typeof d.payload.token === "string" ? d.payload.token : "";
  if (!tok) return;
  submitted = true;
  const st = document.getElementById("status");
  st.textContent = "Submitting verification to Neutron-bridge...";
  try {
    const res = await fetch("/callback", {
      method: "POST",
      headers: {"Content-Type": "application/json"},
      body: JSON.stringify({nonce, token: tok})
    });
    st.textContent = res.ok ? "Done! You can close this tab and return to the terminal." : "Failed to submit token.";
  } catch (_) {
    submitted = false;
    st.textContent = "Connection error submitting token. Use the new-tab fallback below.";
  }
});
</script></body></html>`))

func resolveCaptchaViaLocalBrowser(ctx context.Context, embedURL, externalURL, initialToken string, launcher browserLaunchFn, out io.Writer) (string, bool, error) {
	var nonceBytes [16]byte
	if _, err := rand.Read(nonceBytes[:]); err != nil {
		return "", false, err
	}
	nonce := hex.EncodeToString(nonceBytes[:])

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return "", false, nil
	}

	tokenCh := make(chan string, 1)
	var deliverOnce sync.Once
	deliver := func(tok string) {
		deliverOnce.Do(func() {
			tokenCh <- tok
		})
	}

	mux := http.NewServeMux()
	mux.HandleFunc("/verify", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		if subtle.ConstantTimeCompare([]byte(r.URL.Query().Get("nonce")), []byte(nonce)) != 1 {
			http.Error(w, "invalid nonce", http.StatusForbidden)
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("Content-Security-Policy", "default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; frame-src https://verify.proton.me; connect-src 'self'; form-action 'self'")
		w.Header().Set("Cache-Control", "no-store")
		_ = hvPageTmpl.Execute(w, struct {
			EmbedURL     string
			ExternalURL  string
			InitialToken string
			Nonce        string
			NonceJS      template.JS
		}{
			EmbedURL:     embedURL,
			ExternalURL:  externalURL,
			InitialToken: initialToken,
			Nonce:        nonce,
			NonceJS:      template.JS(`"` + nonce + `"`),
		})
	})

	mux.HandleFunc("/callback", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		r.Body = http.MaxBytesReader(w, r.Body, 8<<10)
		var gotNonce, gotToken string
		ct := r.Header.Get("Content-Type")
		if strings.HasPrefix(ct, "application/json") {
			var body struct {
				Nonce string `json:"nonce"`
				Token string `json:"token"`
			}
			if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
				http.Error(w, "invalid json", http.StatusBadRequest)
				return
			}
			gotNonce = body.Nonce
			gotToken = body.Token
		} else {
			if err := r.ParseForm(); err != nil {
				http.Error(w, "invalid form", http.StatusBadRequest)
				return
			}
			gotNonce = r.FormValue("nonce")
			gotToken = r.FormValue("token")
		}

		if subtle.ConstantTimeCompare([]byte(gotNonce), []byte(nonce)) != 1 {
			http.Error(w, "invalid nonce", http.StatusForbidden)
			return
		}
		gotToken = strings.TrimSpace(gotToken)
		if gotToken == "" {
			http.Error(w, "empty token", http.StatusBadRequest)
			return
		}

		deliver(gotToken)
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		_, _ = io.WriteString(w, "Verification token received. You can close this tab and return to the terminal.\n")
	})

	srv := &http.Server{
		Handler:           mux,
		ReadHeaderTimeout: 5 * time.Second,
		MaxHeaderBytes:    8 << 10,
	}
	go func() {
		_ = srv.Serve(ln)
	}()
	shutdown := func() {
		shutCtx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_ = srv.Shutdown(shutCtx)
	}

	localURL := fmt.Sprintf("http://%s/verify?nonce=%s", ln.Addr().String(), nonce)
	openerDone, err := launcher(localURL)
	if err != nil {
		shutdown()
		return "", false, nil
	}
	defer shutdown()

	fmt.Fprintf(out, "\nOpened verification page in your browser:\n  %s\n", localURL)
	fmt.Fprintf(out, "Or use `auth --no-browser` on remote/headless terminals to open:\n  %s\n", externalURL)
	fmt.Fprintf(out, "Waiting for verification from browser (press Ctrl+C to cancel)...\n")

	for {
		select {
		case tok := <-tokenCh:
			return tok, true, nil
		case waitErr := <-openerDone:
			if waitErr != nil {
				fmt.Fprintf(out, "Browser launcher exited with error; falling back to terminal flow.\n")
				return "", false, nil
			}
			// Normal for macOS `open` / detached desktop launchers that exit 0 after handoff.
			openerDone = nil
		case <-ctx.Done():
			return "", true, ctx.Err()
		}
	}
}
