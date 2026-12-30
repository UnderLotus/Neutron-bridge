# Neutron-bridge Implementation Plan

## Milestones

### M0 — Project Scaffold & Dependency Pinning
- Initialize Go module `github.com/UnderLotus/Neutron-bridge` (`go 1.26.1`).
- Pin `github.com/ProtonMail/go-proton-api`, Proton's `resty/v2` fork `replace`, `github.com/emersion/go-imap/v2`, `github.com/emersion/go-smtp`, `golang.org/x/crypto/chacha20poly1305`, and `golang.org/x/time/rate`.
- Add a real importing compile test verifying `go-proton-api` + `resty/v2` replace + `go-imap/v2` + `go-smtp` compile cleanly together.
- Add `.github/workflows/ci.yml` (`go vet ./...`, `go test -race ./...`, `go build ./cmd/neutron-bridge`).
- **Exit gate:** `go vet ./...`, `go test -race ./...`, and `go build ./...` pass on `darwin/arm64`.

### M1 — Storage, UID Map, Proton Auth & Early Live Probe (`internal/store`, `internal/uidmap`, `internal/tlsutil`, `internal/proton`)
- Implement `internal/store`:
  - Exclusive cross-process OS lock (`neutron-bridge.lock`).
  - XChaCha20-Poly1305 encrypted `sessions.json` (`0600` atomic write) storing derived `SaltedKeyPass` + `PrimaryKeyID` (no raw login/mailbox password on disk).
- Implement `internal/uidmap`:
  - Per-account `uidmap-<user>.json` + separate durable `uidvalidity-<user>.json` high-water mark (injected clock for deterministic tests), persist-before-publish.
- Implement `internal/tlsutil`: self-signed localhost ECDSA cert generation/loading & PEM export.
- Implement `internal/proton` core + `cmd/neutron-bridge auth` / `status` / `logout`:
  - Shared cancellable `429 Retry-After` cooldown + `rate.Limiter` `http.RoundTripper`.
  - Method-safe retry policy (no blind `POST` replay on send/import/refresh).
  - Non-reentrant `AddAuthHandler` persisting rotated tokens under leaf `store.mu` with fatal degradation signaling on save failure.
  - SRP v4 + TOTP 2FA + `9001` HV (email/SMS + manual CAPTCHA token prompt) + immediate `Unlock` check.
  - RFC822 message assembly via `proton.BuildRFC822` (with bounded in-flight semaphore).
- **Tests:**
  - `store`: round-trip, wrong password rejection, `0600` atomic write, cross-process lock conflict, concurrent token rotation + simulated save failure under `-race`.
  - `uidmap`: reload stability, delete/recreate with **frozen clock** proves strictly advancing `UIDValidity`, returning message gets higher UID, filename sanitization.
  - `proton` (`httptest.Server`): concurrent `429` shared cooldown (including `Retry-After: 120` & context cancel), no replay on lost `POST` response, `AddAuthHandler` persistence without deadlock.
  - **Opt-in live probe** (`neutron-bridge probe <username>`): verify live `open → unlock → list folders/messages → fetch & decrypt 1 newest INBOX message (skipped if empty) → reopen from sessions.json`.

### M2 — Bridge Core & IMAP Server (`internal/bridge`, `internal/imap`, `demo`)
- Implement `internal/bridge`: `Backend`/`Account` interfaces, `AccountHub` (coalesced first-open, shared across IMAP & SMTP), `FolderCache` (event-cursor fenced cold pagination, complete-only deletion rule), bounded LRU `BodyCache` (`singleflight` + in-flight download semaphore), `SentLog`, custom jittered event poller (advances cursor only after apply), and `MemoryBackend`.
- Implement `internal/imap` on `emersion/go-imap/v2/imapserver`:
  - Full `SessionView` (`MailboxView`) registration/teardown, bidirectional `DecodeSeqNum`/`EncodeSeqNum` translation and `ClientCount()` `*` resolution under `folder.mu`, `Poll(w, allowExpunge)` compliance.
  - `LIST` (`SPECIAL-USE`, `LIST-STATUS`), `STATUS`, `SELECT`/`EXAMINE`, `UNSELECT`, `FETCH` (headers/structure/parts/partial ranges, exact serialized `RFC822.SIZE` while cached/assembled), `SEARCH` (in-memory metadata; explicit `NO [LIMIT]` for over-budget `BODY`/`TEXT`), `IDLE`, `STORE`, `COPY`, `MOVE`, `EXPUNGE`, `APPEND`.
  - Process-wide `--read-only`, mailbox-scoped `EXAMINE` (including implicit `\Seen` and `CLOSE` suppression on the examined mailbox), `--no-sync-seen`, safe-delete semantics (`Trash` / unlabel / permanent delete).
- Wire `neutron-bridge demo`, `serve`, and `imap` subcommands.
- **Tests (real TCP `imapclient` ↔ `imapserver` under `-race`):**
  - **Godwit two-pass sync contract**: `LIST-STATUS` → `SELECT` → pass 1 (`BODYSTRUCTURE` + `HEADER.FIELDS`) → pass 2 (`BODY.PEEK[1]`), verifying single upstream fetch while cached and clean rebuild after `BodyCache` eviction.
  - **Two-client sequence-number safety**: session A expunges message 1 while session B has deferred `EXPUNGE` (`allowExpunge=false`); B's `STORE 2` mutates the right message; multi-addition (`+2`) updates deliver cleanly via `IDLE`.
  - **Fenced partial listing**: page-2 failure + concurrent arrival never emits false `EXPUNGE` or corrupts `uidmap`.
  - **Read-only / EXAMINE**: process-wide `--read-only` blocks all writes (`STORE`, `EXPUNGE`, `MOVE`, `COPY`, `APPEND`, implicit `\Seen`, `CLOSE`); `EXAMINE` blocks mutations and implicit `\Seen`/`CLOSE` on the selected mailbox.
  - **Restart persistence**: UIDs and `UIDVALIDITY` stay identical across restart.
  - Plaintext, STARTTLS, and IMAPS handshakes.
  - **Live smoke test**: connect Godwit against real Proton account in `--read-only` mode.

### M3 — SMTP Submission (`internal/smtp`)
- Implement `emersion/go-smtp` submission server (`MaxMessageBytes = 25 MiB`) sharing `AccountHub`.
- Envelope-first routing (`MAIL FROM` vs `From` validation, `RCPT TO`-driven delivery, `Bcc` stripped from display headers, reject unrepresentable mismatches before draft creation).
- `GetPublicKeys` error-first check (never downgrade to external on API error); `InternalScheme` for Proton recipients; supported signed/unsigned external scheme (`ClearScheme` + `NoSignature` or `ClearMIMEScheme` + `DetachedSignature` via `AddMIMEPackage`), verified directly against `go-proton-api`'s package builder.
- Draft creation, attachment & inline CID upload, `SendDraft`, and `SentLog` correlation to Proton `Sent` message ID (matching recipients + attachment digests before suppressing `APPEND Sent`; real `APPENDUID` only).
- Wire `smtp` subcommand and `--disable-smtp` flag on `serve`.
- **Tests:**
  - Real `go-proton-api` package-builder tests: mixed internal/external recipients, HTML + plain, inline CID, attachments, Bcc isolation, `GetPublicKeys` error fails closed.
  - TCP SMTP client tests: auth rejection, envelope/header mismatch rejection, `MaxMessageBytes` enforcement, `Sent` `APPEND` before and after `Sent` event arrival, `--read-only` rejection.
  - Live send test: internal Proton address + external address + reply threading (`In-Reply-To`/`References`) verification.

### M4 — Release Readiness, Docker/NAS & Documentation
- Polish `README.md` (install, Godwit & Thunderbird setup, Docker/NAS non-interactive `.env` + portable `sessions.json` + `--tls-hosts`, `--read-only` & rate-limit guide, CAPTCHA guide, honest security model), `SECURITY.md`, `CHANGELOG.md`.
- Add `NEUTRON_*` environment variable support, `--tls-hosts` SAN support, `Dockerfile` (distroless nonroot), `.dockerignore`, `.env.example`, `compose.yaml`, and GHCR multi-arch workflow.
- Verify cross-platform builds (`darwin/arm64`, `darwin/amd64`, `linux/amd64`, `linux/arm64`, `windows/amd64`).
- Full `go vet ./...` + `go test -race ./...` + Astra code review before GitHub publish.
