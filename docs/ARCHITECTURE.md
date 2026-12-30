# Neutron-bridge Architecture

## 1. Purpose & Scope

Neutron-bridge is a lightweight, self-hosted, single-binary Go IMAP/SMTP bridge for Proton Mail (including free accounts). It translates local IMAP4rev1/SMTP requests into Proton Mail v4 web API calls, performing all OpenPGP decryption and encryption locally.

### Primary Users & Caller Profile
- Local desktop IMAP/SMTP clients, specifically **Godwit** (which uses `emersion/go-imap/v2/imapclient`, relies on persistent `(UIDVALIDITY, UID)` message references, preserves threading via `In-Reply-To`/`References`, and runs two-pass sync: `BODYSTRUCTURE` + `HEADER.FIELDS`, then optional `BODY.PEEK[1]` text batches) as well as Thunderbird, Apple Mail, and mutt/aerc.
- Personal single-user or multi-account local deployments on macOS/Linux/Windows, including read-only reception on established Proton accounts under conservative API pacing.

### Non-Goals (v1)
- No CardDAV, CalDAV, or GUI.
- No automated CAPTCHA solving or anti-bot bypasses (Human Verification `9001` is always completed interactively by the user).
- No patching or circumventing official Proton Mail Bridge subscription gates.
- No persistent plaintext email cache on disk (message bodies/headers live only in bounded in-memory caches; disk stores only encrypted sessions and opaque `MsgID ↔ UID` mappings).

---

## 2. Architectural Alternatives & Decision

| Option | Summary | Pros | Cons |
|---|---|---|---|
| **A. `go-proton-api` + `go-imap/v2/imapserver` + `go-smtp` (Selected)** | Proton's MIT Go API client + emersion's MIT IMAPv2/SMTP servers + thin in-memory bridge hub | Small (~1.5k–2.5k LOC); wire-identical to Godwit's `go-imap/v2/imapclient`; official SRP v4, `gopenpgp`, `BuildRFC822`, `429 Retry-After`; zero duplicate on-disk mail database; offline TCP tests with `MemoryBackend` | Requires carrying Proton's `resty/v2` fork `replace` in root `go.mod`; no `CONDSTORE`/`QRESYNC` in v1 |
| **B. `go-proton-api` + `ProtonMail/gluon`** | Proton's full IMAP engine | Battle-tested RFC/CONDSTORE/QRESYNC compliance | Heavyweight Ent/SQLite + encrypted on-disk blob store (duplicates Godwit's local SQLite cache); high connector complexity |
| **C. Custom HTTP + hand-rolled IMAP** | Zero Proton SDK deps | Minimal dependency tree | 3,500+ LOC of custom IMAP parsing + manually maintaining SRP/API/PGP/MIME/429 edge cases |

**Decision:** Select **Option A**.

### Dependency Pinning & Early Reality Check
- `github.com/ProtonMail/go-proton-api` requires:
  ```go
  replace github.com/go-resty/resty/v2 => github.com/ProtonMail/resty/v2 v2.0.0-20250929142426-e3dc6308c80b
  ```
  Root `Neutron-bridge/go.mod` must carry this `replace` and prove it compiles via an importing smoke test in M0.
- `manager_builder.go` requires overriding `DefaultAppVersion` in production; Neutron-bridge defaults to `other` (matching Proton's documented fallback) and exposes `--app-version` for explicit override.
- Free-tier `/mail/v4/*` access and interactive `9001` Human Verification handoff are treated as **unverified until exercised** by an opt-in live probe (`login → unlock → list → fetch → reopen`) scheduled in **M1** before investing in the full IMAP/SMTP servers.

---

## 3. Package Layout

```text
cmd/neutron-bridge/   CLI entry point (auth, serve, imap, smtp, demo, status, logout, export-cert, probe)
internal/
  store/              Cross-process lock + XChaCha20-Poly1305 encrypted sessions.json (0600 atomic)
  uidmap/             Per-account persistent ProtonMsgID <-> UID map + durable UIDVALIDITY high-water mark
  tlsutil/            Self-signed localhost ECDSA server leaf cert generation, TLS/STARTTLS config, PEM export
  bridge/             Domain types, Backend/Account interfaces, AccountHub, FolderCache,
                      MailboxView/SessionView, BodyCache (LRU + singleflight + in-flight semaphore),
                      SentLog, MIME send parser, MemoryBackend
  proton/             ProtonMail/go-proton-api adapter, shared cooldown + token-bucket RoundTripper,
                      safe retry policy, HV 9001 flow, SendDraft reconciliation, BuildRFC822 wrapper
  imap/               emersion/go-imap/v2/imapserver implementation + SessionView translation +
                      --read-only / --no-sync-seen / EXAMINE enforcement
  smtp/               emersion/go-smtp submission server + envelope-routed MIME-to-Proton pipeline
```

Dependency rule: `internal/imap` and `internal/smtp` depend **only** on `internal/bridge` (never on `internal/proton` or `go-proton-api`).

---

## 4. Domain Data Shapes & Invariants

### 4.1 Encrypted Session Store & Cross-Process Locking (`internal/store`)
Files in `<os.UserConfigDir()>/neutron-bridge/`:
- `neutron-bridge.lock` — exclusive OS file lock (`flock` / `LockFileEx`) acquired by `serve`, `imap`, `smtp`, `auth`, and `logout` so two processes can never race on Proton's single-use refresh tokens or clobber `sessions.json`.
- `sessions.json` — atomic write (`temp` in same dir → `Chmod(0600)` on Unix, inherited ACLs on Windows → `Sync` → `Rename` → dir `Sync`). Top-level username keys are plaintext so `status` can enumerate accounts; each account value is independently sealed.

```go
type SessionRecord struct {
    UID           string `json:"uid"`
    AccessToken   string `json:"access_token"`
    RefreshToken  string `json:"refresh_token"`
    PrimaryKeyID  string `json:"primary_key_id"`  // user key ID used to derive SaltedKeyPass
    SaltedKeyPass []byte `json:"salted_key_pass"` // output of salts.SaltForKey(mailboxPass, PrimaryKeyID)
}
```

**Invariants:**
- **Neither `LoginPassword` nor raw `MailboxPassword` is ever stored on disk** (in single-password mode, `MailboxPassword` *is* the login password). Only `SaltedKeyPass` (passed directly to `proton.Unlock`) and `PrimaryKeyID` are sealed. If the user rotates their primary key or revokes the session, unlock fails explicitly and prompts `neutron-bridge auth <username>`.
- Each account blob is sealed independently with `XChaCha20-Poly1305` (fresh 24-byte nonce) using a random 32-byte key (`bridgePassword = base64(key)`), printed once during `auth` and never persisted.
- Treat `bridgePassword` as a vault key: never log it, including in `--debug` protocol traces.
- Every login (IMAP or SMTP) verifies `bridgePassword` in constant time against the active account's key digest (or decrypts the stored blob on first open).

### 4.2 Persistent UID Map & Durable `UIDVALIDITY` High-Water Mark (`internal/uidmap`)
Files in `<configDir>/`:
- `uidmap-<sanitizedUser>.json` (mode `0600`, atomic write): per-folder `{UIDValidity uint32, NextUID uint32, MsgToUID map[string]uint32}`.
- `uidvalidity-<sanitizedUser>.json` (atomic write, `0600` on Unix): durable high-water mark `map[folderIdentity]uint32` stored **outside** the disposable `uidmap` file, keyed by stable `(accountID, labelID)`.

**Invariants:**
- **Zero email metadata on disk:** only opaque Proton IDs and uint32 numbers are stored.
- **`UIDValidity` is strictly monotonic across rebuilds even under clock rollback or same-second recreation:** when a folder's UID map is created or rebuilt, `newValidity = max(highWater[key] + 1, uint32(clock.Now().Unix()), 1)`, persisted to `uidvalidity-<user>.json` **before** publishing `SELECT`/`STATUS` responses.
- **Persist-before-publish:** new UID assignments and `NextUID` increments are flushed to `uidmap-<user>.json` before returning UIDs to any IMAP client.
- **No UID reuse:** `Forget(labelID, msgID)` removes the mapping; if the message later re-enters the folder, it receives a strictly higher UID.

### 4.3 Runtime State & Bounded Caching (`internal/bridge`)
- **`AccountHub`**: one shared `map[string]*ActiveAccount` per process, shared by IMAP and SMTP. First-open per account is coalesced (`singleflight` / per-user init lock) while still verifying each caller's `bridgePassword`.
- **`FolderCache`**: per `(account, labelID)`:
  - `msgs []FolderMsg` sorted strictly by `UID` ascending (`FolderMsg{UID uint32, Meta MessageMeta, Deleted bool}`).
  - `complete bool` (whether the current listing is a proven-complete snapshot).
  - `view *MailboxView` (`internal/bridge/view.go`), maintaining per-session `SessionView` snapshots for exact sequence-number translation and `IDLE`/`Poll` update queuing.
- **`BodyCache`**: per-account in-memory LRU cache bounded by total bytes (default `64 MiB`, `--body-cache-mb`), keyed by `protonMsgID`, storing assembled RFC822 `[]byte` (exact byte length is reported for `RFC822.SIZE` while cached or assembled; cold or evicted messages report `MessageMeta.Size` as an estimate).
  - Concurrent fetches of the same `protonMsgID` coalesce via `singleflight`.
  - Concurrent upstream message/attachment downloads are bounded by a per-account semaphore (default `4` in-flight fetches) and a `25 MiB` per-fetch encrypted input cap (bounding fetched payload bytes rather than guaranteeing a hard peak-RAM ceiling during decryption/assembly).
  - **RFC822 assembly trade-off:** We use `proton.BuildRFC822` directly rather than re-implementing Proton's PGP/MIME and inline-related assembly (~250+ LOC of subtle MIME edge cases). Because `BuildRFC822` generates fresh MIME boundaries on rebuild, keeping `BodyCache` (default `64 MiB`, well above Godwit's `32 MiB` sync text batch) ensures `BODYSTRUCTURE`, `HEADER.FIELDS`, `BODY[1]`, `RFC822.SIZE`, and partial `<offset.count>` reads within a sync round all read the exact same cached bytes; only a partial byte-range fetch split across a cache eviction would see a regenerated boundary.
- **`SentLog`**: per-account 15-minute TTL map correlating **confirmed** SMTP sends to the returned Proton `Sent` message ID and a `SentContentHash` (SHA-256 over normalized MIME headers/body/attachments with `Bcc` stripped). Used strictly to avoid duplicating `Sent` copies on immediate IMAP `APPEND Sent` (never to retry uncertain SMTP delivery).

---

## 5. Concurrency, Ownership & Lock Ordering

### Ownership & Safe Token Persistence
1. **Session restore:** open stored sessions with `manager.NewClient(uid, acc, ref)` and attach `AddAuthHandler` / `AddDeauthHandler` **before** issuing any API call. (If `NewClientWithRefresh` is ever used explicitly, persist its returned `Auth` synchronously before exposing the client.)
2. **`AddAuthHandler` deadlock avoidance:** `go-proton-api` (`client.go:174–212`) invokes `AuthHandler` while holding internal `authLock` and `hookLock`. Therefore the handler:
   - Acquires **only** `store.mu` (leaf lock) to atomically persist `(UID, AccessToken, RefreshToken)`.
   - **Never** re-enters `proton.Client`, never calls `Close()`, and never waits on `hub.mu` or `account.mu`.
   - If persistence fails, sets an atomic `persistFailed` flag and signals an async shutdown/degraded channel so the account stops serving and surfaces a clear recovery error instead of continuing with an unpersisted single-use token.

### Lock Hierarchy (strictly acyclic)
```text
hub.mu  →  account.eventMu  →  folder.loadMu (I/O serialization)  →  account.mu  →  folder.mu  →  uidmap.mu / store.mu
```
- Never hold `hub.mu`, `account.mu`, `folder.mu`, or `uidmap.mu` across network I/O. (`account.eventMu` and `folder.loadMu` are I/O serialization locks acquired before `account.mu` / `folder.mu`.)
- Snapshot immutable `msgID`s and parameters under `folder.mu` before releasing the lock for Proton I/O.

### Event Loop & Complete-Listing Fence
- **Do not use `proton.Client.NewEventStream`**, because `event.go:80–95` advances `lastEventID` on channel delivery rather than after successful application.
- Instead, run one custom jittered poller goroutine per `ActiveAccount` calling `client.GetEvent(ctx, cursor)` (default `45s` + `15s` jitter) and advancing `cursor` **only after** applying the batch cleanly. On apply failure, retain the previous cursor or force a full resync.
- **Cold folder pagination fence & `eventMu` serialization:**
  1. Serialize `PollEventsOnce` and `ReloadFolder` with `account.eventMu` so event cursor advancement never races a cold folder load.
  2. Capture `fenceEventID = LatestEventID()` *before* fetching page 0.
  3. Paginate `GetMessageMetadataPage` (`PageSize = 150`, hard cap `50_000`), retrying the scan if a mid-scan deletion shifts page offsets and failing explicitly if the cap or event refresh is hit.
  4. If any page fails or the folder hits the `50_000` cap, mark `complete = false`: **never emit `EXPUNGE` or call `uidmap.Forget` from a partial listing** (keep last complete view or fail `SELECT` explicitly).
  5. Reconcile events from `fenceEventID` after pagination completes, run `uidmap.ReconcileAssign` (preserving offline-deletion UID stability), persist new UIDs before commit, then atomically commit under `folder.mu`.

### `MailboxView` & `SessionView` Sequence Safety (`internal/bridge/view.go`)
- Because `go-imap/v2`'s built-in `SessionTracker` hides announced client message counts and skips sequence jumps `> 1`, Neutron-bridge uses `MailboxView` / `SessionView`:
  - On `SELECT`/`EXAMINE`: under `folder.mu`, snapshot the folder's UID slice and register a `SessionView`. Close it on `Unselect()` and `Close()`.
  - On every sequence-number command (`FETCH`, `STORE`, `COPY`, `MOVE`, `SEARCH` with `NumKindSeq`): translate client sequence numbers via `SessionView.DecodeSeqNum` / `EncodeSeqNum` and resolve `*` against `SessionView.ClientCount()` **under `folder.mu`** before snapshotting `msgID`s for I/O, so deferred expunges (including tail deletions) never retarget the wrong message.
  - Honor `Poll(w, allowExpunge)` strictly (no expunges emitted when `allowExpunge == false`). `EXPUNGE` and `MOVE` queue expunges onto `MailboxView` and let `imapserver`'s post-command `Poll(w, true)` emit each `* N EXPUNGE` exactly once; `CLOSE` suppresses expunge emission.
  - When applying folder mutations under `folder.mu`: removals first (highest 1-based `seqNum` down to lowest), then flag updates, then additions.

---

## 6. Caller-Facing Contracts (`internal/bridge`)

```go
type Backend interface {
    ListUsernames() ([]string, error)
    OpenAccount(ctx context.Context, username, bridgePassword string) (Account, error)
}

type Account interface {
    Username() string
    AccountID() string
    VerifyPassword(password string) bool
    Addresses(ctx context.Context) ([]Address, error)
    Folders(ctx context.Context) ([]Folder, error)
    ListMetadataPage(ctx context.Context, labelID string, page, pageSize int) (total int, msgs []MessageMeta, err error)
    GetMessagesMetadata(ctx context.Context, msgIDs []string) ([]MessageMeta, error)
    FetchMessage(ctx context.Context, msgID string) (*MessageContent, error)
    FetchAttachment(ctx context.Context, msgID, addrID string, att AttachmentInfo) ([]byte, error)

    // Write operations (gated by imap.Options.ReadOnly / EXAMINE / NoSyncSeen before reaching Account)
    SetRead(ctx context.Context, msgIDs []string, read bool) error
    LabelMessages(ctx context.Context, labelID string, msgIDs []string) error
    UnlabelMessages(ctx context.Context, labelID string, msgIDs []string) error
    DeleteMessages(ctx context.Context, msgIDs []string) error
    ImportMessage(ctx context.Context, addrID, labelID string, unread bool, raw []byte) (string, error)

    // Event stream
    LatestEventID(ctx context.Context) (string, error)
    EventsSince(ctx context.Context, eventID string) (EventBatch, error)

    // SMTP submission (routed strictly by envelope MailFrom / RcptTo)
    SendMessage(ctx context.Context, req SendRequest) (SendResult, error)
    DegradedErr() error
    Close() error
}
```

---

## 7. Protocol & Client Compatibility

### 7.1 IMAP (`internal/imap`)
- **Capabilities**: `IMAP4rev1`, `IDLE`, `UIDPLUS`, `MOVE`, `UNSELECT`, `NAMESPACE`, `SPECIAL-USE`, `LIST-EXTENDED`, `LIST-STATUS`.
- **Folder & Label Mapping**:
  - System folders: `INBOX` (`0`), `Drafts` (`8`, `\Drafts`), `Sent` (`7`, `\Sent`), `Starred` (`10`, `\Flagged`), `Archive` (`6`, `\Archive`), `Spam` (`4`, `\Junk`), `Trash` (`3`, `\Trash`), `All Mail` (`5`, `\All`).
  - Custom folders (`LabelTypeFolder`) exposed as folders (`/` delimiter); custom labels (`LabelTypeLabel`) exposed under `Labels/<name>`.
- **Read-Only & `EXAMINE` Enforcement**:
  - `--read-only` enforces **process-wide** read-only mode: every `SELECT` returns `ReadOnly: true`, all IMAP mutations (`STORE`, `EXPUNGE`, `COPY`, `MOVE`, `APPEND`, `CREATE`, `DELETE`, `RENAME`) return `NO [READ-ONLY]`, implicit `\Seen` on non-PEEK `BODY[]` fetches is suppressed, `CLOSE` does not expunge, and SMTP is disabled.
  - `EXAMINE` enforces read-only on the **selected mailbox only** (suppressing `STORE`, `EXPUNGE`, `MOVE`, implicit `\Seen`, and `CLOSE` expunge on that mailbox; unrelated mailbox commands such as `APPEND Sent` remain governed by server `--read-only`).
  - `--no-sync-seen`: suppresses `\Seen` writeback even when writable.
- **Safe deletion (writable mode)**: `EXPUNGE` permanently deletes (`DeleteMessages`) only in `Trash` and `Drafts` after draining pending events and re-verifying live Proton labels/draft revision per chunk; unlabels (`UnlabelMessages`) in `Starred` and `Labels/*`; moves to `Trash` in exclusive folders (`INBOX`, `Archive`, `Sent`, `Spam`, custom folders); and rejects destructive/move/append/copy-into operations on virtual `All Mail` (while allowing ordinary non-destructive `CLOSE`).
- **`SEARCH` Semantics**:
  - Metadata criteria (`UID`, `SINCE`, `BEFORE`, `FROM`, `TO`, `SUBJECT`, `SEEN`, `UNSEEN`, `FLAGGED`, `LARGER`, `SMALLER`) run purely in-memory against cached `MessageMeta` (0 API calls).
  - Uncached `BODY`/`TEXT` searches over a folder larger than `--max-body-search` (default `200`) return an explicit IMAP `NO [LIMIT]` error instead of silently returning incomplete results.
- **`APPEND Sent` Deduplication**:
  - Only suppresses an `APPEND` to `Sent` when `SentLog` finds a confirmed Proton `Sent` message matching the exact `SentContentHash` (normalized MIME with `Bcc` stripped).
  - Returns `APPENDUID` **only** when a real mapped UID exists for that Proton message in `Sent` (never fabricates a UID).

### 7.2 SMTP (`internal/smtp`)
- Built on `emersion/go-smtp` (`MaxMessageBytes = 25 MiB`), authenticating via `AccountHub` (`AUTH PLAIN` and `AUTH LOGIN`).
- **Envelope-first routing & MIME parsing (`internal/bridge/sendparse.go`):**
  - Validate envelope `MAIL FROM` against the account's active Proton addresses (preserving local-part case while normalizing domain case) and require consistency with header `From` (reject mismatches and distinct `Reply-To` headers before creating any draft).
  - Route delivery strictly by accepted SMTP envelope `RCPT TO` addresses, **never** by display headers alone. Recipients present in `RCPT TO` but absent from `To`/`Cc` are placed in Proton's `BCCList` and stripped from displayed headers. Reject unrepresentable envelope/header conflicts before draft creation.
  - Walk the MIME entity tree with `emersion/go-message.Read` so `multipart/alternative`, `multipart/related` (inline CID), and attachments are preserved accurately; `multipart/mixed` messages containing multiple independent text bodies are rejected rather than silently dropping a body part.
- **Recipient encryption & sender signing (`internal/proton/send.go`):**
  - Sender signing uses `ExactKeyRingForAddress` (no fallback to another address's keyring).
  - Always check `GetPublicKeys` `err != nil` **first** (`go-proton-api` `keys.go:18` returns `RecipientTypeExternal` on error!). Filter internal recipient keys strictly by `KeyStateActive`, `CanEncrypt`, non-expired, and non-revoked; fail closed on missing/obsolete keys rather than downgrading to cleartext.
  - Internal Proton recipients → `InternalScheme` (E2EE with recipient public key).
  - External recipients → `ClearScheme` + `NoSignature` (noting `go-proton-api` `message_send_types.go:219–226` forbids `ClearScheme` + `DetachedSignature` on `text/html`).
- **Delivery reconciliation & threading:**
  - `In-Reply-To` performs best-effort `ParentID` lookup against existing messages by `ExternalID`.
  - When `SendDraft` fails on a dropped connection or ambiguous non-4xx error, reconcile by `draft.ID` (re-checking after a short delay if still draft): return `250 OK` only on positive Sent evidence (`MessageFlagSent`, `Sent`, or `All Sent`), and return `554` (`ErrDeliveryUncertain`) otherwise so SMTP clients do not blindly retry uncertain deliveries.
  - After confirmed `250 OK`, trigger an asynchronous background event poll to index the `Sent` message without blocking the SMTP response.

---

## 8. Rate Limiting, Retry Safety & Security Model

### 8.1 Shared Cooldown, Token Bucket & Method-Safe Retries
1. **Per-Transport Rate, Cooldown & 401-Refresh Gate (`internal/proton/transport.go`):**
   - Each per-account `SafeTransport` (reused across reconnects by `proton.Backend`) enforces:
     - `golang.org/x/time/rate.Limiter` (default `--rate-limit 2` req/s, `--rate-burst 5`).
     - A **shared per-transport cancellable cooldown gate**: whenever *any* response on that transport returns HTTP `429`, honor explicit `Retry-After` (numeric seconds or HTTP-date, up to `24h`) or escalate consecutive fallback backoffs (`10s → 30s → 60s → 120s → 5m`), pausing sibling requests until expiry or failing fast when exceeding caller deadline.
     - **Concurrent 401 refresh coalescing**: prevents `go-proton-api`'s serialized `authRefresh` waiters from re-rotating a brand-new refresh token that has not yet seen a `401`.
     - **Per-page stale request budget**: bounds pinned `go-proton-api`'s `Stale=1` metadata loop (`30s` deadline + max `6` requests per page).
2. **Idempotent-only retry policy:**
   - Override Resty's default retry conditions so automatic retries on network drops / missing responses apply **only** to safe/idempotent requests (`GET`, `HEAD`, and idempotent flag/label `PUT`s).
   - **Disable blind replay** for `POST` submission (`SendDraft`), `ImportMessage`, `CreateDraft`, and `AuthRefresh` to prevent duplicate email sends or broken single-use token chains.

### 8.2 Interactive Auth & Human Verification (`9001`)
1. `neutron-bridge auth <username>` runs SRP v4 against `/auth/v4/info` + `/auth/v4`.
2. On API `9001` (`APIError.IsHVError()`):
   - Prefer `email`/`sms` 6-digit code if offered.
   - For `captcha`: print `https://verify.proton.me/?methods=captcha&embed=1&token=<token>` and prompt for manual token paste (never automated solving).
3. On 2FA: TOTP 6-digit prompt (clear error if only U2F/FIDO2 is enabled).
4. Fetch salts (`GetSalts`), derive `SaltedKeyPass = salts.SaltForKey(mailboxPass, primaryKeyID)`, immediately verify `proton.Unlock(...)` succeeds, and persist only `SessionRecord` (never raw passwords).

### 8.3 Network & Secret Hygiene
- Default bind is `127.0.0.1` (IMAP `1143`, SMTP `1025`; with `--tls`: also IMAPS `1993`, SMTPS `1465`, plus `STARTTLS` on loopback `1143`/`1025` where plaintext loopback auth remains enabled).
- Non-loopback `--bind` refuses to start without `--tls` and opens **only** implicit-TLS ports. Auto-generated server leaf certificates cover `localhost`, `127.0.0.1`, `::1`, plus any extra IP/DNS SANs supplied via `--tls-hosts` / `NEUTRON_TLS_HOSTS`.
- `--debug` emits only allowlisted Proton HTTP request metadata (`method`, `path`, `status`, `duration`) to stderr and never logs tokens, passwords, headers, or message bodies.
- Graceful shutdown (`SIGINT`/`SIGTERM`): closes listeners, cancels event pollers, flushes dirty `uidmap`, releases OS lock file.
