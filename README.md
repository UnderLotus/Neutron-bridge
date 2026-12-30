# Neutron-bridge

English | [繁體中文](README_tw.md)

Single-binary Go IMAP and SMTP bridge for Proton Mail, built on `ProtonMail/go-proton-api`, `emersion/go-imap/v2`, and `emersion/go-smtp`.

> [!WARNING]
> **Unofficial community project — use at your own risk.**
>
> Neutron-bridge has no affiliation with Proton AG. Proton's Terms of Service permit limited personal automation, but this tool calls Proton's v4 web API without official support and **cannot guarantee your account will not be rate-limited, challenged (CAPTCHA/HV), or suspended**. Start with `--read-only`, keep sync traffic conservative, and run from your normal residential network.

> [!NOTE]
> CI verifies protocol, crypto, persistence, and rate-limit logic offline. Manual live testing against a real Proton Mail account has verified SRP login and `9001` CAPTCHA handoff, multi-folder IMAP sync (~5,000 messages), automatic `401` token rotation, and live SMTP send/receive; CI itself does not run live account tests.

## Features

- **IMAP4rev1**: `IDLE`, `UIDPLUS`, `MOVE`, `UNSELECT`, `NAMESPACE`, `SPECIAL-USE`, `LIST-EXTENDED`, `LIST-STATUS`. Persistent per-folder UIDs (`uidmap-<account>.json`), independent monotonic `UIDVALIDITY` high-water marks (`uidvalidity-<account>.json`), raw RFC822 threading headers (`In-Reply-To`, `References`, `Message-ID`), and a bounded LRU body cache (`--body-cache-mb`, default `128 MiB`) with `singleflight` coalescing.
- **SMTP**: Routes by accepted `RCPT TO`, isolates `Bcc`, fails closed on `GetPublicKeys` errors or inactive/obsolete recipient keys, reconciles lost/ambiguous `SendDraft` responses by draft ID, and deduplicates immediate `APPEND Sent` by content hash.
- **Rate limits & retries**: Per-account token bucket (`--rate-limit 2`, `--rate-burst 5`), per-transport cancellable HTTP `429 Retry-After` cooldown (honoring server waits and escalating missing-header backoffs, persisted across reconnects), jittered event polling (`--poll-interval 120s` + up to `15s` jitter, paused when no IMAP client is connected and backing off on errors), coalesced concurrent 401 token refreshes, bounded stale-page retries, and idempotent-only retries (`GET`/`HEAD` and flag/label `PUT`s — never blind `POST` replays).
- **Safety modes**: `--read-only` blocks all IMAP writes, suppresses implicit `\Seen`, and disables SMTP (`EXAMINE` protects only the selected mailbox). `--no-sync-seen` stops `\Seen` writeback. `EXPUNGE` permanently deletes only in `Trash`/`Drafts` (after draining events and re-verifying live labels/revisions), unlabels in `Starred`/`Labels/*`, moves to `Trash` in exclusive folders (`INBOX`, `Archive`, `Sent`, `Spam`, custom folders), and disallows destructive operations on virtual `All Mail`.
- **Disk hygiene**: Stores no raw login/mailbox passwords and no plaintext mail on disk. `sessions.json` seals derived `SaltedKeyPass` and tokens with XChaCha20-Poly1305 under a random bridge password never saved to disk (top-level usernames remain plaintext for `status`). `neutron-bridge.lock` prevents cross-process token races.

## Build

Requires Go `1.26.1+`.

```sh
git clone https://github.com/UnderLotus/Neutron-bridge.git
cd Neutron-bridge
go build -o neutron-bridge ./cmd/neutron-bridge
```

## Quick Start

### 1. Local demo (no Proton account)

```sh
./neutron-bridge demo
```

Connect to IMAP `127.0.0.1:1143` and SMTP `127.0.0.1:1025` (no TLS) with `demo@neutron.local` / `demo`.

### 2. Authenticate

```sh
./neutron-bridge auth <username>
```

Prompts for Proton password (plus TOTP 2FA / mailbox password if enabled), verifies key unlock, saves the encrypted session, and prints a one-time **bridge password**. Use that bridge password in your mail client.

If Proton requires Human Verification (`9001`):
- `email` / `sms`: enter the 6-digit code at the prompt.
- `captcha`: on desktop sessions, `auth` opens a temporary `127.0.0.1` helper page in your browser and captures Proton's `HUMAN_VERIFICATION_SUCCESS` event automatically after you solve the CAPTCHA manually. On remote/headless terminals, pass `auth --no-browser <username>`: it prints the non-embedded `https://verify.proton.me/?methods=captcha&token=...` URL (so Proton redeems the token directly in any browser), then press Enter in the terminal to finish login.

### 3. Live check (optional)

```sh
./neutron-bridge probe <username>
```

Runs `open -> unlock -> list folders/INBOX -> fetch & decrypt newest INBOX message (skipped if empty) -> reopen from disk`.

### 4. Serve

```sh
# Read-only IMAP (recommended starting point for large accounts)
./neutron-bridge serve --read-only

# Full IMAP + SMTP on loopback
./neutron-bridge serve

# With local TLS (STARTTLS on 1143/1025 + implicit TLS on 1993/1465)
./neutron-bridge export-cert ./neutron-bridge.pem
./neutron-bridge serve --tls
```

- On loopback (`127.0.0.1` / `::1`), `--tls` keeps plaintext `1143`/`1025` open (with `STARTTLS` and loopback auth) alongside `1993`/`1465`.
- Non-loopback `--bind` requires `--tls` and opens only `1993`/`1465`.
- Generated self-signed certs cover `localhost`, `127.0.0.1`, and `::1`, plus auto-discovered local LAN/Tailscale IPs and hostname on non-loopback `--bind` (`--tls-auto-hosts`, enabled by default). Add explicit SANs with `--tls-hosts <ip,hostname>` (`NEUTRON_TLS_HOSTS`), or place your own `tls-cert.pem` + `tls-key.pem` (for example from `tailscale cert <host>.<tailnet>.ts.net` for zero-warning trusted TLS).

## Docker & NAS (Non-Interactive)

Uses [Dockerfile](Dockerfile) (`distroless/static-debian12:nonroot`), [.env.example](.env.example), and [compose.yaml](compose.yaml). Configure runtime flags via `NEUTRON_*` env vars — never put Proton passwords in `.env`.

`sessions.json` has no OS keychain dependency and is portable across machines, so NAS container managers (Synology, Portainer, TrueNAS, Dockge) need no interactive TTY:

1. Authenticate on a workstation on the same residential network:
   ```sh
   ./neutron-bridge --config-dir ./nas-data auth <username>
   ./neutron-bridge --config-dir ./nas-data export-cert --tls-hosts 192.168.1.50,nas.local ./nas-cert.pem
   ```
2. Copy `./nas-data/sessions.json` (plus `uidmap-*.json` and `uidvalidity-*.json` if migrating an existing setup so clients keep their local cache without re-downloading) to your NAS `/data` mount.
3. Copy [.env.example](.env.example) to `.env`, set `NEUTRON_TLS_HOSTS` (or drop a `tailscale cert` Let's Encrypt pair as `tls-cert.pem` / `tls-key.pem` into `/data`), and start [compose.yaml](compose.yaml). If your NAS `/data` bind mount is not owned by `65532:65532`, set `user: "<uid>:<gid>"` in `compose.yaml` (or `chown 65532:65532`).
4. Trust `tls-cert.pem` on your client device (unnecessary with `tailscale cert`) and connect to `<NAS-HOST>:1993` (IMAPS).
   - Default `NEUTRON_READ_ONLY=true` serves **IMAPS only** (SMTP stays disabled even though port `1465` is published).
   - Set `NEUTRON_READ_ONLY=false` to enable **SMTPS** (`<NAS-HOST>:1465`) and writable IMAP (required if your client validates SMTP on setup).
   - Container healthcheck uses the built-in `neutron-bridge healthcheck` subcommand against the active IMAP/SMTP listener (no extra HTTP port opened).

Multi-arch images (`linux/amd64`, `linux/arm64`) build and publish automatically to `ghcr.io/underlotus/neutron-bridge:latest` on pushes to `main` and `v*` tags via [.github/workflows/docker.yml](.github/workflows/docker.yml).

## Client Settings (Thunderbird / IMAP Clients)

| Setting | Loopback plaintext | TLS (`--tls`) |
|---|---|---|
| **IMAP** | `127.0.0.1:1143` (None) | `127.0.0.1:1993` (SSL/TLS) or `1143` (STARTTLS) |
| **SMTP** | `127.0.0.1:1025` (None) | `127.0.0.1:1465` (SSL/TLS) or `1025` (STARTTLS) |
| **Auth** | Normal password | Normal password |
| **Username** | Proton username | Proton username |
| **Password** | Bridge password from `auth` | Bridge password from `auth` |

**Large-account pacing:**
- Limit the client sync window (e.g. 30–90 days) to cut body fetches. Note that sync windows do **not** bypass initial metadata pagination, and any folder over `50,000` messages fails `SELECT` rather than serving a partial list.
- Keep concurrent IMAP connections to `1`–`2`.

## Known Limitations

- **2FA**: TOTP only; FIDO2 / hardware keys unsupported.
- **`50,000`-message folder cap**: Larger folders fail `SELECT`.
- **Exclusive folder `COPY`**: Proton folders (`INBOX`, `Archive`, `Trash`, `Sent`, custom folders) are mutually exclusive; `COPY` into them or the same mailbox returns `NO [CANNOT]` (use `MOVE`; `COPY` to `Starred` or `Labels/*` works).
- **SMTP**: Rejects `Reply-To` differing from `From` and `multipart/mixed` with multiple independent text bodies. External recipients send unsigned (`ClearScheme` + `NoSignature`); internal Proton recipients use `InternalScheme` E2EE. `In-Reply-To` resolves `ParentID` best-effort via `ExternalID`.
- **Cold `RFC822.SIZE` & `SEARCH BODY`**: Cold or evicted messages report Proton's metadata size estimate; cached/assembled messages report exact byte length. `SEARCH BODY`/`TEXT` over folders larger than `--max-body-search` (`200`) returns `NO [LIMIT]`.
- **Scope**: IMAP and SMTP only (no CardDAV, CalDAV, or GUI).

## Flags & Environment Variables

CLI flags override `NEUTRON_*` environment variables.

Global flags (before subcommand):
- `--config-dir` (`NEUTRON_CONFIG_DIR`): Config directory (default: OS user config dir)
- `--api-url` (`NEUTRON_API_URL`): Override Proton API base URL
- `--app-version` (`NEUTRON_APP_VERSION`): `X-Pm-Appversion` header (default: `other`)
- `--rate-limit` (`NEUTRON_RATE_LIMIT`): Max requests/sec per account (default: `2`)
- `--rate-burst` (`NEUTRON_RATE_BURST`): Token-bucket burst (default: `5`)
- `--debug` (`NEUTRON_DEBUG`): Log allowlisted operational metadata across Proton HTTP, bridge poller/sync, IMAP, and SMTP to stderr (also accepted after `serve`/`imap`/`smtp`/`demo`; never logs passwords, tokens, subjects, or bodies)

Subcommands: `auth`, `serve`, `imap`, `smtp`, `demo`, `status`, `logout`, `export-cert`, `probe`, `healthcheck`.

Server flags (after `serve`, `imap`, `smtp`, `demo`):
- `--bind` (`NEUTRON_BIND`): Bind IP (default: `127.0.0.1`; non-loopback requires `--tls`)
- `--imap-port` / `--imaps-port` (`NEUTRON_IMAP_PORT` / `NEUTRON_IMAPS_PORT`): `1143` / `1993`
- `--smtp-port` / `--smtps-port` (`NEUTRON_SMTP_PORT` / `NEUTRON_SMTPS_PORT`): `1025` / `1465`
- `--tls` (`NEUTRON_TLS`): Enable `STARTTLS` (loopback) + implicit TLS (`1993`/`1465`)
- `--tls-auto-hosts` (`NEUTRON_TLS_AUTO_HOSTS`): Auto-discover local LAN/Tailscale IPs and hostname as SANs on non-loopback self-signed certs (default: `true`)
- `--tls-hosts` (`NEUTRON_TLS_HOSTS`): Comma-separated extra IP/DNS SANs (also accepted by `export-cert`)
- `--read-only` (`NEUTRON_READ_ONLY`): Process-wide read-only mode (disables SMTP and all IMAP writes)
- `--no-sync-seen` (`NEUTRON_NO_SYNC_SEEN`): Skip `\Seen` writeback
- `--disable-imap` / `--disable-smtp` (`NEUTRON_DISABLE_IMAP` / `NEUTRON_DISABLE_SMTP`): Disable listener
- `--poll-interval` (`NEUTRON_POLL_INTERVAL`): Event poll interval (default: `120s` + up to `15s` jitter)
- `--body-cache-mb` (`NEUTRON_BODY_CACHE_MB`): Per-account LRU body cache in MiB (default: `128`)
- `--max-body-search` (`NEUTRON_MAX_BODY_SEARCH`): Folder size limit for uncached `BODY`/`TEXT` `SEARCH` (default: `200`)

## Docs

- [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md)
- [docs/PLAN.md](docs/PLAN.md)
- [SECURITY.md](SECURITY.md)
- [CHANGELOG.md](CHANGELOG.md)

## Acknowledgments

- [ProtonMail/go-proton-api](https://github.com/ProtonMail/go-proton-api) & [ProtonMail/gopenpgp](https://github.com/ProtonMail/gopenpgp) — Proton API v4, SRP, OpenPGP, and RFC822 libraries.
- [emersion/go-imap](https://github.com/emersion/go-imap) (v2), [emersion/go-smtp](https://github.com/emersion/go-smtp), [emersion/go-message](https://github.com/emersion/go-message) — Go mail protocol stack.
- [emersion/hydroxide](https://codeberg.org/emersion/hydroxide) & [zer0bav/thunderbridge](https://github.com/zer0bav/thunderbridge) — prior open-source Proton bridges.

## License

[MIT](LICENSE)
