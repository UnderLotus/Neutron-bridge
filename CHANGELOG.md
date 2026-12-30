# Changelog

All notable changes to Neutron-bridge are documented in this file.

## [0.1.0] - 2026-12-30

### Added
- Encrypted session store (`XChaCha20-Poly1305` for session values, atomic writes with `0600` on Unix and inherited ACLs on Windows, no raw login/mailbox passwords on disk) with cross-process OS file locking (`Unix flock` / `Windows LockFileEx`).
- Persistent per-account UID store (`uidmap-<account>.json`) with an independent durable `UIDVALIDITY` high-water mark (`uidvalidity-<account>.json`) and offline-deletion reconciliation.
- Proton API v4 adapter built on `ProtonMail/go-proton-api` featuring a per-account client-side token-bucket rate limiter, per-transport cancellable HTTP `429 Retry-After` cooldown gate (capped at 15m), method-safe retries (no blind `POST` replay), interactive `9001` Human Verification, TOTP 2FA, non-reentrant token-rotation persistence, and `probe` live verification command.
- IMAP4rev1 server built on `emersion/go-imap/v2/imapserver` with `IDLE`, `UIDPLUS`, `MOVE`, `UNSELECT`, `NAMESPACE`, `SPECIAL-USE`, `LIST-EXTENDED`, `LIST-STATUS`, per-session `SessionView` sequence translation, event-cursor fenced folder pagination, bounded LRU `BodyCache`, process-wide `--read-only`, `--no-sync-seen`, safe-delete semantics (`Trash` / unlabel / permanent delete), and `demo` in-memory mode.
- SMTP submission server built on `emersion/go-smtp` with envelope-first `MAIL FROM`/`RCPT TO` validation, `Bcc` isolation, MIME entity tree parsing (`multipart/alternative`, `multipart/related`, attachments; rejecting ambiguous multi-body `multipart/mixed`), fail-closed active-key E2EE encryption for Proton recipients, `SendDraft` reconciliation on ambiguous 5xx/dropped responses, and content-hash `Sent` `APPEND` deduplication.
- Self-signed server leaf TLS certificate generation (`--tls`, `--tls-hosts`, `STARTTLS`, `IMAPS`, `SMTPS`, `export-cert`), `NEUTRON_*` environment variable configuration, multi-stage distroless `Dockerfile` + `compose.yaml` + `.env.example` for NAS/Docker deployment, and GitHub Actions CI/GHCR workflows.
