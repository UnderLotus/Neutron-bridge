# Security Model & Policy

## Threat Model & Protections

- **No raw Proton passwords on disk:** `sessions.json` seals each account's `(UID, AccessToken, RefreshToken, PrimaryKeyID, SaltedKeyPass)` with `XChaCha20-Poly1305` (fresh 24-byte nonce) under a random 32-byte key (`bridge password`) that is never saved to disk. Top-level username keys in `sessions.json` remain plaintext so `status` can list saved accounts. Files are written atomically (`0600` on Unix; Windows relies on inherited directory ACLs).
- **No plaintext mail persisted on disk:** Decrypted message bodies live only in the bounded in-memory LRU cache (`--body-cache-mb`). `uidmap-<account>.json` and `uidvalidity-<account>.json` store only opaque Proton message/label IDs and integer UIDs.
- **Cross-process session integrity:** An exclusive OS file lock (`neutron-bridge.lock`) prevents concurrent `neutron-bridge` processes from racing on Proton's single-use refresh tokens or interleaving TLS keypair generation. If a rotated refresh token fails to persist, the session marks itself degraded and refuses further operations instead of silently continuing with a stale token.
- **Strict key selection for outbound mail:** Outbound signing requires an exact unlocked keyring match for the sender address (no fallback to another address). Internal Proton recipients are encrypted strictly to active (`KeyStateActive`), non-expired, non-revoked encryption keys; `GetPublicKeys` errors always fail closed and never downgrade to cleartext.
- **Transport & certificate scope:** Default bind is `127.0.0.1`. On loopback, `--tls` still exposes plaintext `1143`/`1025` (with `STARTTLS` and loopback auth) alongside implicit TLS `1993`/`1465`; non-loopback `--bind` refuses to start without `--tls` and disables plaintext ports. Auto-generated self-signed TLS certificates are server leaf certificates (`IsCA: false`, no `KeyUsageCertSign`) covering `localhost`, `127.0.0.1`, and `::1`, plus any extra IP/DNS SANs supplied via `--tls-hosts` / `NEUTRON_TLS_HOSTS`. User-provided custom certificates are never overwritten.
- **Safe debug logs:** `--debug` (`NEUTRON_DEBUG=true`) prints only allowlisted operational metadata (HTTP method/path/status/duration, sync/poll lifecycle, and IMAP/SMTP command summaries) and never logs tokens, passwords, auth headers, email subjects, or message bodies.

## Reporting a Vulnerability

Please report security issues privately via GitHub Security Advisories on the repository rather than opening a public issue.
