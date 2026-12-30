# Neutron-bridge

[English](README.md) | 繁體中文

單一執行檔的 Go 語言 Proton Mail IMAP / SMTP 橋接器，基於 `ProtonMail/go-proton-api`、`emersion/go-imap/v2` 與 `emersion/go-smtp`。

> [!WARNING]
> **非官方社群專案 — 使用風險自負**
>
> 本專案與 Proton AG 無任何關聯。雖然 Proton 服務條款允許有限度的個人合理自動化，但本工具直接呼叫 Proton v4 Web API 且不受官方支援，**無法保證帳號不會觸發限速、人工驗證（CAPTCHA / HV）或遭停權／封鎖**。建議先用 `--read-only` 試跑、控制同步流量，並於日常家用網路執行。

> [!NOTE]
> CI 覆蓋離線協定、加解密、持久化與限速測試。真實 Proton Mail 帳號已完成手動實測，驗證過 SRP 登入與 `9001` CAPTCHA 流程、多資料夾 IMAP 同步（約 5,000 封）、`401` token 自動輪換與實際 SMTP 收發信；CI 本身不跑真實帳號測試。

## 功能重點

- **IMAP4rev1**：支援 `IDLE`、`UIDPLUS`、`MOVE`、`UNSELECT`、`NAMESPACE`、`SPECIAL-USE`、`LIST-EXTENDED`、`LIST-STATUS`。持久化 per-folder UID（`uidmap-<account>.json`）、獨立遞增 `UIDVALIDITY` 高水位（`uidvalidity-<account>.json`）、保留原始 `In-Reply-To`/`References`/`Message-ID` 討論串標頭，並以有上限的記憶體 LRU 快取（`--body-cache-mb`，預設 `128 MiB`）搭配 `singleflight` 合併重複下載。
- **SMTP**：嚴格依 `RCPT TO` 路由、隔離 `Bcc`、`GetPublicKeys` 錯誤或收件人金鑰非活躍時 fail-closed、`SendDraft` 斷線／模糊 5xx 時以 draft ID 對帳，並以內容雜湊對即時 `APPEND Sent` 去重。
- **限速與重試**：每帳號獨立 token-bucket（`--rate-limit 2`、`--rate-burst 5`）、單一 transport 共用可取消 HTTP `429 Retry-After` 冷卻（跨重連保留、遵守伺服器等待時間並對缺標頭連續 429 遞增退避）、帶隨機抖動的事件輪詢（`--poll-interval 120s` + 最多 `15s`，無 IMAP 連線時自動暫停且遇錯指數退避）、併發 401 token 輪換合併、metadata `Stale` 重試上限，以及僅重試冪等請求（`GET`/`HEAD` 與標記／標籤 `PUT`，不盲目重送 `POST`）。
- **安全模式**：`--read-only` 封鎖所有 IMAP 寫入、抑制隱性 `\Seen` 並停用 SMTP（`EXAMINE` 僅保護當下選取的信箱）。`--no-sync-seen` 停止寫回 `\Seen`。`EXPUNGE` 僅於 `Trash`/`Drafts` 永久刪除（且先對齊事件並重驗最新標籤與草稿版本）、於 `Starred`/`Labels/*` 移除標籤、於專屬資料夾（`INBOX`/`Archive`/`Sent`/`Spam`/自訂資料夾）移至 `Trash`，虛擬視圖 `All Mail` 禁止破壞性刪除／移動。
- **磁碟安全**：磁碟不存原始登入／信箱密碼，也不落地明文郵件。`sessions.json` 以隨機 bridge password（不存磁碟）透過 XChaCha20-Poly1305 加密 `SaltedKeyPass` 與 token（頂層帳號名稱鍵為明文供 `status` 列舉）；`neutron-bridge.lock` 防止跨程序搶用單次 refresh token。

## 建置

需要 Go `1.26.1+`。

```sh
git clone https://github.com/UnderLotus/Neutron-bridge.git
cd Neutron-bridge
go build -o neutron-bridge ./cmd/neutron-bridge
```

## 快速開始

### 1. 本機試玩（免 Proton 帳號）

```sh
./neutron-bridge demo
```

以 `demo@neutron.local` / `demo` 連線至 IMAP `127.0.0.1:1143`、SMTP `127.0.0.1:1025`（無 TLS）。

### 2. 登入帳號

```sh
./neutron-bridge auth <username>
```

輸入 Proton 密碼（若有啟用則接續輸入 TOTP 2FA / 信箱密碼），驗證金鑰解鎖後寫入加密 session，並印出一次性的 **bridge password**（供郵件客戶端使用）。

若觸發人工驗證（`9001`）：
- `email` / `sms`：直接輸入 6 位數驗證碼。
- `captcha`：桌面環境下 `auth` 會啟動一次性 `127.0.0.1` 本地頁面並自動開啟瀏覽器，手動完成驗證後自動接收 Proton 的 `HUMAN_VERIFICATION_SUCCESS` 事件。若在遠端終端機或 headless 環境，請加上 `auth --no-browser <username>`：程式會印出非嵌入版的 `https://verify.proton.me/?methods=captcha&token=...` 網址（任意裝置瀏覽器解完驗證後，Proton 會直接把該 token 標記為已通過），再回終端機按 **Enter** 即可完成登入，無需手動複製 DevTools token。

### 3. 實測驗證（選用）

```sh
./neutron-bridge probe <username>
```

依序檢查：`開啟 session -> 解鎖金鑰 -> 列舉資料夾與 INBOX -> 解密最新 1 封 INBOX 郵件（空信箱則跳過）-> 從磁碟重開`。

### 4. 啟動服務

```sh
# 唯讀 IMAP（建議大型老帳號初次使用）
./neutron-bridge serve --read-only

# 本機 loopback 完整 IMAP + SMTP
./neutron-bridge serve

# 啟用本機 TLS（1143/1025 STARTTLS + 1993/1465 隱式 TLS）
./neutron-bridge export-cert ./neutron-bridge.pem
./neutron-bridge serve --tls
```

- Loopback（`127.0.0.1` / `::1`）啟用 `--tls` 時，仍會開啟明文 `1143`/`1025`（含 `STARTTLS` 與本機登入）以及 `1993`/`1465`。
- 非 loopback `--bind` 必須啟用 `--tls`，且僅開啟 `1993`/`1465`。
- 自動產生的自簽憑證涵蓋 `localhost`、`127.0.0.1`、`::1`，於非 loopback `--bind` 時並預設自動偵測本機內網／Tailscale IP 與主機名作為 SAN（`--tls-auto-hosts`）。如需手動指定 SAN 可加 `--tls-hosts <ip,hostname>`（`NEUTRON_TLS_HOSTS`），或直接放入自備 `tls-cert.pem` 與 `tls-key.pem`（例如用 `tailscale cert <host>.<tailnet>.ts.net` 取得正式 Let's Encrypt 憑證，免手動信任）。

## Docker 與 NAS 部署（無需容器互動終端機）

使用 [Dockerfile](Dockerfile)（`distroless/static-debian12:nonroot`）、[.env.example](.env.example) 與 [compose.yaml](compose.yaml)。執行參數全由 `NEUTRON_*` 環境變數控制，請勿把 Proton 密碼寫進 `.env`。

`sessions.json` 不依賴系統 Keychain、可跨機搬移，Synology / Portainer / TrueNAS / Dockge 等管理介面無需互動 TTY：

1. 在同一個家用網路的電腦登入一次：
   ```sh
   ./neutron-bridge --config-dir ./nas-data auth <username>
   ./neutron-bridge --config-dir ./nas-data export-cert --tls-hosts 192.168.1.50,nas.local ./nas-cert.pem
   ```
2. 把 `./nas-data/sessions.json`（若要無縫沿用既有客戶端快取免重抓，請連同 `uidmap-*.json` 與 `uidvalidity-*.json` 一起複製）放進 NAS 掛載的 `/data` 資料夾。
3. 複製 [.env.example](.env.example) 為 `.env`，依需求設定 `NEUTRON_TLS_HOSTS`（或直接在 NAS 用 `tailscale cert` 產生正式 `tls-cert.pem` / `tls-key.pem` 放入 `/data`）後啟動 [compose.yaml](compose.yaml)。若 NAS 掛載目錄擁有者不是 `65532:65532`，請在 `compose.yaml` 設定 `user: "<uid>:<gid>"`（或 `chown 65532:65532`）。
4. 在客戶端裝置信任 `tls-cert.pem`（使用 `tailscale cert` 則免此步），連線 `<NAS主機>:1993`（IMAPS）。
   - 預設 `NEUTRON_READ_ONLY=true` 僅啟動 **IMAPS 唯讀模式**（即使 `compose.yaml` 開放 `1465` 埠，SMTP 仍停用）。
   - 改設 `NEUTRON_READ_ONLY=false` 可啟用 **SMTPS**（`<NAS主機>:1465`）與 IMAP 寫入（部分郵件客戶端新增帳號時會驗證 SMTP，需設為 `false`）。
   - 容器健康檢查使用內建 `neutron-bridge healthcheck` 子命令直接探測作用中的 IMAP/SMTP 監聽埠，無需額外開放 HTTP 埠。

推送至 `main` 或打 `v*` tag 時，[.github/workflows/docker.yml](.github/workflows/docker.yml) 會自動建置 multi-arch image（`linux/amd64`、`linux/arm64`）並推至 `ghcr.io/underlotus/neutron-bridge:latest`。

## 郵件客戶端設定（Thunderbird / 一般 IMAP 客戶端）

| 項目 | 本機明文（loopback） | TLS（`--tls`） |
|---|---|---|
| **IMAP** | `127.0.0.1:1143`（無） | `127.0.0.1:1993`（SSL/TLS）或 `1143`（STARTTLS） |
| **SMTP** | `127.0.0.1:1025`（無） | `127.0.0.1:1465`（SSL/TLS）或 `1025`（STARTTLS） |
| **驗證** | 一般密碼 | 一般密碼 |
| **帳號** | Proton 帳號 | Proton 帳號 |
| **密碼** | `auth` 產生的 bridge password | `auth` 產生的 bridge password |

**大型帳號流量建議：**
- 客戶端先設定較小同步視窗（如 30–90 天）以減少內文下載。注意：同步視窗**不會**跳過初次資料夾 metadata 分頁，且單一資料夾超過 `50,000` 封信會讓 `SELECT` 失敗而非回傳殘缺列表。
- IMAP 併發連線維持在 `1`–`2` 條。

## 已知限制

- **2FA**：僅支援 TOTP，不支援 FIDO2 / 硬體金鑰。
- **單一資料夾 `50,000` 封上限**：超過上限會拒絕 `SELECT`。
- **專屬資料夾 `COPY`**：`INBOX`、`Archive`、`Trash`、`Sent` 與自訂資料夾彼此互斥，對其或同信箱 `COPY` 會回傳 `NO [CANNOT]`（改用 `MOVE`；`COPY` 至 `Starred` 或 `Labels/*` 正常）。
- **SMTP**：拒絕與 `From` 不同的 `Reply-To`，以及含多個獨立文字內文的 `multipart/mixed`。外部收件人不簽章（`ClearScheme` + `NoSignature`），Proton 內部收件人採 `InternalScheme` 端對端加密；`In-Reply-To` 依 `ExternalID` 盡力對映 `ParentID`。
- **冷資料 `RFC822.SIZE` 與 `SEARCH BODY`**：未快取或已逐出郵件回報 Proton metadata 估計值，快取／組裝後回報精確位元組長度。資料夾封數大於 `--max-body-search`（`200`）時，`SEARCH BODY`/`TEXT` 回傳 `NO [LIMIT]`。
- **功能範圍**：僅含 IMAP / SMTP（無 CardDAV、CalDAV、GUI）。

## 參數與環境變數

CLI flag 優先於 `NEUTRON_*` 環境變數。

全域參數（子命令前）：
- `--config-dir`（`NEUTRON_CONFIG_DIR`）：設定目錄（預設為 OS 使用者設定目錄）
- `--api-url`（`NEUTRON_API_URL`）：覆寫 Proton API 基底網址
- `--app-version`（`NEUTRON_APP_VERSION`）：`X-Pm-Appversion` 標頭（預設 `other`）
- `--rate-limit`（`NEUTRON_RATE_LIMIT`）：每帳號每秒最大請求數（預設 `2`）
- `--rate-burst`（`NEUTRON_RATE_BURST`）：token-bucket 突發容量（預設 `5`）
- `--debug`（`NEUTRON_DEBUG`）：於 stderr 輸出白名單操作紀錄（Proton HTTP、bridge 輪詢／同步、IMAP 與 SMTP 狀態，亦可接在 `serve`/`imap`/`smtp`/`demo` 後方；絕不記錄密碼、token、主旨或信件內文）

子命令：`auth`、`serve`、`imap`、`smtp`、`demo`、`status`、`logout`、`export-cert`、`probe`、`healthcheck`。

伺服器參數（`serve`/`imap`/`smtp`/`demo` 後）：
- `--bind`（`NEUTRON_BIND`）：綁定 IP（預設 `127.0.0.1`；非 loopback 需 `--tls`）
- `--imap-port` / `--imaps-port`（`NEUTRON_IMAP_PORT` / `NEUTRON_IMAPS_PORT`）：`1143` / `1993`
- `--smtp-port` / `--smtps-port`（`NEUTRON_SMTP_PORT` / `NEUTRON_SMTPS_PORT`）：`1025` / `1465`
- `--tls`（`NEUTRON_TLS`）：啟用 loopback `STARTTLS` + 隱式 TLS（`1993`/`1465`）
- `--tls-auto-hosts`（`NEUTRON_TLS_AUTO_HOSTS`）：非 loopback 自簽憑證自動偵測內網／Tailscale IP 與主機名作為 SAN（預設 `true`）
- `--tls-hosts`（`NEUTRON_TLS_HOSTS`）：逗號分隔的額外 IP/DNS SAN（`export-cert` 亦支援）
- `--read-only`（`NEUTRON_READ_ONLY`）：全域唯讀（停用 SMTP 與所有 IMAP 寫入）
- `--no-sync-seen`（`NEUTRON_NO_SYNC_SEEN`）：不寫回 `\Seen`
- `--disable-imap` / `--disable-smtp`（`NEUTRON_DISABLE_IMAP` / `NEUTRON_DISABLE_SMTP`）：停用監聽器
- `--poll-interval`（`NEUTRON_POLL_INTERVAL`）：事件輪詢間隔（預設 `120s` + 最多 `15s` jitter）
- `--body-cache-mb`（`NEUTRON_BODY_CACHE_MB`）：每帳號 LRU 內文快取 MiB（預設 `128`）
- `--max-body-search`（`NEUTRON_MAX_BODY_SEARCH`）：未快取 `BODY`/`TEXT` `SEARCH` 的資料夾封數上限（預設 `200`）

## 文件

- [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md)
- [docs/PLAN.md](docs/PLAN.md)
- [SECURITY.md](SECURITY.md)
- [CHANGELOG.md](CHANGELOG.md)

## 致謝

- [ProtonMail/go-proton-api](https://github.com/ProtonMail/go-proton-api) 與 [ProtonMail/gopenpgp](https://github.com/ProtonMail/gopenpgp) — Proton API v4、SRP、OpenPGP 與 RFC822 函式庫。
- [emersion/go-imap](https://github.com/emersion/go-imap) (v2)、[emersion/go-smtp](https://github.com/emersion/go-smtp)、[emersion/go-message](https://github.com/emersion/go-message) — Go 郵件協定套件。
- [emersion/hydroxide](https://codeberg.org/emersion/hydroxide) 與 [zer0bav/thunderbridge](https://github.com/zer0bav/thunderbridge) — 先驅開源 Proton bridge 專案。

## 授權

[MIT](LICENSE)
