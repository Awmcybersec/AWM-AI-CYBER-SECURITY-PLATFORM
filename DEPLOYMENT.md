# AWM AI Cyber Security Platform — Production Deployment Guide

**Product:** AWM AI CYBER SECURITY PLATFORM — *Enterprise Security Testing, Engineering & Intelligence*  
**Origin:** Built by AWM. Engineered by Eng. Abdulkadir Mohamud.

---

## 1. Architecture & System Separation

- **System A (AWM Native Security Tools):** 19 first-party security engines (`web_studio`, `dast`, `network`, `fuzzing`, `sqli`, `templates`, `recon`, `dns_tls`, `api_security`, `auth_access`, `jwt`, `sast`, `sca`, `secrets`, `container`, `cloud_iac`, `mobile`, `websocket`, `oast`) implemented deterministically in TypeScript/Node.js. System A executes all active, passive, static, proxy, and OAST workflows with zero dependency on external AI providers.
- **System B (AWM AI Security Intelligence):** Optional AI analyst assistant (`/api/ai/*`) that consumes real findings from System A. Disabling System B or leaving `GEMINI_API_KEY` unset leaves System A 100% functional.

---

## 2. Production Build & Unified HTTP + WebSocket Startup

The platform compiles with Next.js 15+ (`NODE_ENV=production next build`) using Node.js 22+ built-in `node:sqlite` and a unified custom Node server (`server.ts`) that serves Next.js HTTP routes and the authenticated Kali Desktop VNC WebSocket bridge (`/api/kali/desktop/ws`) over a single ingress port (`3000`).

```bash
# Install dependencies and build production bundle
npm install
npm run build

# Start unified HTTP + WebSocket production server on port 3000
PORT=3000 HOSTNAME=0.0.0.0 AWM_DB_PATH=/var/lib/awm/awm-platform.db npm run start
```

Development mode (`npm run dev`) likewise runs `node server.ts` natively via Node 22 TypeScript execution so `/api/kali/desktop/ws` is active in both development and production.

---

## 3. Environment Variables & Secrets

Configure environment secrets exclusively through server environment variables (never expose secrets under `NEXT_PUBLIC_*`):

| Variable | Required | Purpose |
|---|---|---|
| `PORT` | Recommended (`3000`) | HTTP & WebSocket listen port for `server.ts` |
| `HOSTNAME` | Recommended (`0.0.0.0`) | Bind interface for the server |
| `AWM_DB_PATH` | Recommended | Persistent SQLite database path (defaults to `./data/awm-platform.db`) |
| `AWM_PROJECT_ROOT` | Optional | Explicit project root override for `./data` and scripts |
| `AWM_ADMIN_PASSCODE` | Optional | Optional server-side admin bootstrap/override passcode |
| `GEMINI_API_KEY` | Optional (System B only) | Server-side Gemini API key; System A operates fully without it |
| `APP_URL` | Optional | External canonical base URL for OAST callbacks & WS Origin verification |
| `AWM_SECRET_KEY` | Required for Telecom/Credential Encryption | Server-side master secret (`>=32` chars, 64-char hex, or 32-byte base64) for AES-256-GCM encryption of provider credentials (`POST /api/telecom` returns `503` if missing) |
| `AWM_SECRET_KEY_VERSION` | Optional (default `1`) | Active encryption key version integer used on newly stored and rotated secrets |
| `AWM_SECRET_KEY_V<N>` | Optional (rotation) | Previous or target versioned key material retained during zero-downtime secret rotation |
| `AWM_MAIL_WEBHOOK_URL` | Optional | Outbound email delivery webhook for verification tokens and approval notifications |
| `AWM_CLOUD_KALI_URL` / `AWM_CLOUD_KALI_TOKEN` | Optional | Dedicated remote Cloud Kali worker endpoint and bearer token |

First-run initialization without `AWM_ADMIN_PASSCODE`: Navigate to the setup/login page and claim the initial Platform Super Admin account once (`/api/auth/setup` locks automatically after the first admin exists).

### Telecom Credential Secret Key Provisioning & Rotation

1. Configure a strong server-side key (`openssl rand -hex 32`) in `AWM_SECRET_KEY` and set `AWM_SECRET_KEY_VERSION=1`.
2. To rotate to a new key version `2`:
   - Set `AWM_SECRET_KEY_V1=<old_key>`, `AWM_SECRET_KEY=<new_key>`, and `AWM_SECRET_KEY_VERSION=2`.
   - Restart the application server so the updated environment variables take effect.
   - Invoke `POST /api/telecom` with `{"action": "rotate_secrets"}` using an authenticated administrator token (`manage_credentials`).
   - Confirm `rotatedCount` and `failedIds: []` before retiring `AWM_SECRET_KEY_V1`.

---

## 4. Persistent SQLite Storage, Backup, Migration v10 Upgrade & Rollback

- **WAL & Concurrency:** SQLite opens with `PRAGMA journal_mode = WAL`, `PRAGMA busy_timeout = 5000`, `PRAGMA synchronous = NORMAL`, and `PRAGMA foreign_keys = ON`.
- **Restart Recovery:** On startup, any `scan_jobs` rows left in `'running'` or `'queued'` and stale `desktop_sessions` rows from an unexpected process crash are reconciled cleanly.
- **Atomic Live Backup (`admin` role):**
  ```bash
  curl -H "Authorization: Bearer <ADMIN_TOKEN>" \
    -o awm-backup-pre-upgrade.db \
    http://127.0.0.1:3000/api/admin/backup
  ```
  Or directly via SQLite on the host before upgrading:
  ```bash
  sqlite3 /var/lib/awm/awm-platform.db "VACUUM INTO '/var/lib/awm/awm-backup-pre-upgrade.db';"
  ```
- **Schema Migration v10 (Multi-Tenant Isolation & IAM Hardening):**
  - Automatically adds `organization_id`, `department_id`, `tenant_memberships`, `department_memberships`, `registration_applications`, `organization_verifications`, `email_verification_tokens`, `invitations`, `session_revocations`, `token_version`, and `key_version`.
  - **Legacy Data Quarantine (`org-legacy-unassigned`):** Pre-v10 operational records (`assets`, `scan_jobs`, `findings`, `evidence`, `engagements`, `audit_logs`, `terminal_sessions`, `terminal_executions`, `desktop_sessions`, `soc_*`) that lack an explicit tenant are isolated under `'org-legacy-unassigned'` (and quarantined away from newly registered organizations) so legacy records are **preserved intact** without cross-tenant leakage. Platform Super Admins can inspect or reassign `'org-legacy-unassigned'` records explicitly, or roll back by stopping `server.ts` and restoring `awm-backup-pre-upgrade.db`.
- **Clean Project ZIP Archive Export (`admin` role):**
  ```bash
  curl -H "Authorization: Bearer <ADMIN_TOKEN>" \
    -o awm-platform.zip \
    http://127.0.0.1:3000/api/admin/export-zip
  ```
  Excludes build caches (`node_modules`, `.next`, `.git`), secrets (`.env*`), live database locks, and browser profile caches.
- **Database Integrity & Tamper-Evident Audit Verification:**
  ```bash
  curl -X POST -H "Authorization: Bearer <ADMIN_TOKEN>" \
    -H "Content-Type: application/json" \
    -d '{"action":"verify"}' \
    http://127.0.0.1:3000/api/admin/backup
  ```

---

## 5. Health & Readiness Endpoints

- **Unauthenticated Liveness (`GET /api/health`):** Returns `{ ok: true, status: "healthy", service: "awm-cyber-platform", timestamp }` without disclosing schema, database paths, or uptime telemetry.
- **Authenticated Readiness (`GET /api/health` with `admin` or `lead_analyst` Bearer token):** Also reports `dbIntegrity`, `schemaVersion`, `auditChainValid`, `secretKeyConfigured`, `secretKeyVersion`, `mailWebhookConfigured`, `registeredEngines`, `activeScanWorkers`, `activeScansInDb`, `maxConcurrentScans`, tenant-scoped `runtimes`, and `uptimeSeconds`.

---

## 6. Supported Deployment Models

| Mode | Configuration | Behavior |
|---|---|---|
| `on_premises` / `restricted_network` | Leave `GEMINI_API_KEY` and external URLs unset; mount local `./data` + optional `/opt/awm-kali/rootfs` | 100% deterministic offline operation for all native security engines, SOC, OSINT, and AI Intelligence Orchestrator |
| `private_cloud` | Persistent volume for `AWM_DB_PATH`, HTTPS reverse proxy + `APP_URL`, `AWM_SECRET_KEY` configured | Multi-tenant enterprise/government SaaS or single-agency VPC hosting |
| `hybrid` | Core Next.js control plane + remote `AWM_CLOUD_KALI_URL` / `AWM_CLOUD_KALI_TOKEN` or paired local agents | Offloads Kali tooling or distributed local agents back to central tenant-isolated DB |

---

## 7. Web Security Studio Proxy Deployment Boundary

- **Local / VM / Single-Host Standalone Deployment:** Starting the Web Studio Proxy Listener binds a real TCP HTTP/`CONNECT` proxy server on `127.0.0.1:<port>` (default `8888`) with optional Intercept Hold (`proxy_queue`), X.509 Root CA download (`/api/engines/web/proxy?download=ca`), and dynamic leaf TLS MITM.
- **Single-Port Reverse-Proxy Environments:** Managed cloud ingress routes only port `3000`. Use the **Server-Mediated Intercept Queue**, **Repeater**, **Intruder**, **Site Map**, and **Web Vulnerability Scanner** directly in the UI.

---

## 8. AWM Managed Kali Linux Runtime & Full XFCE4 Browser Desktop

- **Runtime Location (`/opt/awm-kali/rootfs`):** Executes an official `kalilinux/kali-rolling` userland inside a Linux `chroot` as unprivileged `awmkali` (`uid=10001`, `gid=10001`).
- **Full Persistent Desktop (`Xtigervnc :1` + `XFCE4`):**
  - `Xtigervnc` binds strictly to loopback `127.0.0.1:5901` with per-session encrypted `tigervncpasswd` (`VncAuth`) stored `0600` on the server and never sent to the browser.
  - Browser clients (`lead_analyst` or `admin`) authenticate via single-use 60s SHA-256 SQLite WebSocket tickets (`POST /api/kali/desktop` `{ "action": "ws_ticket" }`) and `Origin`-verified WebSocket upgrade at `/api/kali/desktop/ws`, bridged by `server.ts` to `@novnc/novnc` in `KaliDesktopStudio`.
  - Disconnecting or refreshing the browser keeps `Xtigervnc` and XFCE4 alive until explicitly stopped.
- **Persistent Kali Storage & Tool Manifest:**
  - `/workspace` bind-mounts to `./data/workspaces`
  - `/home/awmkali` bind-mounts to `./data/kali-home` (and tenant-isolated subdirectories `./data/kali-home/tenants/<org>` for non-default tenants)
  - Admin-installed APT tools persist in `./data/kali-packages.json` and are re-installed automatically if `scripts/bootstrap-kali.sh` rebuilds an ephemeral rootfs overlay.
- **Dynamic Resource Telemetry & Policies:** `lib/runtime/resources.ts` inspects live host and Linux cgroup v1/v2 memory, CPU quota, PIDs, and disk capacity without artificial hardcoded caps; Admins can configure optional soft limits in `runtime_resource_policies` via Hybrid Runtimes.
- **Memory Ceiling Note:** Inside memory-constrained 4 GB containers running `server.ts`, set `NODE_OPTIONS="--max-old-space-size=1200"` when running `npm run build`.


