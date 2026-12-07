# AWM Cloud Kali Linux Execution Runtime

Deploy an isolated, non-root `kalilinux/kali-rolling` container or VM for external security tool execution (`nmap`, `nuclei`, `ffuf`, `gobuster`, `sqlmap`, `nikto`, `whatweb`, `sslscan`, `dig`, `whois`, `hashcat`, `john`, `tshark`, and optional `msfconsole`).

## 1. Build & Run Container with Persistent Workspace Volume

```bash
cd deploy/kali-runtime
docker build -t awm-cloud-kali:latest .
docker volume create awm_kali_workspace
docker run -d --name awm-cloud-kali \
  --restart unless-stopped \
  -p 127.0.0.1:7443:7443 \
  -v awm_kali_workspace:/workspace \
  -e AWM_CLOUD_KALI_TOKEN="$(openssl rand -hex 32)" \
  awm-cloud-kali:latest
```

### Optional Docker Compose

```yaml
services:
  awm-cloud-kali:
    build: .
    restart: unless-stopped
    ports:
      - "127.0.0.1:7443:7443"
    volumes:
      - awm_kali_workspace:/workspace
    environment:
      AWM_KALI_PORT: "7443"
      AWM_WORKSPACE_ROOT: "/workspace"
      AWM_CLOUD_KALI_TOKEN: "${AWM_CLOUD_KALI_TOKEN}"
    healthcheck:
      test: ["CMD", "curl", "-fsS", "http://127.0.0.1:7443/healthz"]
      interval: 30s
      timeout: 5s
      retries: 3
volumes:
  awm_kali_workspace:
```

## 2. TLS Termination & Network Restriction

Bind the agent container to `127.0.0.1:7443` and place behind a TLS reverse proxy (Caddy or Nginx) restricted by firewall/mTLS to the AWM Platform server IP:

```caddyfile
kali-runtime.your-org.internal {
  reverse_proxy 127.0.0.1:7443
}
```

## 3. Configure AWM Server Environment

Set server-side environment variables on the AWM Platform host:

```env
AWM_CLOUD_KALI_URL=https://kali-runtime.your-org.internal
AWM_CLOUD_KALI_TOKEN=<matching-bearer-token>
```

- `GET /healthz`: Unauthenticated container liveness check (`{"ok":true,"service":"awm-cloud-kali"}`).
- `GET /health`: Authenticated host & Kali tool inventory probe (`Authorization: Bearer <AWM_CLOUD_KALI_TOKEN>`).

Without `AWM_CLOUD_KALI_URL` and `AWM_CLOUD_KALI_TOKEN` configured, AWM accurately reports the Cloud Kali runtime as **NOT DEPLOYED**.
