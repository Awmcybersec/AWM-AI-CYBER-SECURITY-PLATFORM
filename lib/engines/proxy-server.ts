import crypto from 'node:crypto';
import { execFile } from 'node:child_process';
import fs from 'node:fs';
import http from 'node:http';
import https from 'node:https';
import net from 'node:net';
import os from 'node:os';
import path from 'node:path';
import tls from 'node:tls';
import { promisify } from 'node:util';
import { getDb } from '@/lib/db';
import { logger } from '@/lib/logger';
import { encodeProxyQueueValue, readProxyQueueField } from './proxy-queue';
import { decryptProviderSecret, encryptProviderSecret } from '@/lib/security/secret-keyring';
import {
  isLocalFixtureUrl,
  isPrivateOrLinkLocalIp,
  normalizeIpLiteral,
  validateResolvedAddressSafety,
  validateUrlSafety,
} from '@/lib/security/scope';
import {
  redactSensitiveHeaders,
  redactSensitiveText,
  redactSensitiveUrl,
} from '@/lib/security/redaction';

const execFileAsync = promisify(execFile);
const MAX_PROXY_BODY_BYTES = 2 * 1024 * 1024;
const BLOCKED_LOOPBACK_CONNECT_PORTS = new Set([21, 22, 23, 25, 110, 143, 445, 1433, 2375, 3306, 5432, 6379, 9200, 11211, 27017]);

export interface StoredRootCa {
  subject: string;
  fingerprintSha256: string;
  certPem: string;
  keyPem: string;
  createdAt: string;
}

export interface ProxyPublicStatus {
  running: boolean;
  host: string;
  port: number | null;
  organizationId: string | null;
  departmentId: string | null;
  interceptEnabled: boolean;
  mitmEnabled: boolean;
  requestsProxied: number;
  connectTunnels: number;
  blockedRequests: number;
  ca: {
    subject: string;
    fingerprintSha256: string;
    createdAt: string;
    hasPrivateKey: boolean;
  };
}

interface ProxyInternalState {
  server: http.Server | null;
  running: boolean;
  host: string;
  port: number | null;
  organizationId: string | null;
  departmentId: string | null;
  interceptEnabled: boolean;
  mitmEnabled: boolean;
  requestsProxied: number;
  connectTunnels: number;
  blockedRequests: number;
  leafCache: Map<string, { keyPem: string; certPem: string }>;
  activeSockets: Set<net.Socket>;
}

declare global {
  var __awmProxyState: ProxyInternalState | undefined;
}

function getProxyState(): ProxyInternalState {
  if (!globalThis.__awmProxyState) {
    globalThis.__awmProxyState = {
      server: null,
      running: false,
      host: '127.0.0.1',
      port: null,
      organizationId: null,
      departmentId: null,
      interceptEnabled: false,
      mitmEnabled: false,
      requestsProxied: 0,
      connectTunnels: 0,
      blockedRequests: 0,
      leafCache: new Map(),
      activeSockets: new Set(),
    };
  }
  return globalThis.__awmProxyState;
}

function computeCertFingerprint(certPem: string): string {
  const b64 = certPem
    .replace(/-----BEGIN CERTIFICATE-----/g, '')
    .replace(/-----END CERTIFICATE-----/g, '')
    .replace(/\s+/g, '');
  const der = Buffer.from(b64, 'base64');
  const digest = crypto.createHash('sha256').update(der).digest('hex').toUpperCase();
  return digest.match(/.{1,2}/g)?.join(':') || digest;
}

async function generateRootCaKeypair(): Promise<StoredRootCa> {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'awm-ca-'));
  const keyPath = path.join(tmpDir, 'ca.key');
  const certPath = path.join(tmpDir, 'ca.crt');
  const subject = '/C=US/ST=Security/O=AWM Cybersecurity/CN=AWM Proxy Root CA';

  try {
    await execFileAsync(
      'openssl',
      [
        'req',
        '-x509',
        '-new',
        '-nodes',
        '-newkey',
        'rsa:2048',
        '-sha256',
        '-days',
        '365',
        '-keyout',
        keyPath,
        '-out',
        certPath,
        '-subj',
        subject,
        '-addext',
        'basicConstraints=critical,CA:TRUE',
        '-addext',
        'keyUsage=critical,keyCertSign,cRLSign',
      ],
      { timeout: 10000 }
    );

    const keyPem = fs.readFileSync(keyPath, 'utf8');
    const certPem = fs.readFileSync(certPath, 'utf8');
    return {
      subject: 'CN=AWM Proxy Root CA, O=AWM Cybersecurity',
      fingerprintSha256: computeCertFingerprint(certPem),
      certPem,
      keyPem,
      createdAt: new Date().toISOString(),
    };
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
}

export async function ensureRootCa(): Promise<StoredRootCa> {
  const existing = getDb()
    .prepare("SELECT value_json FROM platform_settings WHERE key = 'proxy_root_ca'")
    .get() as { value_json: string } | undefined;

  if (existing) {
    const parsed = JSON.parse(existing.value_json) as StoredRootCa & { privateKeyEncrypted?: boolean };
    if (!parsed.certPem || !parsed.keyPem || !parsed.fingerprintSha256) {
      throw new Error('Stored proxy Root CA record is incomplete; regenerate it with Platform Super Admin approval.');
    }
    if (parsed.privateKeyEncrypted) {
      return { ...parsed, keyPem: decryptProviderSecret(parsed.keyPem) };
    }

    persistRootCa(parsed);
    return parsed;
  }

  const created = await generateRootCaKeypair();
  persistRootCa(created);
  return created;
}

function persistRootCa(ca: StoredRootCa): void {
  const encrypted = {
    ...ca,
    keyPem: encryptProviderSecret(ca.keyPem),
    privateKeyEncrypted: true,
  };
  getDb()
    .prepare(
      `INSERT INTO platform_settings (key, value_json, updated_at)
       VALUES ('proxy_root_ca', ?, ?)
       ON CONFLICT(key) DO UPDATE SET value_json = excluded.value_json, updated_at = excluded.updated_at`
    )
    .run(JSON.stringify(encrypted), new Date().toISOString());
}

export async function regenerateRootCa(): Promise<StoredRootCa> {
  const created = await generateRootCaKeypair();
  persistRootCa(created);
  getProxyState().leafCache.clear();
  return created;
}

async function getOrCreateLeafCertificate(hostname: string): Promise<{ keyPem: string; certPem: string }> {
  const cleanHost = hostname.replace(/^\[|\]$/g, '').split(':')[0].trim();
  if (!/^[A-Za-z0-9.\-:]+$/.test(cleanHost) || cleanHost.length > 253) {
    throw new Error('Invalid hostname for leaf certificate signing');
  }

  const state = getProxyState();
  const cached = state.leafCache.get(cleanHost);
  if (cached) return cached;

  const ca = await ensureRootCa();
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'awm-leaf-'));
  const caKeyPath = path.join(tmpDir, 'ca.key');
  const caCertPath = path.join(tmpDir, 'ca.crt');
  const leafKeyPath = path.join(tmpDir, 'leaf.key');
  const leafCsrPath = path.join(tmpDir, 'leaf.csr');
  const leafCertPath = path.join(tmpDir, 'leaf.crt');
  const extPath = path.join(tmpDir, 'ext.cnf');

  try {
    fs.writeFileSync(caKeyPath, ca.keyPem, { mode: 0o600 });
    fs.writeFileSync(caCertPath, ca.certPem);
    const san = net.isIP(cleanHost) ? `IP:${cleanHost}` : `DNS:${cleanHost}`;
    fs.writeFileSync(
      extPath,
      `basicConstraints=CA:FALSE\nkeyUsage=digitalSignature,keyEncipherment\nextendedKeyUsage=serverAuth\nsubjectAltName=${san}\n`
    );

    await execFileAsync(
      'openssl',
      [
        'req',
        '-new',
        '-nodes',
        '-newkey',
        'rsa:2048',
        '-keyout',
        leafKeyPath,
        '-out',
        leafCsrPath,
        '-subj',
        `/CN=${cleanHost}`,
      ],
      { timeout: 10000 }
    );

    await execFileAsync(
      'openssl',
      [
        'x509',
        '-req',
        '-in',
        leafCsrPath,
        '-CA',
        caCertPath,
        '-CAkey',
        caKeyPath,
        '-CAcreateserial',
        '-out',
        leafCertPath,
        '-days',
        '30',
        '-sha256',
        '-extfile',
        extPath,
      ],
      { timeout: 10000 }
    );

    const leaf = {
      keyPem: fs.readFileSync(leafKeyPath, 'utf8'),
      certPem: fs.readFileSync(leafCertPath, 'utf8'),
    };
    if (state.leafCache.size > 200) {
      state.leafCache.clear();
    }
    state.leafCache.set(cleanHost, leaf);
    return leaf;
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
}

function isLoopbackHostname(host: string): boolean {
  const norm = normalizeIpLiteral(host) || host.toLowerCase();
  return norm === '127.0.0.1' || norm === 'localhost' || norm === '::1';
}

async function checkProxyUrlPolicy(rawUrl: string): Promise<{ allowed: boolean; reason?: string; parsed?: URL; allowLocalTlsSelfSigned?: boolean }> {
  const safety = validateUrlSafety(rawUrl);
  if (!safety.valid || !safety.parsed) {
    return { allowed: false, reason: safety.error || 'Unsafe URL blocked by proxy policy' };
  }

  const parsed = safety.parsed;
  const host = parsed.hostname.toLowerCase();
  const isLocalHost = isLoopbackHostname(host);

  if (isLocalHost) {
    const activePort = Number(process.env.PORT || '3000');
    const portNum = Number(parsed.port || (parsed.protocol === 'https:' ? 443 : 80));
    if (BLOCKED_LOOPBACK_CONNECT_PORTS.has(portNum)) {
      return { allowed: false, reason: 'Loopback access to sensitive daemon ports is blocked by proxy SSRF policy.' };
    }
    // Strict fixture path confinement on loopback HTTP/HTTPS requests
    if (!parsed.pathname.startsWith('/api/fixtures')) {
      return {
        allowed: false,
        reason: 'Loopback proxy requests are strictly confined to /api/fixtures/* endpoints.',
      };
    }
    // For HTTP on loopback, also require platform port unless HTTPS fixture on ephemeral port
    if (parsed.protocol === 'http:' && portNum !== 3000 && portNum !== activePort) {
      return {
        allowed: false,
        reason: `Loopback HTTP fixture port ${portNum} does not match active platform port.`,
      };
    }
    return { allowed: true, parsed, allowLocalTlsSelfSigned: true };
  }

  const dnsCheck = await validateResolvedAddressSafety(rawUrl, { allowLocalFixture: false });
  if (!dnsCheck.safe) {
    return { allowed: false, reason: dnsCheck.error || 'Resolved IP address blocked by proxy SSRF policy' };
  }

  return { allowed: true, parsed, allowLocalTlsSelfSigned: false };
}

function normalizeIncomingHeaders(headers: http.IncomingHttpHeaders): Record<string, string> {
  const out: Record<string, string> = {};
  const hopByHop = new Set(['proxy-connection', 'connection', 'keep-alive', 'transfer-encoding', 'upgrade', 'te', 'trailer']);
  for (const [k, v] of Object.entries(headers)) {
    const lower = k.toLowerCase();
    if (hopByHop.has(lower) || v === undefined) continue;
    const rawVal = Array.isArray(v) ? v.join(', ') : String(v);
    out[k] = rawVal.replace(/[\r\n]/g, ' ').slice(0, 4096);
  }
  return out;
}

function readStreamBounded(stream: NodeJS.ReadableStream, maxBytes: number): Promise<Buffer> {
  return new Promise((resolve, reject) => {
    const chunks: Buffer[] = [];
    let total = 0;
    stream.on('data', (chunk: Buffer) => {
      total += chunk.length;
      if (total > maxBytes) {
        reject(new Error('Request body exceeds 2MB proxy limit'));
        return;
      }
      chunks.push(chunk);
    });
    stream.on('end', () => resolve(Buffer.concat(chunks)));
    stream.on('error', reject);
  });
}

function recordProxyHistory(params: {
  organizationId?: string | null;
  departmentId?: string | null;
  method: string;
  url: string;
  host: string;
  path: string;
  statusCode: number;
  contentType: string;
  requestHeaders: Record<string, string>;
  requestBody: string;
  responseHeaders: Record<string, string>;
  responseBody: string;
  durationMs: number;
  sizeBytes: number;
  isIntercepted: boolean;
  interceptAction: string | null;
}) {
  const db = getDb();
  const orgId = params.organizationId || 'org-default-enterprise';
  const engagementId = orgId === 'org-default-enterprise' ? 'engagement-local-lab' : null;
  const storedUrl = redactSensitiveUrl(params.url);
  let storedPath = redactSensitiveText(params.path);
  try {
    const parsedUrl = new URL(storedUrl);
    storedPath = parsedUrl.pathname + parsedUrl.search;
  } catch {
    // CONNECT tunnel paths may be host:port rather than URLs.
  }
  db.prepare(`
    INSERT INTO http_history (
      id, asset_id, scan_id, engagement_id, organization_id, department_id, source, method, url, host, path, status_code,
      content_type, request_headers_json, request_body,
      response_headers_json, response_body, duration_ms, size_bytes,
      is_intercepted, intercept_action, created_at
    ) VALUES (?, NULL, NULL, ?, ?, ?, 'proxy_listener', ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
  `).run(
    crypto.randomUUID(),
    engagementId,
    orgId,
    params.departmentId ?? null,
    params.method,
    storedUrl,
    params.host,
    storedPath,
    params.statusCode,
    params.contentType,
    JSON.stringify(redactSensitiveHeaders(params.requestHeaders)),
    redactSensitiveText(params.requestBody).slice(0, 32768),
    JSON.stringify(redactSensitiveHeaders(params.responseHeaders)),
    redactSensitiveText(params.responseBody).slice(0, 65536),
    params.durationMs,
    params.sizeBytes,
    params.isIntercepted ? 1 : 0,
    params.interceptAction,
    new Date().toISOString()
  );
}

async function waitForProxyQueueResolution(queueId: string, timeoutMs = 25000): Promise<{
  status: 'forwarded' | 'dropped' | 'timeout';
  responseStatus?: number;
  responseHeaders?: Record<string, string>;
  responseBody?: string;
}> {
  const db = getDb();
  const deadline = Date.now() + timeoutMs;

  while (Date.now() < deadline) {
    if (!getProxyState().running) {
      return { status: 'dropped' };
    }
    const row = db
      .prepare('SELECT status, response_status, response_headers_json, response_body FROM proxy_queue WHERE id = ?')
      .get(queueId) as
      | {
          status: string;
          response_status: number | null;
          response_headers_json: string | null;
          response_body: string | null;
        }
      | undefined;

    if (!row) return { status: 'dropped' };
    if (row.status === 'dropped') return { status: 'dropped' };
    if (row.status === 'forwarded') {
      let headers: Record<string, string> = {};
      try {
        const responseHeaders = row.response_headers_json
          ? readProxyQueueField(queueId, 'response_headers_json', row.response_headers_json)
          : '{}';
        headers = JSON.parse(responseHeaders);
      } catch {
        headers = {};
      }
      return {
        status: 'forwarded',
        responseStatus: row.response_status ?? 200,
        responseHeaders: headers,
        responseBody: readProxyQueueField(queueId, 'response_body', row.response_body),
      };
    }

    await new Promise((r) => setTimeout(r, 120));
  }

  db.prepare("UPDATE proxy_queue SET status = 'dropped', resolved_at = ? WHERE id = ? AND status = 'pending'").run(
    new Date().toISOString(),
    queueId
  );
  return { status: 'timeout' };
}

async function forwardUpstream(params: {
  url: URL;
  method: string;
  headers: Record<string, string>;
  body: Buffer;
  allowLocalTlsSelfSigned?: boolean;
}): Promise<{
  statusCode: number;
  responseHeaders: Record<string, string>;
  responseBodyBuf: Buffer;
  durationMs: number;
}> {
  const start = performance.now();
  return new Promise((resolve, reject) => {
    const isHttps = params.url.protocol === 'https:';
    const transport = isHttps ? https : http;
    const reqHeaders: Record<string, string> = { ...params.headers };
    delete reqHeaders['content-length'];
    if (params.body.length > 0) {
      reqHeaders['content-length'] = String(params.body.length);
    }

    const upstreamReq = transport.request(
      params.url,
      {
        method: params.method,
        headers: reqHeaders,
        timeout: 10000,
        ...(isHttps && params.allowLocalTlsSelfSigned ? { rejectUnauthorized: false } : {}),
      },
      async (upstreamRes) => {
        try {
          const buf = await readStreamBounded(upstreamRes, MAX_PROXY_BODY_BYTES);
          const responseHeaders: Record<string, string> = {};
          for (const [k, v] of Object.entries(upstreamRes.headers)) {
            if (v !== undefined && k.toLowerCase() !== 'transfer-encoding') {
              responseHeaders[k] = Array.isArray(v) ? v.join(', ') : String(v);
            }
          }
          resolve({
            statusCode: upstreamRes.statusCode || 502,
            responseHeaders,
            responseBodyBuf: buf,
            durationMs: Math.max(1, Math.round(performance.now() - start)),
          });
        } catch (err) {
          reject(err);
        }
      }
    );

    upstreamReq.on('timeout', () => {
      upstreamReq.destroy(new Error('Upstream proxy timeout'));
    });
    upstreamReq.on('error', reject);
    if (params.body.length > 0 && !['GET', 'HEAD'].includes(params.method)) {
      upstreamReq.write(params.body);
    }
    upstreamReq.end();
  });
}

async function handleProxiedHttpExchange(
  req: http.IncomingMessage,
  res: http.ServerResponse,
  schemeOverride?: 'https'
) {
  const state = getProxyState();
  const rawUrl = req.url || '/';
  let fullUrl: string;

  if (schemeOverride === 'https') {
    const hostHeader = req.headers.host || '';
    fullUrl = rawUrl.startsWith('http') ? rawUrl : `https://${hostHeader}${rawUrl.startsWith('/') ? '' : '/'}${rawUrl}`;
  } else if (rawUrl.startsWith('http://') || rawUrl.startsWith('https://')) {
    fullUrl = rawUrl;
  } else {
    const hostHeader = req.headers.host || '';
    if (!hostHeader) {
      res.writeHead(400, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ error: 'Proxy requires absolute URL or Host header' }));
      return;
    }
    fullUrl = `http://${hostHeader}${rawUrl.startsWith('/') ? '' : '/'}${rawUrl}`;
  }

  const policy = await checkProxyUrlPolicy(fullUrl);
  if (!policy.allowed || !policy.parsed) {
    state.blockedRequests++;
    res.writeHead(403, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify({ error: policy.reason || 'Blocked by AWM proxy policy' }));
    return;
  }

  let bodyBuf: Buffer;
  try {
    bodyBuf = await readStreamBounded(req, MAX_PROXY_BODY_BYTES);
  } catch (err) {
    res.writeHead(413, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify({ error: err instanceof Error ? err.message : 'Payload too large' }));
    return;
  }

  const cleanHeaders = normalizeIncomingHeaders(req.headers);
  const method = (req.method || 'GET').toUpperCase();
  const bodyStr = bodyBuf.toString('utf8');

  if (state.interceptEnabled) {
    const db = getDb();
    const queueId = crypto.randomUUID();
    const orgId = state.organizationId || 'org-default-enterprise';
    const assetId = orgId === 'org-default-enterprise' && isLocalFixtureUrl(fullUrl) ? 'asset-local-fixture' : null;
    db.prepare(`
      INSERT INTO proxy_queue (id, asset_id, organization_id, department_id, method, url, headers_json, body, status, created_at)
      VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'pending', ?)
    `).run(
      queueId,
      assetId,
      orgId,
      state.departmentId ?? null,
      method,
      encodeProxyQueueValue(fullUrl),
      encodeProxyQueueValue(JSON.stringify(cleanHeaders)),
      encodeProxyQueueValue(bodyStr),
      new Date().toISOString()
    );

    const decision = await waitForProxyQueueResolution(queueId);
    if (decision.status !== 'forwarded') {
      state.blockedRequests++;
      res.writeHead(decision.status === 'timeout' ? 504 : 502, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ error: `Proxy request ${decision.status} in intercept queue`, queueId }));
      return;
    }

    state.requestsProxied++;
    const safeOutHeaders: Record<string, string> = {};
    for (const [k, v] of Object.entries(decision.responseHeaders || {})) {
      if (!['transfer-encoding', 'content-length', 'content-encoding'].includes(k.toLowerCase())) {
        safeOutHeaders[k] = v;
      }
    }
    const outBuf = Buffer.from(decision.responseBody || '', 'utf8');
    safeOutHeaders['content-length'] = String(outBuf.byteLength);
    res.writeHead(decision.responseStatus || 200, safeOutHeaders);
    res.end(outBuf);
    return;
  }

  try {
    const upstream = await forwardUpstream({
      url: policy.parsed,
      method,
      headers: cleanHeaders,
      body: bodyBuf,
      allowLocalTlsSelfSigned: policy.allowLocalTlsSelfSigned,
    });
    state.requestsProxied++;
    const respText = upstream.responseBodyBuf.toString('utf8');
    recordProxyHistory({
      organizationId: state.organizationId,
      departmentId: state.departmentId,
      method,
      url: fullUrl,
      host: policy.parsed.host,
      path: policy.parsed.pathname + policy.parsed.search,
      statusCode: upstream.statusCode,
      contentType: upstream.responseHeaders['content-type'] || 'application/octet-stream',
      requestHeaders: cleanHeaders,
      requestBody: bodyStr,
      responseHeaders: upstream.responseHeaders,
      responseBody: respText,
      durationMs: upstream.durationMs,
      sizeBytes: upstream.responseBodyBuf.byteLength,
      isIntercepted: true,
      interceptAction: schemeOverride === 'https' ? 'mitm_forwarded' : 'proxy_forwarded',
    });

    const outHeaders = { ...upstream.responseHeaders };
    delete outHeaders['content-encoding'];
    outHeaders['content-length'] = String(upstream.responseBodyBuf.byteLength);
    res.writeHead(upstream.statusCode, outHeaders);
    res.end(upstream.responseBodyBuf);
  } catch (err) {
    res.writeHead(502, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify({ error: err instanceof Error ? err.message : 'Upstream proxy request failed' }));
  }
}

async function handleConnectTunnel(req: http.IncomingMessage, clientSocket: net.Socket, head: Buffer) {
  const state = getProxyState();
  state.activeSockets.add(clientSocket);
  clientSocket.on('close', () => state.activeSockets.delete(clientSocket));

  const target = req.url || '';
  const lastColon = target.lastIndexOf(':');
  if (lastColon <= 0) {
    clientSocket.end('HTTP/1.1 400 Bad Request\r\n\r\n');
    return;
  }

  const rawHost = target.slice(0, lastColon).replace(/^\[|\]$/g, '').trim();
  const portNum = Number(target.slice(lastColon + 1));
  if (!rawHost || Number.isNaN(portNum) || portNum < 1 || portNum > 65535) {
    clientSocket.end('HTTP/1.1 400 Bad Request\r\n\r\n');
    return;
  }

  const isLocalHost = isLoopbackHostname(rawHost);
  const activePort = Number(process.env.PORT || '3000');

  // Block metadata & disallowed internal hosts
  const metaCheck = validateUrlSafety(`https://${rawHost}:${portNum}/`);
  if (!metaCheck.valid) {
    state.blockedRequests++;
    clientSocket.end('HTTP/1.1 403 Forbidden\r\n\r\nBlocked by AWM proxy policy\r\n');
    return;
  }

  if (isLocalHost) {
    if (BLOCKED_LOOPBACK_CONNECT_PORTS.has(portNum)) {
      state.blockedRequests++;
      clientSocket.end('HTTP/1.1 403 Forbidden\r\n\r\nBlocked loopback port\r\n');
      return;
    }
    if (!state.mitmEnabled && portNum !== 3000 && portNum !== activePort) {
      state.blockedRequests++;
      clientSocket.end('HTTP/1.1 403 Forbidden\r\n\r\nLoopback CONNECT port restricted\r\n');
      return;
    }
  } else {
    const dnsSafety = await validateResolvedAddressSafety(rawHost, { allowLocalFixture: false });
    if (!dnsSafety.safe) {
      state.blockedRequests++;
      clientSocket.end('HTTP/1.1 403 Forbidden\r\n\r\nPrivate/internal CONNECT target blocked\r\n');
      return;
    }
  }

  if (state.mitmEnabled) {
    try {
      const ca = await ensureRootCa();
      const leaf = await getOrCreateLeafCertificate(rawHost);
      clientSocket.write('HTTP/1.1 200 Connection Established\r\n\r\n');
      state.connectTunnels++;

      if (head && head.length > 0) {
        clientSocket.unshift(head);
      }

      const tlsSocket = new tls.TLSSocket(clientSocket, {
        isServer: true,
        key: leaf.keyPem,
        cert: leaf.certPem,
        ca: ca.certPem,
      });

      const mitmHttpServer = http.createServer((innerReq, innerRes) => {
        if (!innerReq.headers.host) {
          innerReq.headers.host = `${rawHost}:${portNum}`;
        }
        handleProxiedHttpExchange(innerReq, innerRes, 'https').catch((err) => {
          if (!innerRes.headersSent) {
            innerRes.writeHead(502);
            innerRes.end(err instanceof Error ? err.message : 'MITM error');
          }
        });
      });

      const cleanupMitm = () => {
        try {
          mitmHttpServer.close();
          tlsSocket.destroy();
        } catch {
          // ignore
        }
      };

      tlsSocket.on('error', cleanupMitm);
      tlsSocket.on('close', () => {
        try {
          mitmHttpServer.close();
        } catch {
          // ignore
        }
      });

      mitmHttpServer.emit('connection', tlsSocket);
      return;
    } catch (err) {
      logger.warn('proxy_mitm_handshake_error', { host: rawHost, error: err instanceof Error ? err.message : 'MITM error' });
      clientSocket.end('HTTP/1.1 502 Bad Gateway\r\n\r\n');
      return;
    }
  }

  // Blind TCP CONNECT tunnel (TLS remains end-to-end encrypted; hostname metadata recorded)
  const upstreamSocket = net.connect(portNum, rawHost, () => {
    state.connectTunnels++;
    clientSocket.write('HTTP/1.1 200 Connection Established\r\n\r\n');
    if (head && head.length > 0) upstreamSocket.write(head);
    upstreamSocket.pipe(clientSocket);
    clientSocket.pipe(upstreamSocket);

    recordProxyHistory({
      organizationId: state.organizationId,
      departmentId: state.departmentId,
      method: 'CONNECT',
      url: `https://${rawHost}:${portNum}`,
      host: `${rawHost}:${portNum}`,
      path: '/[TLS-TUNNEL]',
      statusCode: 200,
      contentType: 'application/tunnel',
      requestHeaders: normalizeIncomingHeaders(req.headers),
      requestBody: '',
      responseHeaders: { 'X-AWM-Tunnel': 'Encrypted-Passthrough' },
      responseBody: 'CONNECT tunnel established (MITM disabled; TLS payload encrypted end-to-end).',
      durationMs: 1,
      sizeBytes: 0,
      isIntercepted: true,
      interceptAction: 'connect_tunnel',
    });
  });

  upstreamSocket.on('error', () => {
    try {
      clientSocket.end('HTTP/1.1 502 Bad Gateway\r\n\r\n');
    } catch {
      // ignore
    }
  });
  clientSocket.on('error', () => {
    try {
      upstreamSocket.destroy();
    } catch {
      // ignore
    }
  });
}

export async function getProxyStatus(): Promise<ProxyPublicStatus> {
  const ca = await ensureRootCa();
  const state = getProxyState();
  return {
    running: state.running,
    host: state.host,
    port: state.port,
    organizationId: state.organizationId,
    departmentId: state.departmentId,
    interceptEnabled: state.interceptEnabled,
    mitmEnabled: state.mitmEnabled,
    requestsProxied: state.requestsProxied,
    connectTunnels: state.connectTunnels,
    blockedRequests: state.blockedRequests,
    ca: {
      subject: ca.subject,
      fingerprintSha256: ca.fingerprintSha256,
      createdAt: ca.createdAt,
      hasPrivateKey: Boolean(ca.keyPem),
    },
  };
}

export async function startProxyListener(options?: {
  port?: number;
  interceptEnabled?: boolean;
  mitmEnabled?: boolean;
  organizationId?: string | null;
  departmentId?: string | null;
}): Promise<ProxyPublicStatus> {
  const state = getProxyState();
  await ensureRootCa();

  if (state.running && state.server) {
    if (typeof options?.interceptEnabled === 'boolean') state.interceptEnabled = options.interceptEnabled;
    if (typeof options?.mitmEnabled === 'boolean') state.mitmEnabled = options.mitmEnabled;
    return getProxyStatus();
  }

  const requestedPort = options?.port ?? 8888;
  if (requestedPort !== 0 && (requestedPort < 1024 || requestedPort > 65535)) {
    throw new Error('Proxy listener port must be between 1024 and 65535 (or 0 for ephemeral).');
  }
  const activePort = Number(process.env.PORT || '3000');
  if (requestedPort === activePort) {
    throw new Error(`Proxy port cannot match main application HTTP port (${activePort}).`);
  }

  const server = http.createServer((req, res) => {
    handleProxiedHttpExchange(req, res).catch((err) => {
      if (!res.headersSent) {
        res.writeHead(502, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ error: err instanceof Error ? err.message : 'Proxy error' }));
      }
    });
  });

  server.on('connect', (req, socket, head) => {
    handleConnectTunnel(req, socket as net.Socket, head).catch(() => {
      try {
        socket.end('HTTP/1.1 502 Bad Gateway\r\n\r\n');
      } catch {
        // ignore
      }
    });
  });

  await new Promise<void>((resolve, reject) => {
    server.once('error', reject);
    server.listen(requestedPort, '127.0.0.1', () => {
      server.removeListener('error', reject);
      resolve();
    });
  });

  const addr = server.address();
  const actualPort = typeof addr === 'object' && addr ? addr.port : requestedPort;
  state.server = server;
  state.running = true;
  state.host = '127.0.0.1';
  state.port = actualPort;
  state.organizationId = options?.organizationId || 'org-default-enterprise';
  state.departmentId = options?.departmentId ?? null;
  if (typeof options?.interceptEnabled === 'boolean') state.interceptEnabled = options.interceptEnabled;
  if (typeof options?.mitmEnabled === 'boolean') state.mitmEnabled = options.mitmEnabled;

  logger.info('proxy_listener_started', {
    host: state.host,
    port: actualPort,
    organizationId: state.organizationId,
    mitmEnabled: state.mitmEnabled,
  });
  return getProxyStatus();
}

export async function stopProxyListener(): Promise<ProxyPublicStatus> {
  const state = getProxyState();
  state.running = false;
  state.organizationId = null;
  state.departmentId = null;

  for (const sock of state.activeSockets) {
    try {
      sock.destroy();
    } catch {
      // ignore
    }
  }
  state.activeSockets.clear();

  if (state.server) {
    const srv = state.server;
    state.server = null;
    state.port = null;
    srv.closeAllConnections?.();
    await new Promise<void>((resolve) => {
      srv.close(() => resolve());
    });
  }

  logger.info('proxy_listener_stopped');
  return getProxyStatus();
}

export async function updateProxyModes(options: {
  interceptEnabled?: boolean;
  mitmEnabled?: boolean;
}): Promise<ProxyPublicStatus> {
  const state = getProxyState();
  if (typeof options.interceptEnabled === 'boolean') {
    state.interceptEnabled = options.interceptEnabled;
  }
  if (typeof options.mitmEnabled === 'boolean') {
    state.mitmEnabled = options.mitmEnabled;
  }
  return getProxyStatus();
}
