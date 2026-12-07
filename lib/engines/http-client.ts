import crypto from 'node:crypto';
import { getDb } from '@/lib/db';
import {
  isLocalFixtureUrl,
  validateResolvedAddressSafety,
  validateUrlSafety,
} from '@/lib/security/scope';
import {
  redactSensitiveHeaders,
  redactSensitiveText,
  redactSensitiveUrl,
} from '@/lib/security/redaction';

const MAX_RESPONSE_BYTES = 2 * 1024 * 1024; // 2 MB stream buffer cap

export interface ExecutedHttpExchange {
  historyId: string;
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
  truncated?: boolean;
}

function sanitizeHeaders(input?: Record<string, string>): Record<string, string> {
  const out: Record<string, string> = {};
  if (!input) return out;
  for (const [k, v] of Object.entries(input)) {
    const cleanKey = String(k).replace(/[\r\n:]/g, '').trim();
    if (!cleanKey) continue;
    const cleanVal = String(v).replace(/[\r\n]/g, ' ').slice(0, 4096);
    out[cleanKey] = cleanVal;
  }
  return out;
}

async function readBoundedResponse(
  res: Response,
  maxBytes: number
): Promise<{ buffer: Buffer; totalBytes: number; truncated: boolean }> {
  if (!res.body) {
    const ab = await res.arrayBuffer();
    const buf = Buffer.from(ab);
    if (buf.byteLength > maxBytes) {
      return { buffer: buf.subarray(0, maxBytes), totalBytes: buf.byteLength, truncated: true };
    }
    return { buffer: buf, totalBytes: buf.byteLength, truncated: false };
  }

  const reader = res.body.getReader();
  const chunks: Buffer[] = [];
  let collected = 0;
  let totalBytes = 0;
  let truncated = false;

  try {
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      if (!value) continue;

      totalBytes += value.byteLength;
      if (collected < maxBytes) {
        const remaining = maxBytes - collected;
        const slice = value.byteLength > remaining ? value.subarray(0, remaining) : value;
        chunks.push(Buffer.from(slice));
        collected += slice.byteLength;
      }
      if (totalBytes > maxBytes) {
        truncated = true;
        await reader.cancel('AWM response size cap reached').catch(() => {});
        break;
      }
    }
  } finally {
    reader.releaseLock();
  }

  return {
    buffer: Buffer.concat(chunks),
    totalBytes,
    truncated,
  };
}

export async function executeAndRecordHttp(params: {
  url: string;
  method?: string;
  headers?: Record<string, string>;
  body?: string;
  assetId?: string | null;
  scanId?: string | null;
  engagementId?: string | null;
  organizationId?: string | null;
  departmentId?: string | null;
  source?: string | null;
  timeoutMs?: number;
  signal?: AbortSignal;
  isIntercepted?: boolean;
  interceptAction?: string | null;
  recordHistory?: boolean;
  allowLocalFixture?: boolean;
}): Promise<ExecutedHttpExchange> {
  const safety = validateUrlSafety(params.url);
  if (!safety.valid || !safety.parsed) {
    throw new Error(safety.error || 'Unsafe target URL');
  }

  const dnsSafety = await validateResolvedAddressSafety(params.url, {
    allowLocalFixture: Boolean(params.allowLocalFixture || isLocalFixtureUrl(params.url)),
  });
  if (!dnsSafety.safe) {
    throw new Error(dnsSafety.error || 'DNS safety check blocked target URL');
  }

  const method = (params.method || 'GET').toUpperCase();
  const reqHeaders: Record<string, string> = {
    'User-Agent': 'AWM-Security-Engine/1.0',
    ...sanitizeHeaders(params.headers),
  };

  const controller = new AbortController();
  const timeout = setTimeout(() => controller.abort('HTTP request timeout'), params.timeoutMs ?? 8000);
  const onParentAbort = () => controller.abort(params.signal?.reason || 'Aborted');
  if (params.signal) {
    if (params.signal.aborted) {
      clearTimeout(timeout);
      throw new Error('Scan cancelled');
    }
    params.signal.addEventListener('abort', onParentAbort, { once: true });
  }

  const start = performance.now();
  try {
    const fetchOpts: RequestInit = {
      method,
      headers: reqHeaders,
      redirect: 'manual',
      signal: controller.signal,
    };

    if (!['GET', 'HEAD'].includes(method) && params.body !== undefined && params.body !== '') {
      fetchOpts.body = params.body;
    }

    const res = await fetch(params.url, fetchOpts);
    const { buffer, totalBytes, truncated } = await readBoundedResponse(res, MAX_RESPONSE_BYTES);
    const durationMs = Math.max(1, Math.round(performance.now() - start));
    const responseBody = buffer.toString('utf8');

    const responseHeaders: Record<string, string> = {};
    res.headers.forEach((v, k) => {
      responseHeaders[k] = v;
    });

    const contentType = responseHeaders['content-type'] || 'application/octet-stream';
    const historyId = crypto.randomUUID();

    if (params.recordHistory !== false) {
      const db = getDb();
      let orgId = params.organizationId ?? null;
      let deptId = params.departmentId ?? null;
      if (!orgId && params.scanId) {
        const s = db
          .prepare('SELECT organization_id, department_id FROM scan_jobs WHERE id = ?')
          .get(params.scanId) as { organization_id?: string; department_id?: string | null } | undefined;
        if (s?.organization_id) {
          orgId = s.organization_id;
          deptId = deptId ?? s.department_id ?? null;
        }
      }
      if (!orgId && params.assetId) {
        const a = db
          .prepare('SELECT organization_id, department_id FROM assets WHERE id = ?')
          .get(params.assetId) as { organization_id?: string; department_id?: string | null } | undefined;
        if (a?.organization_id) {
          orgId = a.organization_id;
          deptId = deptId ?? a.department_id ?? null;
        }
      }
      if (!orgId && params.engagementId) {
        const e = db
          .prepare('SELECT organization_id, department_id FROM engagements WHERE id = ?')
          .get(params.engagementId) as { organization_id?: string; department_id?: string | null } | undefined;
        if (e?.organization_id) {
          orgId = e.organization_id;
          deptId = deptId ?? e.department_id ?? null;
        }
      }

      const resolvedOrgId = orgId || 'org-default-enterprise';
      const defaultEngagementId =
        params.engagementId !== undefined
          ? params.engagementId
          : resolvedOrgId === 'org-default-enterprise'
            ? 'engagement-local-lab'
            : null;
      const storedUrl = redactSensitiveUrl(params.url);
      const storedParsedUrl = new URL(storedUrl);

      db.prepare(`
        INSERT INTO http_history (
          id, asset_id, scan_id, engagement_id, organization_id, department_id, source, method, url, host, path, status_code,
          content_type, request_headers_json, request_body,
          response_headers_json, response_body, duration_ms, size_bytes,
          is_intercepted, intercept_action, created_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
      `).run(
        historyId,
        params.assetId ?? null,
        params.scanId ?? null,
        defaultEngagementId,
        resolvedOrgId,
        deptId,
        params.source ?? (params.scanId ? 'scanner' : 'engine'),
        method,
        storedUrl,
        safety.parsed.host,
        storedParsedUrl.pathname + storedParsedUrl.search,
        res.status,
        contentType,
        JSON.stringify(redactSensitiveHeaders(reqHeaders)),
        redactSensitiveText(params.body || '').slice(0, 32768),
        JSON.stringify(redactSensitiveHeaders(responseHeaders)),
        redactSensitiveText(responseBody).slice(0, 65536),
        durationMs,
        totalBytes,
        params.isIntercepted ? 1 : 0,
        params.interceptAction ?? null,
        new Date().toISOString()
      );
    }

    return {
      historyId,
      method,
      url: params.url,
      host: safety.parsed.host,
      path: safety.parsed.pathname + safety.parsed.search,
      statusCode: res.status,
      contentType,
      requestHeaders: reqHeaders,
      requestBody: params.body || '',
      responseHeaders,
      responseBody,
      durationMs,
      sizeBytes: totalBytes,
      truncated,
    };
  } finally {
    clearTimeout(timeout);
    if (params.signal) {
      params.signal.removeEventListener('abort', onParentAbort);
    }
  }
}
