import { NextRequest, NextResponse } from 'next/server';
import { getClientIp, requireAuth } from '@/lib/auth';
import { getDb } from '@/lib/db';
import {
  enqueueProxyIntercept,
  resolveProxyIntercept,
  runIntruderAttack,
  runRepeaterRequest,
  runWebVulnerabilityScan,
} from '@/lib/engines/web-studio';
import { writeAuditLog } from '@/lib/platform/jobs';
import { toSafePublicError } from '@/lib/security/errors';
import { redactSensitiveData, redactSensitiveText, redactSensitiveUrl } from '@/lib/security/redaction';
import { readProxyQueueField } from '@/lib/engines/proxy-queue';
import { canAccessTenantResource, filterTenantRows, getTenantScope } from '@/lib/tenant/rbac';
import { getContentLengthError } from '@/lib/security/request-limits';

function redactStoredHeaders(
  queueId: string,
  column: 'headers_json' | 'response_headers_json',
  storedValue: string
): string {
  const plaintext = readProxyQueueField(queueId, column, storedValue);
  try {
    return JSON.stringify(redactSensitiveData(JSON.parse(plaintext), { includePersonalData: true }));
  } catch {
    return redactSensitiveText(plaintext, { includePersonalData: true });
  }
}

export async function GET(req: NextRequest) {
  const auth = requireAuth(req, 'viewer');
  if (auth.errorResponse) return auth.errorResponse;

  const scope = getTenantScope(auth.ctx.user);
  const { searchParams } = new URL(req.url);
  const host = searchParams.get('host');
  const method = searchParams.get('method');
  const status = searchParams.get('status');
  const contentType = searchParams.get('contentType');
  const source = searchParams.get('source');
  const search = searchParams.get('q');

  const db = getDb();
  let query = 'SELECT * FROM http_history WHERE organization_id = ?';
  const args: Array<string | number> = [scope.organizationId];

  if (host) {
    query += ' AND host LIKE ?';
    args.push(`%${host}%`);
  }
  if (method) {
    query += ' AND method = ?';
    args.push(method.toUpperCase());
  }
  if (status) {
    const code = parseInt(status, 10);
    if (!Number.isNaN(code)) {
      query += ' AND status_code = ?';
      args.push(code);
    } else if (/^[1-5]xx$/i.test(status)) {
      const prefix = parseInt(status[0], 10);
      query += ' AND status_code >= ? AND status_code < ?';
      args.push(prefix * 100, (prefix + 1) * 100);
    }
  }
  if (contentType) {
    query += ' AND content_type LIKE ?';
    args.push(`%${contentType}%`);
  }
  if (source) {
    query += ' AND source = ?';
    args.push(source);
  }
  if (search) {
    query += ' AND (url LIKE ? OR response_body LIKE ? OR request_body LIKE ?)';
    args.push(`%${search}%`, `%${search}%`, `%${search}%`);
  }

  query += ' ORDER BY created_at DESC LIMIT 300';
  const rawHistory = db.prepare(query).all(...args) as Array<{
    organization_id?: string | null;
    department_id?: string | null;
  }>;
  const history = redactSensitiveData(filterTenantRows(auth.ctx.user, rawHistory).slice(0, 200), {
    includePersonalData: true,
  });

  const rawProxyQueue = db
    .prepare('SELECT * FROM proxy_queue WHERE organization_id = ? ORDER BY created_at DESC LIMIT 100')
    .all(scope.organizationId) as Array<{
    id: string;
    url: string;
    headers_json: string;
    body: string;
    response_headers_json: string | null;
    response_body: string | null;
    organization_id?: string | null;
    department_id?: string | null;
  }>;
  const proxyQueue = filterTenantRows(auth.ctx.user, rawProxyQueue)
    .slice(0, 50)
    .map((row) => ({
      ...row,
      url: redactSensitiveUrl(readProxyQueueField(row.id, 'url', row.url), { includePersonalData: true }),
      headers_json: redactStoredHeaders(row.id, 'headers_json', row.headers_json),
      body: redactSensitiveText(readProxyQueueField(row.id, 'body', row.body), { includePersonalData: true }),
      response_headers_json: row.response_headers_json
        ? redactStoredHeaders(row.id, 'response_headers_json', row.response_headers_json)
        : null,
      response_body: row.response_body !== null
        ? redactSensitiveText(readProxyQueueField(row.id, 'response_body', row.response_body), { includePersonalData: true })
        : null,
    }));

  // Build live Site Map grouped by host & path
  const rawSiteMapRows = db
    .prepare(
      'SELECT host, path, method, status_code, organization_id, department_id FROM http_history WHERE organization_id = ? ORDER BY created_at DESC LIMIT 400'
    )
    .all(scope.organizationId) as Array<{
    host: string;
    path: string;
    method: string;
    status_code: number;
    organization_id?: string | null;
    department_id?: string | null;
  }>;
  const siteMapRows = redactSensitiveData(filterTenantRows(auth.ctx.user, rawSiteMapRows).slice(0, 300), {
    includePersonalData: true,
  });

  const siteMap: Record<string, Array<{ path: string; methods: string[]; lastStatus: number }>> = {};
  for (const row of siteMapRows) {
    if (!siteMap[row.host]) siteMap[row.host] = [];
    const existing = siteMap[row.host].find((e) => e.path === row.path);
    if (existing) {
      if (!existing.methods.includes(row.method)) existing.methods.push(row.method);
    } else {
      siteMap[row.host].push({ path: row.path, methods: [row.method], lastStatus: row.status_code });
    }
  }

  return NextResponse.json(
    { history, proxyQueue, siteMap },
    { headers: { 'Cache-Control': 'no-store, private', 'X-Content-Type-Options': 'nosniff' } }
  );
}

export async function POST(req: NextRequest) {
  const auth = requireAuth(req, 'analyst');
  if (auth.errorResponse) return auth.errorResponse;

  const scope = getTenantScope(auth.ctx.user);
  const lengthError = getContentLengthError(req, 3 * 1024 * 1024, 'Web Studio');
  if (lengthError) return NextResponse.json({ error: lengthError }, { status: 413 });
  const body = await req.json().catch(() => null);
  const action = String(body?.action || '');

  try {
    if (body?.assetId) {
      const db = getDb();
      const asset = db
        .prepare('SELECT organization_id, department_id FROM assets WHERE id = ?')
        .get(String(body.assetId)) as { organization_id: string; department_id: string | null } | undefined;
      if (!asset) {
        return NextResponse.json({ error: 'Asset was not found in the AWM Asset Registry.' }, { status: 403 });
      }
      const access = canAccessTenantResource(auth.ctx.user, asset);
      if (!access.allowed) {
        return NextResponse.json({ error: access.reason }, { status: 403 });
      }
    }

    if (action === 'clear_history') {
      const db = getDb();
      let deletedHistory = 0;
      let deletedResolved = 0;

      if (scope.isOrgAdmin || scope.departmentIds.length === 0) {
        deletedHistory = Number(
          db
            .prepare('DELETE FROM http_history WHERE organization_id = ?')
            .run(scope.organizationId).changes
        );
        deletedResolved = Number(
          db
            .prepare("DELETE FROM proxy_queue WHERE organization_id = ? AND status != 'pending'")
            .run(scope.organizationId).changes
        );
      } else {
        const placeholders = scope.departmentIds.map(() => '?').join(', ');
        deletedHistory = Number(
          db
            .prepare(
              `DELETE FROM http_history WHERE organization_id = ? AND (department_id IS NULL OR department_id IN (${placeholders}))`
            )
            .run(scope.organizationId, ...scope.departmentIds).changes
        );
        deletedResolved = Number(
          db
            .prepare(
              `DELETE FROM proxy_queue WHERE organization_id = ? AND status != 'pending' AND (department_id IS NULL OR department_id IN (${placeholders}))`
            )
            .run(scope.organizationId, ...scope.departmentIds).changes
        );
      }

      writeAuditLog({
        userId: auth.ctx.user.id,
        userEmail: auth.ctx.user.email,
        organizationId: scope.organizationId,
        departmentId: scope.departmentId,
        action: 'WEB_HISTORY_CLEARED',
        resourceType: 'http_history',
        details: { deletedHistory, deletedResolved },
        ipAddress: getClientIp(req),
      });
      return NextResponse.json({ cleared: true, deletedHistory, deletedResolved });
    }

    if (action === 'repeater') {
      const exchange = await runRepeaterRequest({
        url: String(body.url || ''),
        method: String(body.method || 'GET'),
        headers: body.headers || {},
        body: String(body.body || ''),
        assetId: body.assetId,
        organizationId: scope.organizationId,
        departmentId: scope.departmentId,
      });
      return NextResponse.json(
        { exchange: redactSensitiveData(exchange, { includePersonalData: true }) },
        { headers: { 'Cache-Control': 'no-store, private' } }
      );
    }

    if (action === 'proxy_enqueue') {
      const queueId = enqueueProxyIntercept({
        url: String(body.url || ''),
        method: String(body.method || 'GET'),
        headers: body.headers || {},
        body: String(body.body || ''),
        assetId: body.assetId,
        organizationId: scope.organizationId,
        departmentId: scope.departmentId,
      });
      return NextResponse.json({ queueId });
    }

    if (action === 'proxy_resolve') {
      const result = await resolveProxyIntercept({
        queueId: String(body.queueId || ''),
        action: body.resolveAction === 'drop' ? 'drop' : 'forward',
        modifiedMethod: body.modifiedMethod,
        modifiedUrl: body.modifiedUrl,
        modifiedHeaders: body.modifiedHeaders,
        modifiedBody: body.modifiedBody,
        actor: auth.ctx.user,
      });
      return NextResponse.json(redactSensitiveData(result, { includePersonalData: true }), {
        headers: { 'Cache-Control': 'no-store, private' },
      });
    }

    if (action === 'intruder') {
      const result = await runIntruderAttack({
        urlTemplate: String(body.urlTemplate || ''),
        method: String(body.method || 'GET'),
        headers: body.headers || {},
        bodyTemplate: String(body.bodyTemplate || ''),
        payloads: Array.isArray(body.payloads) ? body.payloads.map(String) : [],
        concurrency: body.concurrency,
        delayMs: body.delayMs,
        matchRegex: body.matchRegex,
        assetId: body.assetId,
        approvalId: body.approvalId,
        organizationId: scope.organizationId,
        departmentId: scope.departmentId,
        startedBy: auth.ctx.user.email,
      });
      writeAuditLog({
        userId: auth.ctx.user.id,
        userEmail: auth.ctx.user.email,
        organizationId: scope.organizationId,
        departmentId: scope.departmentId,
        action: 'WEB_INTRUDER_EXECUTED',
        resourceType: 'scan_job',
        resourceId: result.scanId,
        ipAddress: getClientIp(req),
      });
      return NextResponse.json(result);
    }

    if (action === 'scan') {
      const result = await runWebVulnerabilityScan({
        targetUrl: String(body.targetUrl || ''),
        assetId: body.assetId,
        approvalId: body.approvalId,
        organizationId: scope.organizationId,
        departmentId: scope.departmentId,
        startedBy: auth.ctx.user.email,
      });
      writeAuditLog({
        userId: auth.ctx.user.id,
        userEmail: auth.ctx.user.email,
        organizationId: scope.organizationId,
        departmentId: scope.departmentId,
        action: 'WEB_VULN_SCAN_EXECUTED',
        resourceType: 'scan_job',
        resourceId: result.scanId,
        ipAddress: getClientIp(req),
      });
      return NextResponse.json(result);
    }

    return NextResponse.json({ error: 'Unknown Web Studio action' }, { status: 400 });
  } catch (err) {
    const msg = err instanceof Error ? err.message : '';
    const statusCode =
      msg.includes('Cross-organization') || msg.includes('Department isolation') || msg.includes('Access denied')
        ? 403
        : 400;
    return NextResponse.json(
      { error: toSafePublicError(err, 'Web Studio execution error', 'engine_web_error') },
      { status: statusCode }
    );
  }
}
