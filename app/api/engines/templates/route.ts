import { NextRequest, NextResponse } from 'next/server';
import { getClientIp, requireAuth } from '@/lib/auth';
import { getDb } from '@/lib/db';
import {
  BUILTIN_AWM_TEMPLATES,
  parseAndValidateTemplate,
  runTemplateScanner,
  saveCustomTemplate,
  TEMPLATE_FEED_METADATA,
} from '@/lib/engines/templates';
import { runNucleiViaRuntime } from '@/lib/tools/adapters';
import { writeAuditLog } from '@/lib/platform/jobs';
import { toSafePublicError } from '@/lib/security/errors';
import {
  checkEngineResourceAccess,
  filterTenantRows,
  getEngineErrorStatus,
  getTenantScope,
} from '@/lib/tenant/rbac';
import { getContentLengthError } from '@/lib/security/request-limits';

export async function GET(req: NextRequest) {
  const auth = requireAuth(req, 'viewer');
  if (auth.errorResponse) return auth.errorResponse;

  const scope = getTenantScope(auth.ctx.user);
  const lengthError = getContentLengthError(req, 1024 * 1024, 'Template');
  if (lengthError) return NextResponse.json({ error: lengthError }, { status: 413 });
  const db = getDb();
  const rows = db
    .prepare(
      `SELECT * FROM custom_templates
       WHERE organization_id = ? OR organization_id = 'platform'
       ORDER BY created_at DESC`
    )
    .all(scope.organizationId) as Array<{
    id: string;
    organization_id?: string | null;
    department_id?: string | null;
    name: string;
    severity: string;
    protocol: string;
    yaml_content: string;
    created_by: string;
    created_at: string;
  }>;

  const custom = filterTenantRows(auth.ctx.user, rows, { allowPlatformBaseline: true });
  return NextResponse.json(
    {
      feedMetadata: TEMPLATE_FEED_METADATA,
      builtinTemplates: BUILTIN_AWM_TEMPLATES,
      customTemplates: custom,
    },
    { headers: { 'Cache-Control': 'no-store, private', 'X-Content-Type-Options': 'nosniff' } }
  );
}

export async function POST(req: NextRequest) {
  const auth = requireAuth(req, 'analyst');
  if (auth.errorResponse) return auth.errorResponse;

  const scope = getTenantScope(auth.ctx.user);
  const body = await req.json().catch(() => null);
  try {
    if (body?.action === 'validate') {
      return NextResponse.json(
        parseAndValidateTemplate(String(body.yamlContent || '')),
        { headers: { 'Cache-Control': 'no-store, private', 'X-Content-Type-Options': 'nosniff' } }
      );
    }
    if (body?.action === 'save') {
      const saved = saveCustomTemplate(
        String(body.yamlContent || ''),
        auth.ctx.user.email,
        scope.organizationId,
        scope.departmentId
      );
      writeAuditLog({
        userId: auth.ctx.user.id,
        userEmail: auth.ctx.user.email,
        organizationId: scope.organizationId,
        departmentId: scope.departmentId,
        action: 'CUSTOM_TEMPLATE_SAVED',
        resourceType: 'custom_template',
        resourceId: saved.id,
        details: { name: saved.template.info.name },
        ipAddress: getClientIp(req),
      });
      return NextResponse.json(saved, {
        headers: { 'Cache-Control': 'no-store, private', 'X-Content-Type-Options': 'nosniff' },
      });
    }

    const runtimeId = typeof body?.runtimeId === 'string' && body.runtimeId.trim() ? body.runtimeId.trim() : 'native_awm';
    const access = checkEngineResourceAccess(auth.ctx.user, {
      assetId: body?.assetId ? String(body.assetId) : null,
      engagementId: body?.engagementId ? String(body.engagementId) : null,
      runtimeId,
    });
    if (!access.allowed) {
      return NextResponse.json({ error: access.reason }, { status: 403 });
    }

    const result =
      runtimeId !== 'native_awm'
        ? await runNucleiViaRuntime({
            runtimeId,
            engagementId: body?.engagementId,
            organizationId: scope.organizationId,
            departmentId: scope.departmentId,
            baseUrl: String(body?.baseUrl || ''),
            assetId: body?.assetId,
            approvalId: body?.approvalId,
            startedBy: auth.ctx.user.email,
          })
        : await runTemplateScanner({
            baseUrl: String(body?.baseUrl || ''),
            customTemplateYaml: body?.customTemplateYaml,
            assetId: body?.assetId,
            organizationId: scope.organizationId,
            departmentId: scope.departmentId,
            approvalId: body?.approvalId,
            startedBy: auth.ctx.user.email,
          });
    return NextResponse.json(result, {
      headers: { 'Cache-Control': 'no-store, private', 'X-Content-Type-Options': 'nosniff' },
    });
  } catch (err) {
    return NextResponse.json(
      { error: toSafePublicError(err, 'Template scanner failed', 'engine_templates_error') },
      { status: getEngineErrorStatus(err) }
    );
  }
}

