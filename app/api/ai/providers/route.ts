import crypto from 'node:crypto';
import { NextRequest, NextResponse } from 'next/server';
import { z } from 'zod';
import { getClientIp, requireAuth, requirePermission } from '@/lib/auth';
import { getDb } from '@/lib/db';
import { testAiProviderConnection } from '@/lib/ai/intelligence';
import { writeAuditLog } from '@/lib/platform/jobs';
import { toSafePublicError } from '@/lib/security/errors';
import { validateResolvedAddressSafety, validateUrlSafety } from '@/lib/security/scope';
import { getTenantScope, isPlatformSuperAdmin } from '@/lib/tenant/rbac';

const ProviderActionSchema = z.object({
  action: z.enum(['toggle', 'test', 'update_model', 'update_policy', 'add', 'save']),
  id: z.string().optional(),
  enabled: z.boolean().optional(),
  model_id: z.string().optional(),
  role: z.enum(['primary', 'secondary', 'local']).optional(),
  rate_limit_rpm: z.number().int().min(1).max(1000).optional(),
  name: z.string().optional(),
  provider_type: z.enum(['gemini', 'openai_compatible', 'groq', 'anthropic_compatible']).optional(),
  endpoint_url: z.string().nullable().optional(),
});

export async function GET(req: NextRequest) {
  const auth = requireAuth(req, 'viewer');
  if (auth.errorResponse) return auth.errorResponse;

  const db = getDb();
  const { organizationId } = getTenantScope(auth.ctx.user);
  const providers = db
    .prepare(
      `SELECT * FROM ai_providers
       WHERE organization_id = ? OR organization_id = 'platform'
       ORDER BY is_default DESC, created_at ASC`
    )
    .all(organizationId);
  const geminiEnvConfigured = Boolean(
    process.env.GEMINI_API_KEY && process.env.GEMINI_API_KEY !== 'MY_GEMINI_API_KEY'
  );
  return NextResponse.json({ providers, geminiEnvConfigured });
}

export async function POST(req: NextRequest) {
  const auth = requirePermission(req, 'configure_ai_providers', 'admin');
  if (auth.errorResponse) return auth.errorResponse;

  const body = await req.json().catch(() => null);
  const parsed = ProviderActionSchema.safeParse(body);
  if (!parsed.success) {
    return NextResponse.json({ error: 'Invalid AI provider action' }, { status: 400 });
  }

  const db = getDb();
  const data = parsed.data;
  const scope = getTenantScope(auth.ctx.user);
  const superAdmin = isPlatformSuperAdmin(auth.ctx.user);

  const checkProviderWritable = (id: string) => {
    const existing = db
      .prepare('SELECT id, organization_id, provider_type FROM ai_providers WHERE id = ?')
      .get(id) as { id: string; organization_id?: string | null; provider_type: string } | undefined;
    if (!existing) return { ok: false as const, status: 404, error: 'AI provider not found.' };
    if (existing.organization_id === 'platform' && !superAdmin && data.action !== 'test') {
      return {
        ok: false as const,
        status: 403,
        error: 'Only Platform Super Admin may modify shared platform baseline AI providers.',
      };
    }
    if (
      existing.organization_id !== scope.organizationId &&
      !(existing.organization_id === 'platform' && (superAdmin || data.action === 'test'))
    ) {
      return { ok: false as const, status: 403, error: 'Cross-organization tenant isolation blocks access to this AI provider.' };
    }
    return { ok: true as const, existing };
  };

  if (data.action === 'toggle' && data.id) {
    const check = checkProviderWritable(data.id);
    if (!check.ok) return NextResponse.json({ error: check.error }, { status: check.status });

    const enabled = data.enabled ? 1 : 0;
    const geminiOk = Boolean(process.env.GEMINI_API_KEY && process.env.GEMINI_API_KEY !== 'MY_GEMINI_API_KEY');
    const enabledStatus =
      check.existing.provider_type === 'gemini' && !geminiOk ? 'NOT CONFIGURED' : 'OPERATIONAL';

    db.prepare('UPDATE ai_providers SET enabled = ?, status = ? WHERE id = ?').run(
      enabled,
      enabled ? enabledStatus : 'DISABLED',
      data.id
    );
    writeAuditLog({
      userId: auth.ctx.user.id,
      userEmail: auth.ctx.user.email,
      organizationId: scope.organizationId,
      action: enabled ? 'AI_PROVIDER_ENABLED' : 'AI_PROVIDER_DISABLED',
      resourceType: 'ai_provider',
      resourceId: data.id,
      ipAddress: getClientIp(req),
    });
    const provider = db.prepare('SELECT * FROM ai_providers WHERE id = ?').get(data.id);
    return NextResponse.json({ provider });
  }

  if (data.action === 'update_model' && data.id && data.model_id) {
    const check = checkProviderWritable(data.id);
    if (!check.ok) return NextResponse.json({ error: check.error }, { status: check.status });

    db.prepare('UPDATE ai_providers SET model_id = ? WHERE id = ?').run(data.model_id, data.id);
    const provider = db.prepare('SELECT * FROM ai_providers WHERE id = ?').get(data.id);
    return NextResponse.json({ provider });
  }

  if (data.action === 'update_policy' && data.id) {
    const check = checkProviderWritable(data.id);
    if (!check.ok) return NextResponse.json({ error: check.error }, { status: check.status });

    if (data.role) {
      db.prepare('UPDATE ai_providers SET role = ? WHERE id = ?').run(data.role, data.id);
    }
    if (typeof data.rate_limit_rpm === 'number') {
      db.prepare('UPDATE ai_providers SET rate_limit_rpm = ? WHERE id = ?').run(data.rate_limit_rpm, data.id);
    }
    const provider = db.prepare('SELECT * FROM ai_providers WHERE id = ?').get(data.id);
    return NextResponse.json({ provider });
  }

  if (data.action === 'test' && data.id) {
    const check = checkProviderWritable(data.id);
    if (!check.ok) return NextResponse.json({ error: check.error }, { status: check.status });

    const result = await testAiProviderConnection(data.id);
    return NextResponse.json(result);
  }

  if ((data.action === 'add' || data.action === 'save') && data.name && data.provider_type && data.model_id) {
    if (data.endpoint_url) {
      const urlCheck = validateUrlSafety(data.endpoint_url);
      if (!urlCheck.valid) {
        return NextResponse.json(
          { error: toSafePublicError(new Error(urlCheck.error), 'Invalid AI provider endpoint URL') },
          { status: 400 }
        );
      }
      const dnsCheck = await validateResolvedAddressSafety(data.endpoint_url, { allowLocalFixture: false });
      if (!dnsCheck.safe) {
        return NextResponse.json(
          { error: toSafePublicError(new Error(dnsCheck.error), 'AI provider endpoint URL blocked by SSRF policy') },
          { status: 400 }
        );
      }
    }

    const id = crypto.randomUUID();
    const now = new Date().toISOString();
    db.prepare(`
      INSERT INTO ai_providers (
        id, organization_id, department_id, name, provider_type, model_id, endpoint_url, enabled, is_default, role, rate_limit_rpm, status, created_at
      ) VALUES (?, ?, ?, ?, ?, ?, ?, 1, 0, ?, ?, 'NOT CONFIGURED', ?)
    `).run(
      id,
      scope.organizationId,
      scope.departmentId,
      data.name,
      data.provider_type,
      data.model_id,
      data.endpoint_url ?? null,
      data.role ?? 'secondary',
      data.rate_limit_rpm ?? 60,
      now
    );
    const provider = db.prepare('SELECT * FROM ai_providers WHERE id = ?').get(id);
    return NextResponse.json({ provider });
  }

  return NextResponse.json({ error: 'Invalid provider action parameters' }, { status: 400 });
}
