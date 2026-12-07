import { NextRequest, NextResponse } from 'next/server';
import { z } from 'zod';
import { getClientIp, requireAuth } from '@/lib/auth';
import { getDb } from '@/lib/db';
import { writeAuditLog } from '@/lib/platform/jobs';
import { redactSensitiveData } from '@/lib/security/redaction';
import { canAccessTenantResource, filterTenantRows, getTenantScope } from '@/lib/tenant/rbac';

const PatchFindingSchema = z.object({
  id: z.string().min(1),
  status: z.enum(['open', 'in_review', 'verified', 'false_positive', 'remediated']).optional(),
  assigned_to: z.string().nullable().optional(),
});

export async function GET(req: NextRequest) {
  const auth = requireAuth(req, 'viewer');
  if (auth.errorResponse) return auth.errorResponse;

  const { searchParams } = new URL(req.url);
  const severity = searchParams.get('severity');
  const status = searchParams.get('status');
  const engineId = searchParams.get('engine_id');

  const db = getDb();
  const { organizationId } = getTenantScope(auth.ctx.user);
  let query = `
    SELECT f.*, e.raw_excerpt as evidence_excerpt, e.evidence_type
    FROM findings f
    LEFT JOIN evidence e ON e.id = f.evidence_id
      AND e.organization_id = f.organization_id
      AND (e.department_id = f.department_id OR (e.department_id IS NULL AND f.department_id IS NULL))
    WHERE f.organization_id = ?
  `;
  const args: string[] = [organizationId];

  if (severity) {
    query += ' AND f.severity = ?';
    args.push(severity);
  }
  if (status) {
    query += ' AND f.status = ?';
    args.push(status);
  }
  if (engineId) {
    query += ' AND f.engine_id = ?';
    args.push(engineId);
  }

  query += ' ORDER BY f.created_at DESC LIMIT 250';
  const rows = db.prepare(query).all(...args) as Array<{ organization_id?: string | null; department_id?: string | null }>;
  const findings = redactSensitiveData(filterTenantRows(auth.ctx.user, rows).slice(0, 200), {
    includePersonalData: true,
  });
  return NextResponse.json({ findings }, { headers: { 'Cache-Control': 'no-store, private' } });
}

export async function PATCH(req: NextRequest) {
  const auth = requireAuth(req, 'analyst');
  if (auth.errorResponse) return auth.errorResponse;

  const body = await req.json().catch(() => null);
  const parsed = PatchFindingSchema.safeParse(body);
  if (!parsed.success) {
    return NextResponse.json({ error: 'Invalid finding update payload' }, { status: 400 });
  }

  const db = getDb();
  const existing = db.prepare('SELECT * FROM findings WHERE id = ?').get(parsed.data.id) as
    | { id: string; organization_id?: string | null; department_id?: string | null }
    | undefined;
  if (!existing) {
    return NextResponse.json({ error: 'Finding not found' }, { status: 404 });
  }

  const access = canAccessTenantResource(auth.ctx.user, {
    organization_id: existing.organization_id || 'org-legacy-unassigned',
    department_id: existing.department_id ?? null,
  });
  if (!access.allowed) {
    return NextResponse.json({ error: access.reason || 'Tenant access denied' }, { status: 403 });
  }

  const now = new Date().toISOString();
  if (parsed.data.status !== undefined) {
    db.prepare('UPDATE findings SET status = ?, updated_at = ? WHERE id = ?').run(
      parsed.data.status,
      now,
      parsed.data.id
    );
  }
  if (parsed.data.assigned_to !== undefined) {
    db.prepare('UPDATE findings SET assigned_to = ?, updated_at = ? WHERE id = ?').run(
      parsed.data.assigned_to,
      now,
      parsed.data.id
    );
  }

  writeAuditLog({
    userId: auth.ctx.user.id,
    userEmail: auth.ctx.user.email,
    organizationId: existing.organization_id || auth.ctx.user.organization_id,
    departmentId: existing.department_id ?? auth.ctx.user.department_id,
    action: 'FINDING_UPDATED',
    resourceType: 'finding',
    resourceId: parsed.data.id,
    details: parsed.data,
    ipAddress: getClientIp(req),
  });

  const finding = db.prepare('SELECT * FROM findings WHERE id = ?').get(parsed.data.id);
  return NextResponse.json(
    { finding: redactSensitiveData(finding, { includePersonalData: true }) },
    { headers: { 'Cache-Control': 'no-store, private' } }
  );
}
