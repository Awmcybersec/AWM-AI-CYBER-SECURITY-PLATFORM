import { NextRequest, NextResponse } from 'next/server';
import { getClientIp, requireAuth } from '@/lib/auth';
import { getDb } from '@/lib/db';
import { buildAndPersistAttackPaths, getEngagementById } from '@/lib/intelligence/assets-and-paths';
import { writeAuditLog } from '@/lib/platform/jobs';
import { toSafePublicError } from '@/lib/security/errors';
import {
  checkEngineResourceAccess,
  filterTenantRows,
  getTenantScope,
} from '@/lib/tenant/rbac';
import type { AttackPathRecord } from '@/lib/types';

export async function GET(req: NextRequest) {
  const auth = requireAuth(req, 'viewer');
  if (auth.errorResponse) return auth.errorResponse;

  const scope = getTenantScope(auth.ctx.user);
  const { searchParams } = new URL(req.url);
  const engagementId = searchParams.get('engagementId');

  if (engagementId) {
    const access = checkEngineResourceAccess(auth.ctx.user, { engagementId });
    if (!access.allowed) {
      return NextResponse.json({ error: access.reason }, { status: 403 });
    }
  }

  const db = getDb();
  const rows = engagementId
    ? (db
        .prepare(
          'SELECT * FROM attack_paths WHERE organization_id = ? AND engagement_id = ? ORDER BY created_at DESC LIMIT 100'
        )
        .all(scope.organizationId, engagementId) as AttackPathRecord[])
    : (db
        .prepare('SELECT * FROM attack_paths WHERE organization_id = ? ORDER BY created_at DESC LIMIT 100')
        .all(scope.organizationId) as AttackPathRecord[]);
  const paths = filterTenantRows(auth.ctx.user, rows);

  return NextResponse.json({ paths });
}

export async function POST(req: NextRequest) {
  const auth = requireAuth(req, 'analyst');
  if (auth.errorResponse) return auth.errorResponse;

  const scope = getTenantScope(auth.ctx.user);
  const body = await req.json().catch(() => null);
  const explicitEngId = body?.engagementId ? String(body.engagementId).trim() : null;

  if (explicitEngId) {
    const access = checkEngineResourceAccess(auth.ctx.user, { engagementId: explicitEngId });
    if (!access.allowed) {
      return NextResponse.json({ error: access.reason }, { status: 403 });
    }
  }

  const fallbackEngId =
    getEngagementById(null, scope.organizationId)?.id ||
    (scope.organizationId === 'org-default-enterprise'
      ? 'engagement-local-lab'
      : `engagement-${scope.organizationId}`);
  const engagementId = explicitEngId || fallbackEngId;

  try {
    const paths = buildAndPersistAttackPaths(
      engagementId,
      auth.ctx.user.email,
      scope.organizationId,
      scope.departmentId
    );

    writeAuditLog({
      userId: auth.ctx.user.id,
      userEmail: auth.ctx.user.email,
      organizationId: scope.organizationId,
      departmentId: scope.departmentId,
      action: 'ATTACK_PATHS_REBUILT',
      resourceType: 'attack_path',
      resourceId: engagementId,
      details: { engagementId, generatedCount: paths.length },
      ipAddress: getClientIp(req),
    });

    return NextResponse.json({ paths });
  } catch (err) {
    return NextResponse.json(
      { error: toSafePublicError(err, 'Failed to build attack paths', 'attack_paths_error') },
      { status: 400 }
    );
  }
}
