import { NextRequest, NextResponse } from 'next/server';
import { getClientIp, requireAuth } from '@/lib/auth';
import { getDb } from '@/lib/db';
import { getEngagementById, recordDiscoveredAsset } from '@/lib/intelligence/assets-and-paths';
import { writeAuditLog } from '@/lib/platform/jobs';
import { toSafePublicError } from '@/lib/security/errors';
import {
  checkEngineResourceAccess,
  filterTenantRows,
  getTenantScope,
} from '@/lib/tenant/rbac';
import type { AssetRecord, DiscoveredAssetRecord } from '@/lib/types';

const VALID_TYPES = new Set<DiscoveredAssetRecord['asset_type']>([
  'host',
  'domain',
  'subdomain',
  'ip',
  'port',
  'service',
  'url',
  'api',
  'technology',
  'os',
]);

export async function GET(req: NextRequest) {
  const auth = requireAuth(req, 'viewer');
  if (auth.errorResponse) return auth.errorResponse;

  const scope = getTenantScope(auth.ctx.user);
  const { searchParams } = new URL(req.url);
  const engagementId = searchParams.get('engagementId');
  const assetType = searchParams.get('assetType');
  const q = searchParams.get('q');

  if (engagementId) {
    const access = checkEngineResourceAccess(auth.ctx.user, { engagementId });
    if (!access.allowed) {
      return NextResponse.json({ error: access.reason }, { status: 403 });
    }
  }

  const db = getDb();
  let query = 'SELECT * FROM discovered_assets WHERE organization_id = ?';
  const args: string[] = [scope.organizationId];

  if (engagementId) {
    query += ' AND engagement_id = ?';
    args.push(engagementId);
  }
  if (assetType && VALID_TYPES.has(assetType as DiscoveredAssetRecord['asset_type'])) {
    query += ' AND asset_type = ?';
    args.push(assetType);
  }
  if (q) {
    query += ' AND (value LIKE ? OR parent_value LIKE ? OR metadata_json LIKE ?)';
    args.push(`%${q}%`, `%${q}%`, `%${q}%`);
  }

  query += ' ORDER BY created_at DESC LIMIT 500';
  const discoveredRows = db.prepare(query).all(...args) as DiscoveredAssetRecord[];
  const discoveredAssets = filterTenantRows(auth.ctx.user, discoveredRows);

  const assetRows = db
    .prepare('SELECT * FROM assets WHERE organization_id = ? ORDER BY created_at DESC')
    .all(scope.organizationId) as Array<AssetRecord & { organization_id?: string | null; department_id?: string | null }>;
  const registeredAssets = filterTenantRows(auth.ctx.user, assetRows);

  return NextResponse.json({ discoveredAssets, registeredAssets });
}

export async function POST(req: NextRequest) {
  const auth = requireAuth(req, 'analyst');
  if (auth.errorResponse) return auth.errorResponse;

  const scope = getTenantScope(auth.ctx.user);
  const body = await req.json().catch(() => null);
  const assetType = String(body?.assetType || '') as DiscoveredAssetRecord['asset_type'];
  const value = String(body?.value || '').trim();
  const explicitEngId = body?.engagementId ? String(body.engagementId).trim() : null;

  if (!VALID_TYPES.has(assetType) || !value) {
    return NextResponse.json({ error: 'Valid assetType and value are required' }, { status: 400 });
  }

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
    const id = recordDiscoveredAsset({
      engagementId,
      organizationId: scope.organizationId,
      departmentId: scope.departmentId,
      assetType,
      value,
      parentValue: body?.parentValue ? String(body.parentValue) : null,
      metadata: typeof body?.metadata === 'object' && body.metadata ? body.metadata : { manual: true },
      sourceEngine: String(body?.sourceEngine || 'manual_analyst'),
    });

    writeAuditLog({
      userId: auth.ctx.user.id,
      userEmail: auth.ctx.user.email,
      organizationId: scope.organizationId,
      departmentId: scope.departmentId,
      action: 'DISCOVERED_ASSET_RECORDED',
      resourceType: 'discovered_asset',
      resourceId: id,
      details: { engagementId, assetType, value },
      ipAddress: getClientIp(req),
    });

    const db = getDb();
    const asset = db.prepare('SELECT * FROM discovered_assets WHERE id = ?').get(id);
    return NextResponse.json({ asset }, { status: 201 });
  } catch (err) {
    return NextResponse.json(
      { error: toSafePublicError(err, 'Failed to record discovered asset', 'intel_asset_error') },
      { status: 400 }
    );
  }
}
