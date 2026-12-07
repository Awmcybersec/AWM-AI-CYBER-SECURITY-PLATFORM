import { NextRequest, NextResponse } from 'next/server';
import { z } from 'zod';
import { getClientIp, requireAuth } from '@/lib/auth';
import { getDb } from '@/lib/db';
import { writeAuditLog } from '@/lib/platform/jobs';
import {
  importExternalIocFeed,
  lookupIocInTelemetry,
  upsertSocIoc,
} from '@/lib/soc/intel-hunting-forensics';
import {
  canAccessTenantResource,
  filterTenantRows,
  getTenantScope,
  isPlatformSuperAdmin,
} from '@/lib/tenant/rbac';
import type { DiscoveredAssetRecord, SocIocRecord } from '@/lib/types';

const IntelActionSchema = z.object({
  action: z.enum(['upsert_ioc', 'import_feed', 'sync_pentest_indicators', 'update_status']).default('upsert_ioc'),
  indicatorType: z.enum(['ip', 'domain', 'url', 'sha256', 'md5', 'sha1', 'malware_family']).optional(),
  value: z.string().min(2).max(500).optional(),
  threatFamily: z.string().min(2).max(120).optional(),
  severity: z.enum(['critical', 'high', 'medium', 'low', 'info']).optional(),
  confidenceScore: z.number().int().min(1).max(100).optional(),
  tags: z.array(z.string()).optional(),
  notes: z.string().max(1000).optional(),
  feedUrl: z.string().url().optional(),
  iocId: z.string().optional(),
  status: z.enum(['active', 'expired', 'false_positive']).optional(),
});

export async function GET(req: NextRequest) {
  const auth = requireAuth(req, 'viewer');
  if (auth.errorResponse) return auth.errorResponse;

  const scope = getTenantScope(auth.ctx.user);
  const { searchParams } = new URL(req.url);
  const lookup = searchParams.get('lookup');
  if (lookup) {
    return NextResponse.json(
      lookupIocInTelemetry(lookup, scope.organizationId, scope.isOrgAdmin ? null : scope.departmentIds)
    );
  }

  const db = getDb();
  const rows = db
    .prepare(
      "SELECT * FROM soc_iocs WHERE organization_id = ? OR organization_id = 'platform' ORDER BY hit_count DESC, last_seen DESC LIMIT 200"
    )
    .all(scope.organizationId) as SocIocRecord[];
  const iocs = filterTenantRows(auth.ctx.user, rows, { allowPlatformBaseline: true });
  return NextResponse.json({ iocs });
}

export async function POST(req: NextRequest) {
  const auth = requireAuth(req, 'analyst');
  if (auth.errorResponse) return auth.errorResponse;

  const scope = getTenantScope(auth.ctx.user);
  const body = await req.json().catch(() => null);
  const parsed = IntelActionSchema.safeParse(body);
  if (!parsed.success) {
    return NextResponse.json({ error: 'Invalid Threat Intel payload' }, { status: 400 });
  }

  const db = getDb();
  if (parsed.data.action === 'import_feed') {
    if (!parsed.data.feedUrl) {
      return NextResponse.json({ error: 'feedUrl required' }, { status: 400 });
    }
    try {
      const res = await importExternalIocFeed(
        parsed.data.feedUrl,
        parsed.data.threatFamily || 'External-Feed-IOC',
        scope.organizationId,
        scope.departmentId
      );
      writeAuditLog({
        userId: auth.ctx.user.id,
        userEmail: auth.ctx.user.email,
        organizationId: scope.organizationId,
        departmentId: scope.departmentId,
        action: 'SOC_THREAT_FEED_IMPORTED',
        resourceType: 'soc_ioc',
        details: res,
        ipAddress: getClientIp(req),
      });
      return NextResponse.json(res);
    } catch (err) {
      return NextResponse.json(
        { error: err instanceof Error ? err.message : 'Feed import failed' },
        { status: 400 }
      );
    }
  }

  if (parsed.data.action === 'sync_pentest_indicators') {
    const rawAssets = db
      .prepare(
        "SELECT * FROM discovered_assets WHERE organization_id = ? AND asset_type IN ('ip', 'domain', 'subdomain') LIMIT 50"
      )
      .all(scope.organizationId) as DiscoveredAssetRecord[];
    const assets = filterTenantRows(auth.ctx.user, rawAssets);
    let synced = 0;
    for (const a of assets) {
      if (a.asset_type === 'ip' && /^\d{1,3}(?:\.\d{1,3}){3}$/.test(a.value)) {
        upsertSocIoc({
          indicatorType: 'ip',
          value: a.value,
          threatFamily: 'Pentest-Watched-Asset',
          severity: 'info',
          confidenceScore: 60,
          source: `awm_pentest_sync:${a.source_engine}`,
          tags: ['pentest-sync', 'monitored-asset'],
          notes: `Synced from engagement ${a.engagement_id}`,
          organizationId: scope.organizationId,
          departmentId: scope.departmentId,
        });
        synced++;
      } else if ((a.asset_type === 'domain' || a.asset_type === 'subdomain') && a.value.includes('.')) {
        upsertSocIoc({
          indicatorType: 'domain',
          value: a.value,
          threatFamily: 'Pentest-Watched-Domain',
          severity: 'info',
          confidenceScore: 60,
          source: `awm_pentest_sync:${a.source_engine}`,
          tags: ['pentest-sync', 'monitored-asset'],
          notes: `Synced from engagement ${a.engagement_id}`,
          organizationId: scope.organizationId,
          departmentId: scope.departmentId,
        });
        synced++;
      }
    }
    return NextResponse.json({ syncedCount: synced });
  }

  if (parsed.data.action === 'update_status' && parsed.data.iocId && parsed.data.status) {
    const existing = db.prepare('SELECT * FROM soc_iocs WHERE id = ?').get(parsed.data.iocId) as
      | SocIocRecord
      | undefined;
    if (!existing) {
      return NextResponse.json({ error: 'IOC record not found' }, { status: 404 });
    }
    if (existing.organization_id === 'platform' && !isPlatformSuperAdmin(auth.ctx.user)) {
      return NextResponse.json(
        { error: 'Only Platform Super Admins may modify platform baseline Threat Intel IOCs.' },
        { status: 403 }
      );
    }
    const access = canAccessTenantResource(
      auth.ctx.user,
      {
        organization_id: existing.organization_id || 'org-legacy-unassigned',
        department_id: existing.department_id ?? null,
      },
      { allowPlatformBaseline: isPlatformSuperAdmin(auth.ctx.user) }
    );
    if (!access.allowed) {
      return NextResponse.json({ error: access.reason }, { status: 403 });
    }
    db.prepare('UPDATE soc_iocs SET status = ? WHERE id = ?').run(parsed.data.status, parsed.data.iocId);
    const updated = db.prepare('SELECT * FROM soc_iocs WHERE id = ?').get(parsed.data.iocId);
    writeAuditLog({
      userId: auth.ctx.user.id,
      userEmail: auth.ctx.user.email,
      organizationId: scope.organizationId,
      departmentId: scope.departmentId,
      action: 'SOC_IOC_STATUS_UPDATED',
      resourceType: 'soc_ioc',
      resourceId: existing.id,
      details: { status: parsed.data.status },
      ipAddress: getClientIp(req),
    });
    return NextResponse.json({ ioc: updated });
  }

  if (!parsed.data.indicatorType || !parsed.data.value) {
    return NextResponse.json({ error: 'indicatorType and value are required' }, { status: 400 });
  }

  const ioc = upsertSocIoc({
    indicatorType: parsed.data.indicatorType,
    value: parsed.data.value,
    threatFamily: parsed.data.threatFamily || 'Custom-Analyst-IOC',
    severity: parsed.data.severity || 'high',
    confidenceScore: parsed.data.confidenceScore ?? 85,
    source: `analyst:${auth.ctx.user.email}`,
    tags: parsed.data.tags || [],
    notes: parsed.data.notes || '',
    organizationId: scope.organizationId,
    departmentId: scope.departmentId,
  });

  writeAuditLog({
    userId: auth.ctx.user.id,
    userEmail: auth.ctx.user.email,
    organizationId: scope.organizationId,
    departmentId: scope.departmentId,
    action: 'SOC_IOC_UPSERTED',
    resourceType: 'soc_ioc',
    resourceId: ioc.id,
    details: { type: ioc.indicator_type, value: ioc.value, severity: ioc.severity },
    ipAddress: getClientIp(req),
  });

  return NextResponse.json({ ioc }, { status: 201 });
}
