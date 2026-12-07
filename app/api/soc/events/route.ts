import { NextRequest, NextResponse } from 'next/server';
import { z } from 'zod';
import { getClientIp, requireAuth } from '@/lib/auth';
import { writeAuditLog } from '@/lib/platform/jobs';
import { runDetectionAndCorrelationEngine } from '@/lib/soc/detection-and-correlation';
import { executeThreatHunt } from '@/lib/soc/intel-hunting-forensics';
import { ingestSocEvents } from '@/lib/soc/normalization';
import { toSafePublicError } from '@/lib/security/errors';
import { getEngineErrorStatus, getTenantScope } from '@/lib/tenant/rbac';
import type { SocSourceType } from '@/lib/types';

const SingleEventSchema = z.object({
  collectorId: z.string().optional(),
  engagementId: z.string().optional(),
  sourceType: z
    .enum([
      'windows_event',
      'sysmon',
      'linux_auth',
      'linux_syslog',
      'firewall',
      'dns',
      'web_access',
      'database',
      'cloud_audit',
      'kubernetes',
      'edr',
      'application',
      'json_stream',
    ])
    .optional(),
  rawLog: z.union([z.string().min(1).max(16000), z.record(z.string(), z.unknown())]),
  timestamp: z.string().optional(),
  isTestData: z.boolean().optional(),
});

const IngestBatchSchema = z.object({
  collectorId: z.string().optional(),
  engagementId: z.string().optional(),
  sourceType: z
    .enum([
      'windows_event',
      'sysmon',
      'linux_auth',
      'linux_syslog',
      'firewall',
      'dns',
      'web_access',
      'database',
      'cloud_audit',
      'kubernetes',
      'edr',
      'application',
      'json_stream',
    ])
    .optional(),
  rawLinesText: z.string().max(150000).optional(),
  events: z.array(SingleEventSchema).max(200).optional(),
  retentionDays: z.number().int().min(1).max(365).optional(),
  isTestData: z.boolean().optional(),
  runDetection: z.boolean().default(true),
});

export async function GET(req: NextRequest) {
  const auth = requireAuth(req, 'viewer');
  if (auth.errorResponse) return auth.errorResponse;

  const scope = getTenantScope(auth.ctx.user);
  const { searchParams } = new URL(req.url);
  const result = executeThreatHunt({
    text: searchParams.get('text') || undefined,
    host: searchParams.get('host') || undefined,
    user_name: searchParams.get('user_name') || undefined,
    src_ip: searchParams.get('src_ip') || undefined,
    domain: searchParams.get('domain') || undefined,
    process_name: searchParams.get('process_name') || undefined,
    severity: searchParams.get('severity') || undefined,
    mitre_technique: searchParams.get('mitre_technique') || undefined,
    category: searchParams.get('category') || undefined,
    timeFrom: searchParams.get('timeFrom') || undefined,
    timeTo: searchParams.get('timeTo') || undefined,
    limit: searchParams.get('limit') ? Number(searchParams.get('limit')) : 100,
    organizationId: scope.organizationId,
    departmentIds: scope.isOrgAdmin ? null : scope.departmentIds,
  });

  return NextResponse.json(result);
}

export async function POST(req: NextRequest) {
  const auth = requireAuth(req, 'analyst');
  if (auth.errorResponse) return auth.errorResponse;

  const scope = getTenantScope(auth.ctx.user);
  const body = await req.json().catch(() => null);
  const parsed = IngestBatchSchema.safeParse(body);
  if (!parsed.success) {
    return NextResponse.json({ error: 'Invalid log ingestion payload' }, { status: 400 });
  }

  const batch: Array<{
    collectorId?: string;
    engagementId?: string;
    organizationId?: string;
    departmentId?: string | null;
    sourceType?: SocSourceType;
    rawLog: string | Record<string, unknown>;
    timestamp?: string;
    isTestData?: boolean;
  }> = [];

  if (parsed.data.events && parsed.data.events.length > 0) {
    for (const ev of parsed.data.events) {
      batch.push({
        collectorId: ev.collectorId || parsed.data.collectorId,
        engagementId: ev.engagementId || parsed.data.engagementId,
        organizationId: scope.organizationId,
        departmentId: scope.departmentId,
        sourceType: ev.sourceType || parsed.data.sourceType,
        rawLog: ev.rawLog,
        timestamp: ev.timestamp,
        isTestData: ev.isTestData ?? parsed.data.isTestData,
      });
    }
  }

  if (parsed.data.rawLinesText) {
    const lines = parsed.data.rawLinesText
      .split(/\r?\n/)
      .map((l) => l.trim())
      .filter(Boolean)
      .slice(0, 200);
    for (const line of lines) {
      batch.push({
        collectorId: parsed.data.collectorId,
        engagementId: parsed.data.engagementId,
        organizationId: scope.organizationId,
        departmentId: scope.departmentId,
        sourceType: parsed.data.sourceType,
        rawLog: line,
        isTestData: parsed.data.isTestData,
      });
    }
  }

  if (batch.length === 0) {
    return NextResponse.json({ error: 'Provide events array or rawLinesText to ingest' }, { status: 400 });
  }

  try {
    const ingested = ingestSocEvents({
      events: batch,
      defaultCollectorId: parsed.data.collectorId,
      defaultEngagementId: parsed.data.engagementId,
      organizationId: scope.organizationId,
      departmentId: scope.departmentId,
      retentionDays: parsed.data.retentionDays,
      isTestData: parsed.data.isTestData,
    });

    const detection = parsed.data.runDetection
      ? runDetectionAndCorrelationEngine(ingested.ingestedEvents, {
          organizationId: scope.organizationId,
          departmentId: scope.departmentId,
        })
      : { evaluatedEvents: 0, alertsTriggered: [], newAlertsCount: 0, mitreTechniquesMatched: [] };

    writeAuditLog({
      userId: auth.ctx.user.id,
      userEmail: auth.ctx.user.email,
      organizationId: scope.organizationId,
      departmentId: scope.departmentId,
      action: 'SOC_EVENTS_INGESTED',
      resourceType: 'soc_event',
      details: {
        ingestedCount: ingested.ingestedEvents.length,
        iocHitCount: ingested.iocHitCount,
        newAlertsCount: detection.newAlertsCount,
        isTestData: Boolean(parsed.data.isTestData),
      },
      ipAddress: getClientIp(req),
    });

    return NextResponse.json({
      ingestedCount: ingested.ingestedEvents.length,
      ingestedEvents: ingested.ingestedEvents,
      iocHitCount: ingested.iocHitCount,
      detection,
    });
  } catch (err) {
    return NextResponse.json(
      { error: toSafePublicError(err, 'Log ingestion failed', 'soc_ingest_error') },
      { status: getEngineErrorStatus(err) }
    );
  }
}
