import { NextRequest, NextResponse } from 'next/server';
import { requireAuth } from '@/lib/auth';
import { getDb } from '@/lib/db';
import { AI_SOC_AGENTS, getSocCapabilityMatrix } from '@/lib/soc/ai-soc-agents';
import { filterTenantRows, getTenantScope } from '@/lib/tenant/rbac';
import type {
  SocAlertRecord,
  SocCollectorRecord,
  SocDetectionRuleRecord,
  SocEventRecord,
  SocIncidentRecord,
  SocIocRecord,
  SocResponseActionRecord,
} from '@/lib/types';

export async function GET(req: NextRequest) {
  const auth = requireAuth(req, 'viewer');
  if (auth.errorResponse) return auth.errorResponse;

  const scope = getTenantScope(auth.ctx.user);
  const db = getDb();

  const collectors = filterTenantRows(
    auth.ctx.user,
    db
      .prepare("SELECT * FROM soc_collectors WHERE organization_id = ? OR organization_id = 'platform' ORDER BY created_at DESC")
      .all(scope.organizationId) as SocCollectorRecord[],
    { allowPlatformBaseline: true }
  );
  const detectionRules = filterTenantRows(
    auth.ctx.user,
    db
      .prepare("SELECT * FROM soc_detection_rules WHERE organization_id = ? OR organization_id = 'platform' ORDER BY hit_count DESC, severity ASC")
      .all(scope.organizationId) as SocDetectionRuleRecord[],
    { allowPlatformBaseline: true }
  );
  const allTenantEvents = filterTenantRows(
    auth.ctx.user,
    db
      .prepare('SELECT * FROM soc_events WHERE organization_id = ? ORDER BY timestamp DESC LIMIT 500')
      .all(scope.organizationId) as SocEventRecord[]
  );
  const recentEvents = allTenantEvents.slice(0, 30);

  const allTenantAlerts = filterTenantRows(
    auth.ctx.user,
    db
      .prepare('SELECT * FROM soc_alerts WHERE organization_id = ? ORDER BY created_at DESC LIMIT 200')
      .all(scope.organizationId) as SocAlertRecord[]
  );
  const alerts = allTenantAlerts.slice(0, 40);

  const allTenantIncidents = filterTenantRows(
    auth.ctx.user,
    db
      .prepare('SELECT * FROM soc_incidents WHERE organization_id = ? ORDER BY updated_at DESC LIMIT 100')
      .all(scope.organizationId) as SocIncidentRecord[]
  );
  const incidents = allTenantIncidents.slice(0, 25);

  const allTenantIocs = filterTenantRows(
    auth.ctx.user,
    db
      .prepare("SELECT * FROM soc_iocs WHERE organization_id = ? OR organization_id = 'platform' ORDER BY hit_count DESC, last_seen DESC LIMIT 150")
      .all(scope.organizationId) as SocIocRecord[],
    { allowPlatformBaseline: true }
  );
  const iocs = allTenantIocs.slice(0, 50);

  const allTenantResponses = filterTenantRows(
    auth.ctx.user,
    db
      .prepare('SELECT * FROM soc_response_actions WHERE organization_id = ? ORDER BY created_at DESC LIMIT 100')
      .all(scope.organizationId) as SocResponseActionRecord[]
  );
  const responseActions = allTenantResponses.slice(0, 30);

  const totalEvents = allTenantEvents.length;
  const activeAlerts = allTenantAlerts.filter((a) => a.status !== 'resolved' && a.status !== 'false_positive').length;
  const criticalIncidents = allTenantIncidents.filter(
    (i) => i.status !== 'closed' && (i.severity === 'critical' || i.severity === 'high')
  ).length;
  const activeIocs = allTenantIocs.filter((i) => i.status === 'active').length;
  const pendingResponses = allTenantResponses.filter((r) => r.status === 'pending_approval').length;

  const mitreMap = new Map<string, { mitre_technique: string; mitre_tactic: string; hits: number; rule_count: number }>();
  for (const r of detectionRules) {
    const key = `${r.mitre_technique}::${r.mitre_tactic}`;
    const cur = mitreMap.get(key) || {
      mitre_technique: r.mitre_technique,
      mitre_tactic: r.mitre_tactic,
      hits: 0,
      rule_count: 0,
    };
    cur.rule_count += 1;
    mitreMap.set(key, cur);
  }
  for (const al of allTenantAlerts) {
    if (al.mitre_technique && al.mitre_tactic) {
      const key = `${al.mitre_technique}::${al.mitre_tactic}`;
      const cur = mitreMap.get(key) || {
        mitre_technique: al.mitre_technique,
        mitre_tactic: al.mitre_tactic,
        hits: 0,
        rule_count: 0,
      };
      cur.hits += 1;
      mitreMap.set(key, cur);
    }
  }
  const mitreCoverage = Array.from(mitreMap.values()).sort(
    (a, b) => b.hits - a.hits || a.mitre_technique.localeCompare(b.mitre_technique)
  );

  const pentestCrossCorrelations = allTenantAlerts
    .filter((a) => a.linked_finding_ids_json && a.linked_finding_ids_json !== '[]')
    .slice(0, 20)
    .map((a) => ({
      id: a.id,
      title: a.title,
      severity: a.severity,
      status: a.status,
      linked_finding_ids_json: a.linked_finding_ids_json,
      created_at: a.created_at,
    }));

  return NextResponse.json({
    metrics: {
      totalEvents,
      activeAlerts,
      criticalIncidents,
      activeIocs,
      pendingResponses,
      collectorCount: collectors.length,
      operationalCollectors: collectors.filter((c) => c.status === 'OPERATIONAL').length,
      enabledRules: detectionRules.filter((r) => r.enabled === 1).length,
      totalRules: detectionRules.length,
    },
    collectors,
    detectionRules,
    recentEvents,
    alerts,
    incidents,
    iocs,
    responseActions,
    mitreCoverage,
    pentestCrossCorrelations,
    aiAgents: AI_SOC_AGENTS,
    capabilityMatrix: getSocCapabilityMatrix(scope.organizationId),
  });
}
