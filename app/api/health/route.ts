import { NextRequest, NextResponse } from 'next/server';
import { getAuthContext } from '@/lib/auth';
import { getDb, verifyDatabaseIntegrity } from '@/lib/db';
import { getActiveScanCount, MAX_CONCURRENT_SCANS, verifyAuditLogChain } from '@/lib/platform/jobs';
import { getTelecomKeyStatus } from '@/lib/telecom/service';
import { getCpMonitorStatus, initCpMonitorWorker } from '@/lib/cp/monitor-worker';

const START_TIME_MS = Date.now();

export async function GET(req: NextRequest) {
  initCpMonitorWorker();
  const authCtx = getAuthContext(req);
  const basePayload = {
    ok: true,
    status: 'healthy',
    service: 'awm-cyber-platform',
    timestamp: new Date().toISOString(),
  };

  if (!authCtx || !['admin', 'lead_analyst'].includes(authCtx.user.role)) {
    return NextResponse.json(basePayload);
  }

  const db = getDb();
  const orgId = authCtx.user.organization_id || 'org-default-enterprise';
  const integrity = verifyDatabaseIntegrity();
  const auditChain = verifyAuditLogChain();
  const keyStatus = getTelecomKeyStatus();
  const enginesRow = db.prepare('SELECT COUNT(*) as cnt FROM engine_health').get() as { cnt: number };
  const cpEnginesRow = db.prepare('SELECT COUNT(*) as cnt FROM cp_engine_health').get() as { cnt: number };
  const activeDbRow = db
    .prepare("SELECT COUNT(*) as cnt FROM scan_jobs WHERE organization_id = ? AND status IN ('running', 'queued')")
    .get(orgId) as { cnt: number };
  const runtimes = db
    .prepare("SELECT id, name, runtime_type, status FROM execution_runtimes WHERE organization_id IN ('platform', ?)")
    .all(orgId) as Array<{ id: string; name: string; runtime_type: string; status: string }>;

  return NextResponse.json({
    ...basePayload,
    ok: integrity.ok && auditChain.valid,
    status: integrity.ok && auditChain.valid ? 'healthy' : 'degraded',
    dbIntegrity: integrity.ok ? 'ok' : integrity.result,
    schemaVersion: integrity.schemaVersion,
    auditChainValid: auditChain.valid,
    auditChainChecked: auditChain.checked,
    secretKeyConfigured: keyStatus.configured,
    secretKeyVersion: keyStatus.activeVersion,
    mailWebhookConfigured: Boolean(process.env.AWM_MAIL_WEBHOOK_URL?.trim()),
    registeredEngines: enginesRow.cnt,
    registeredCpEngines: cpEnginesRow.cnt,
    cyberProtectionDaemon: getCpMonitorStatus(),
    activeScanWorkers: getActiveScanCount(),
    activeScansInDb: activeDbRow.cnt,
    maxConcurrentScans: MAX_CONCURRENT_SCANS,
    runtimes,
    uptimeSeconds: Math.floor((Date.now() - START_TIME_MS) / 1000),
  });
}
