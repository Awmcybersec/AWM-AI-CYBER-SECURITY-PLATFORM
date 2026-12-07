import crypto from 'node:crypto';
import { getDb } from '@/lib/db';
import { isLocalFixtureUrl } from '@/lib/security/scope';
import type { CpMonitoringJobRecord, CpProtectedAssetRecord } from '@/lib/types';
import {
  evaluateTelemetryWithNativeEngines,
  markCpEngineExecution,
  runApiProtectionCheck,
  runEmailSecurityAnalysis,
  runWebsiteProtectionCheck,
  syncCpEngineCatalog,
} from './engines';
import {
  recomputeAssetProtectionStatus,
  recordCpTelemetryAndAlerts,
  sweepStaleHeartbeats,
} from './service';

declare global {
  var __awmCpMonitorTimer: NodeJS.Timeout | undefined;
  var __awmCpMonitorInitialized: boolean | undefined;
  var __awmCpMonitorTickRunning: boolean | undefined;
  var __awmCpMonitorStats:
    | {
        startedAt: string;
        intervalMs: number;
        tickCount: number;
        lastTickAt: string | null;
        lastResult: { sweptOffline: number; executedJobs: number; errors: number } | null;
      }
    | undefined;
}

export function getCpMonitorStatus() {
  return {
    initialized: Boolean(globalThis.__awmCpMonitorInitialized),
    running: Boolean(globalThis.__awmCpMonitorTickRunning),
    startedAt: globalThis.__awmCpMonitorStats?.startedAt || null,
    intervalMs: globalThis.__awmCpMonitorStats?.intervalMs || Math.max(15_000, Number(process.env.AWM_CP_MONITOR_TICK_MS || 45_000)),
    tickCount: globalThis.__awmCpMonitorStats?.tickCount || 0,
    lastTickAt: globalThis.__awmCpMonitorStats?.lastTickAt || null,
    lastResult: globalThis.__awmCpMonitorStats?.lastResult || null,
  };
}

export async function runCpMonitorTick(): Promise<{
  sweptOffline: number;
  executedJobs: number;
  errors: number;
}> {
  if (globalThis.__awmCpMonitorTickRunning) {
    return { sweptOffline: 0, executedJobs: 0, errors: 0 };
  }
  globalThis.__awmCpMonitorTickRunning = true;

  try {
    syncCpEngineCatalog();
    const { offlinedCount } = sweepStaleHeartbeats();
    const db = getDb();
    const nowIso = new Date().toISOString();

    const dueJobs = db
      .prepare(
        `SELECT * FROM cp_monitoring_jobs
         WHERE status IN ('scheduled', 'completed')
           AND next_run_at <= ?
         ORDER BY next_run_at ASC
         LIMIT 10`
      )
      .all(nowIso) as unknown as CpMonitoringJobRecord[];

    let executedJobs = 0;
    let errors = 0;

    for (const job of dueJobs) {
      const asset = db.prepare('SELECT * FROM cp_protected_assets WHERE id = ?').get(job.asset_id) as
        | CpProtectedAssetRecord
        | undefined;
      if (!asset) {
        db.prepare("UPDATE cp_monitoring_jobs SET status = 'cancelled', updated_at = ? WHERE id = ?").run(nowIso, job.id);
        continue;
      }

      db.prepare("UPDATE cp_monitoring_jobs SET status = 'running', updated_at = ? WHERE id = ?").run(nowIso, job.id);

      try {
        const prevBaseline = asset.baseline_json ? JSON.parse(asset.baseline_json) : {};
        let summary = '';
        let findings: ReturnType<typeof evaluateTelemetryWithNativeEngines> = [];
        let nextBaseline: Record<string, unknown> = { ...prevBaseline };

        if (job.job_type === 'continuous_web_check') {
          const res = await runWebsiteProtectionCheck({
            url: asset.target_value,
            previousBodySha256: typeof prevBaseline.bodySha256 === 'string' ? prevBaseline.bodySha256 : null,
            allowLocalFixture: asset.environment === 'local_fixture' || isLocalFixtureUrl(asset.target_value),
            organizationId: asset.organization_id,
            departmentId: asset.department_id,
          });
          findings = res.findings;
          nextBaseline = {
            statusCode: res.statusCode,
            latencyMs: res.latencyMs,
            bodySha256: res.bodySha256,
            missingSecurityHeaders: res.missingSecurityHeaders,
            tls: res.tls,
            checkedAt: nowIso,
          };
          summary = `24/7 Web check HTTP=${res.statusCode ?? 'ERR'} findings=${findings.length}`;
        } else if (job.job_type === 'continuous_api_check') {
          const res = await runApiProtectionCheck({
            url: asset.target_value,
            allowLocalFixture: asset.environment === 'local_fixture' || isLocalFixtureUrl(asset.target_value),
            organizationId: asset.organization_id,
            departmentId: asset.department_id,
          });
          findings = res.findings;
          nextBaseline = {
            statusCode: res.statusCode,
            latencyMs: res.latencyMs,
            hasRateLimitHeaders: res.hasRateLimitHeaders,
            checkedAt: nowIso,
          };
          summary = `24/7 API check HTTP=${res.statusCode ?? 'ERR'} findings=${findings.length}`;
        } else if (job.job_type === 'continuous_dns_email') {
          const domain = asset.target_value.includes('@') ? asset.target_value.split('@')[1] : asset.target_value;
          const res = await runEmailSecurityAnalysis({ domain, checkLiveDns: true });
          findings = res.findings;
          nextBaseline = { domain, spfRecord: res.spfRecord, dmarcRecord: res.dmarcRecord, checkedAt: nowIso };
          summary = `24/7 Email/DNS check ${domain}: findings=${findings.length}`;
        } else {
          summary = `Heartbeat watch verified at ${nowIso}`;
        }

        const baselineJsonStr = JSON.stringify(nextBaseline);
        const baselineSha = crypto.createHash('sha256').update(baselineJsonStr).digest('hex');

        if (job.job_type !== 'agent_heartbeat_watch') {
          db.prepare('UPDATE cp_protected_assets SET baseline_json = ?, baseline_sha256 = ?, last_checked_at = ?, updated_at = ? WHERE id = ?')
            .run(baselineJsonStr, baselineSha, nowIso, nowIso, asset.id);

          recordCpTelemetryAndAlerts({
            organizationId: asset.organization_id,
            departmentId: asset.department_id,
            assetId: asset.id,
            agentId: asset.agent_id,
            engineId: findings[0]?.engineId || 'cp_policy_compliance_evaluator',
            sourceType: 'continuous_monitor',
            eventCategory: job.job_type,
            severity: findings.some((f) => f.severity === 'CRITICAL')
              ? 'CRITICAL'
              : findings.some((f) => f.severity === 'HIGH')
                ? 'HIGH'
                : findings.length > 0
                  ? 'MEDIUM'
                  : 'INFO',
            summary,
            payload: nextBaseline,
            findings,
            isSyntheticFixture: asset.environment === 'local_fixture',
          });
          recomputeAssetProtectionStatus(asset.id);
        }

        const nextRun = new Date(Date.now() + Math.max(30, job.schedule_interval_sec) * 1000).toISOString();
        db.prepare(`
          UPDATE cp_monitoring_jobs
          SET status = 'completed',
              last_run_at = ?,
              next_run_at = ?,
              run_count = run_count + 1,
              last_summary = ?,
              last_error = NULL,
              updated_at = ?
          WHERE id = ?
        `).run(nowIso, nextRun, summary, nowIso, job.id);

        markCpEngineExecution({ engineId: 'cp_policy_compliance_evaluator', executionStatus: 'COMPLETED' });
        executedJobs++;
      } catch (err) {
        errors++;
        const nextRun = new Date(Date.now() + Math.max(60, job.schedule_interval_sec) * 1000).toISOString();
        db.prepare(`
          UPDATE cp_monitoring_jobs
          SET status = 'failed',
              last_run_at = ?,
              next_run_at = ?,
              last_error = ?,
              updated_at = ?
          WHERE id = ?
        `).run(nowIso, nextRun, err instanceof Error ? err.message : 'Monitoring check failed', nowIso, job.id);
      }
    }

    const result = { sweptOffline: offlinedCount, executedJobs, errors };
    if (globalThis.__awmCpMonitorStats) {
      globalThis.__awmCpMonitorStats.tickCount += 1;
      globalThis.__awmCpMonitorStats.lastTickAt = new Date().toISOString();
      globalThis.__awmCpMonitorStats.lastResult = result;
    }
    return result;
  } finally {
    globalThis.__awmCpMonitorTickRunning = false;
  }
}

export function initCpMonitorWorker() {
  if (globalThis.__awmCpMonitorInitialized) return;
  globalThis.__awmCpMonitorInitialized = true;

  try {
    const db = getDb();
    syncCpEngineCatalog();
    // Recover any jobs left in 'running' state across process restarts
    db.prepare(
      `UPDATE cp_monitoring_jobs
       SET status = 'scheduled',
           last_error = 'Recovered interrupted monitoring run after server restart',
           updated_at = ?
       WHERE status = 'running'`
    ).run(new Date().toISOString());
  } catch {
    // ignore if db not ready yet
  }

  const intervalMs = Math.max(15_000, Number(process.env.AWM_CP_MONITOR_TICK_MS || 45_000));
  globalThis.__awmCpMonitorStats = {
    startedAt: new Date().toISOString(),
    intervalMs,
    tickCount: 0,
    lastTickAt: null,
    lastResult: null,
  };
  const timer = setInterval(() => {
    void runCpMonitorTick();
  }, intervalMs);
  if (typeof timer.unref === 'function') timer.unref();
  globalThis.__awmCpMonitorTimer = timer;
}
