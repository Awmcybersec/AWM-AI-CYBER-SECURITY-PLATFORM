import { executeAndRecordHttp } from './http-client';
import {
  completeScanJob,
  createScanJob,
  failScanJob,
  recordEvidence,
  recordFinding,
  registerScanAbortController,
  unregisterScanAbortController,
  updateEngineHealth,
  updateScanProgress,
} from '@/lib/platform/jobs';
import { validateExecutionScope } from '@/lib/security/scope';

export interface FuzzHit {
  word: string;
  url: string;
  statusCode: number;
  sizeBytes: number;
  durationMs: number;
  contentType: string;
}

export async function runFuzzingScan(params: {
  urlTemplate: string;
  mode: 'directory' | 'file' | 'parameter' | 'vhost';
  method?: string;
  wordlist: string[];
  headers?: Record<string, string>;
  filterStatusCodes?: number[];
  excludeStatusCodes?: number[];
  minSize?: number;
  maxSize?: number;
  concurrency?: number;
  delayMs?: number;
  assetId?: string | null;
  approvalId?: string | null;
  organizationId?: string | null;
  departmentId?: string | null;
  startedBy: string;
}): Promise<{ scanId: string; totalTested: number; hits: FuzzHit[] }> {
  if (!/^https?:\/\//i.test(params.urlTemplate)) {
    throw new Error('Fuzzing urlTemplate must be an absolute HTTP or HTTPS URL.');
  }
  if (!params.urlTemplate.includes('FUZZ') && params.mode !== 'vhost') {
    throw new Error('Directory/file/parameter fuzzing requires an FUZZ placeholder in urlTemplate.');
  }
  if (params.mode === 'vhost' && !/^https?:\/\//i.test(params.urlTemplate)) {
    throw new Error('VHost fuzzing requires an absolute HTTP or HTTPS URL.');
  }
  const sampleUrl = params.urlTemplate.replace(/FUZZ/g, params.wordlist[0] || 'health');
  const scope = validateExecutionScope({
    target: sampleUrl,
    engineId: 'fuzzing',
    requiresActiveApproval: true,
    assetId: params.assetId,
    approvalId: params.approvalId,
    organizationId: params.organizationId,
  });
  if (!scope.allowed) {
    throw new Error(scope.reason || 'Fuzzing requires authorized scope and Human Approval');
  }

  const effOrgId =
    params.organizationId ||
    (scope.asset as { organization_id?: string | null } | undefined)?.organization_id ||
    'org-default-enterprise';
  const effDeptId =
    params.departmentId !== undefined
      ? params.departmentId
      : (scope.asset as { department_id?: string | null } | undefined)?.department_id ?? null;

  const words = params.wordlist.map((w) => w.trim()).filter(Boolean).slice(0, 120);
  if (words.length === 0) throw new Error('Wordlist cannot be empty');

  const scanId = createScanJob({
    assetId: scope.asset?.id,
    organizationId: effOrgId,
    departmentId: effDeptId,
    engineId: 'fuzzing',
    engineName: `AWM Fuzzing Studio (${params.mode})`,
    mode: 'active',
    targetSummary: params.urlTemplate,
    config: { mode: params.mode, count: words.length },
    startedBy: params.startedBy,
    approvalId: scope.approval?.id,
  });

  const controller = registerScanAbortController(scanId);
  const hits: FuzzHit[] = [];
  const concurrency = Math.max(1, Math.min(8, params.concurrency ?? 4));
  const delayMs = Math.max(0, Math.min(1000, params.delayMs ?? 20));
  const includeSet = params.filterStatusCodes?.length ? new Set(params.filterStatusCodes) : null;
  const excludeSet = new Set(params.excludeStatusCodes ?? [404]);

  try {
    let idx = 0;
    const worker = async () => {
      while (idx < words.length && !controller.signal.aborted) {
        const currentIdx = idx++;
        const word = words[currentIdx];
        const reqHeaders = { ...(params.headers || {}) };
        let targetUrl = params.urlTemplate;

        if (params.mode === 'vhost') {
          reqHeaders['Host'] = `${word}.${new URL(sampleUrl).hostname}`;
          targetUrl = sampleUrl;
        } else {
          targetUrl = params.urlTemplate.includes('FUZZ')
            ? params.urlTemplate.replace(/FUZZ/g, encodeURIComponent(word))
            : `${params.urlTemplate.replace(/\/$/, '')}/${encodeURIComponent(word)}`;
        }

        try {
          const ex = await executeAndRecordHttp({
            url: targetUrl,
            method: params.method || 'GET',
            headers: reqHeaders,
            assetId: scope.asset?.id,
            organizationId: effOrgId,
            departmentId: effDeptId,
            scanId,
            signal: controller.signal,
            allowLocalFixture: scope.isLocalFixture,
          });

          const statusAllowed = includeSet ? includeSet.has(ex.statusCode) : !excludeSet.has(ex.statusCode);
          const sizeAllowed =
            (params.minSize === undefined || ex.sizeBytes >= params.minSize) &&
            (params.maxSize === undefined || ex.sizeBytes <= params.maxSize);

          if (statusAllowed && sizeAllowed) {
            hits.push({
              word,
              url: targetUrl,
              statusCode: ex.statusCode,
              sizeBytes: ex.sizeBytes,
              durationMs: ex.durationMs,
              contentType: ex.contentType,
            });
          }
        } catch {
          // ignore individual timeout/abort
        }

        updateScanProgress(scanId, ((currentIdx + 1) / words.length) * 95);
        if (delayMs > 0 && !controller.signal.aborted) {
          await new Promise((r) => setTimeout(r, delayMs));
        }
      }
    };

    await Promise.all(Array.from({ length: concurrency }, () => worker()));
    if (controller.signal.aborted) throw new Error('Cancelled');

    const evId = recordEvidence({
      scanId,
      assetId: scope.asset?.id,
      organizationId: effOrgId,
      departmentId: effDeptId,
      engineId: 'fuzzing',
      evidenceType: 'fuzzing_results',
      title: `Fuzzing discovered ${hits.length} matching responses out of ${words.length} probes`,
      content: hits,
      rawExcerpt: hits
        .map((h) => `[${h.statusCode}] ${h.url} (size=${h.sizeBytes}B, ${h.durationMs}ms)`)
        .join('\n'),
    });

    for (const hit of hits) {
      if (/(backup|\.env|\.git|admin|config|sql)/i.test(hit.word) && [200, 403].includes(hit.statusCode)) {
        recordFinding({
          scanId,
          assetId: scope.asset?.id,
          organizationId: effOrgId,
          departmentId: effDeptId,
          engineId: 'fuzzing',
          title: `Discovered Sensitive Path "${hit.word}" (HTTP ${hit.statusCode})`,
          category: 'Content Discovery',
          severity: hit.statusCode === 200 ? 'medium' : 'low',
          confidence: 'confirmed',
          affectedComponent: hit.url,
          detectionMethod: `AWM Fuzzing Studio (${params.mode})`,
          evidenceId: evId,
          verificationInstructions: `Send GET ${hit.url} and inspect response status ${hit.statusCode} (${hit.sizeBytes} bytes).`,
          remediationGuidance: 'Remove exposed backup/admin/configuration paths or enforce strict authentication.',
        });
      }
    }

    completeScanJob(scanId);
    updateEngineHealth({
      engineId: 'fuzzing',
      status: 'OPERATIONAL',
      lastTestStatus: `Fuzzed ${words.length} inputs (${hits.length} hits)`,
    });

    return { scanId, totalTested: words.length, hits };
  } catch (err) {
    if (!controller.signal.aborted) {
      failScanJob(scanId, err instanceof Error ? err.message : 'Fuzzing scan failed');
    }
    throw err;
  } finally {
    unregisterScanAbortController(scanId);
  }
}
