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

const SQL_ERROR_SIGNATURES: Array<{ dbms: string; regex: RegExp }> = [
  { dbms: 'MySQL', regex: /You have an error in your SQL syntax|mysql_fetch|Warning.*mysql_/i },
  { dbms: 'PostgreSQL', regex: /PG::SyntaxError|unterminated quoted string at or near|PostgreSQL.*ERROR/i },
  { dbms: 'SQLite', regex: /SQLite\/JDBCDriver|SQLITE_ERROR|sqlite3\.OperationalError|unrecognized token:/i },
  { dbms: 'MSSQL', regex: /Microsoft OLE DB Provider for SQL Server|Unclosed quotation mark after the character string/i },
  { dbms: 'Oracle', regex: /ORA-00933|ORA-01756|Oracle.*Driver/i },
];

export interface SqliTestObservation {
  technique: 'error_based' | 'boolean_based' | 'time_based' | 'union_indicator';
  parameter: string;
  probe: string;
  indicatorMatched: boolean;
  dbmsHint: string | null;
  baselineLength: number;
  probeLength: number;
  baselineMs: number;
  probeMs: number;
  statusCode: number;
  excerpt: string;
}

export async function runSafeSqliAssessment(params: {
  targetUrl: string;
  parameter: string;
  method?: 'GET' | 'POST';
  assetId?: string | null;
  organizationId?: string | null;
  departmentId?: string | null;
  approvalId?: string | null;
  startedBy: string;
}): Promise<{ scanId: string; observations: SqliTestObservation[]; findingsCreated: number }> {
  if (!/^https?:\/\//i.test(params.targetUrl)) {
    throw new Error('SQLi targetUrl must be an absolute HTTP or HTTPS URL.');
  }
  if (!/^[A-Za-z_][A-Za-z0-9_-]{0,63}$/.test(params.parameter)) {
    throw new Error('SQLi parameter name is invalid.');
  }
  const effOrgId = params.organizationId || 'org-default-enterprise';
  const effDeptId = params.departmentId ?? null;

  const scope = validateExecutionScope({
    target: params.targetUrl,
    engineId: 'sqli',
    requiresActiveApproval: true,
    assetId: params.assetId,
    approvalId: params.approvalId,
    organizationId: effOrgId,
  });
  if (!scope.allowed) {
    throw new Error(scope.reason || 'SQL Security Studio requires authorized scope and Human Approval');
  }

  const scanId = createScanJob({
    assetId: scope.asset?.id,
    organizationId: effOrgId,
    departmentId: effDeptId,
    engineId: 'sqli',
    engineName: 'AWM SQL Security Studio',
    mode: 'active',
    targetSummary: `${params.targetUrl} (param: ${params.parameter})`,
    config: { parameter: params.parameter, nonDestructiveOnly: true },
    startedBy: params.startedBy,
    approvalId: scope.approval?.id,
  });

  const controller = registerScanAbortController(scanId);
  const observations: SqliTestObservation[] = [];
  let findingsCreated = 0;

  const buildUrl = (val: string) => {
    const u = new URL(params.targetUrl);
    u.searchParams.set(params.parameter, val);
    return u.toString();
  };

  try {
    // 1. Baseline
    const baseUrl = buildUrl('1');
    const baseline = await executeAndRecordHttp({
      url: baseUrl,
      method: params.method || 'GET',
      assetId: scope.asset?.id,
      organizationId: effOrgId,
      departmentId: effDeptId,
      scanId,
      signal: controller.signal,
      allowLocalFixture: scope.isLocalFixture,
    });
    updateScanProgress(scanId, 20);

    // 2. Error-based safe syntax probe (single quote only, zero data extraction)
    const errProbe = "1'";
    const errRes = await executeAndRecordHttp({
      url: buildUrl(errProbe),
      method: params.method || 'GET',
      assetId: scope.asset?.id,
      organizationId: effOrgId,
      departmentId: effDeptId,
      scanId,
      signal: controller.signal,
      allowLocalFixture: scope.isLocalFixture,
    });
    let matchedDbms: string | null = null;
    for (const sig of SQL_ERROR_SIGNATURES) {
      if (sig.regex.test(errRes.responseBody)) {
        matchedDbms = sig.dbms;
        break;
      }
    }
    observations.push({
      technique: 'error_based',
      parameter: params.parameter,
      probe: errProbe,
      indicatorMatched: Boolean(matchedDbms),
      dbmsHint: matchedDbms,
      baselineLength: baseline.sizeBytes,
      probeLength: errRes.sizeBytes,
      baselineMs: baseline.durationMs,
      probeMs: errRes.durationMs,
      statusCode: errRes.statusCode,
      excerpt: errRes.responseBody.slice(0, 250),
    });

    if (matchedDbms) {
      const evId = recordEvidence({
        scanId,
        assetId: scope.asset?.id,
        organizationId: effOrgId,
        departmentId: effDeptId,
        engineId: 'sqli',
        evidenceType: 'sqli_error_signature',
        title: `Error-based SQL Injection indicator (${matchedDbms}) on "${params.parameter}"`,
        content: observations[observations.length - 1],
        rawExcerpt: `Probe: ${errProbe}\nDBMS Fingerprint: ${matchedDbms}\nResponse (${errRes.statusCode}): ${errRes.responseBody.slice(0, 300)}`,
      });
      const res = recordFinding({
        scanId,
        assetId: scope.asset?.id,
        organizationId: effOrgId,
        departmentId: effDeptId,
        engineId: 'sqli',
        title: `Error-Based SQL Injection Indicator (${matchedDbms}) in "${params.parameter}"`,
        category: 'SQL Injection',
        severity: 'critical',
        confidence: 'confirmed',
        affectedComponent: `${new URL(params.targetUrl).pathname}?${params.parameter}=`,
        detectionMethod: 'Non-Destructive SQL Syntax Error Differential',
        evidenceId: evId,
        verificationInstructions: `Replay GET ${buildUrl(errProbe)} and verify SQL syntax error signature (${matchedDbms}).`,
        remediationGuidance: 'Use parameterized queries / prepared statements and suppress verbose database error messages.',
      });
      if (!res.deduplicated) findingsCreated++;
    }
    updateScanProgress(scanId, 45);

    // 3. Boolean-based differential probe
    const trueRes = await executeAndRecordHttp({
      url: buildUrl('1 AND 1=1'),
      method: params.method || 'GET',
      assetId: scope.asset?.id,
      organizationId: effOrgId,
      departmentId: effDeptId,
      scanId,
      signal: controller.signal,
      allowLocalFixture: scope.isLocalFixture,
    });
    const falseRes = await executeAndRecordHttp({
      url: buildUrl('1 AND 1=2'),
      method: params.method || 'GET',
      assetId: scope.asset?.id,
      organizationId: effOrgId,
      departmentId: effDeptId,
      scanId,
      signal: controller.signal,
      allowLocalFixture: scope.isLocalFixture,
    });
    const booleanDiff =
      trueRes.statusCode === 200 &&
      falseRes.statusCode === 200 &&
      Math.abs(trueRes.sizeBytes - falseRes.sizeBytes) > 25 &&
      trueRes.responseBody !== falseRes.responseBody;

    observations.push({
      technique: 'boolean_based',
      parameter: params.parameter,
      probe: '1 AND 1=1 vs 1 AND 1=2',
      indicatorMatched: booleanDiff,
      dbmsHint: matchedDbms,
      baselineLength: trueRes.sizeBytes,
      probeLength: falseRes.sizeBytes,
      baselineMs: trueRes.durationMs,
      probeMs: falseRes.durationMs,
      statusCode: falseRes.statusCode,
      excerpt: `True len=${trueRes.sizeBytes}B vs False len=${falseRes.sizeBytes}B`,
    });

    if (booleanDiff) {
      const evId = recordEvidence({
        scanId,
        assetId: scope.asset?.id,
        organizationId: effOrgId,
        departmentId: effDeptId,
        engineId: 'sqli',
        evidenceType: 'sqli_boolean_diff',
        title: `Boolean differential SQLi indicator on "${params.parameter}"`,
        content: { trueLen: trueRes.sizeBytes, falseLen: falseRes.sizeBytes },
        rawExcerpt: `1 AND 1=1 -> ${trueRes.sizeBytes}B\n1 AND 1=2 -> ${falseRes.sizeBytes}B`,
      });
      const res = recordFinding({
        scanId,
        assetId: scope.asset?.id,
        organizationId: effOrgId,
        departmentId: effDeptId,
        engineId: 'sqli',
        title: `Boolean-Based SQL Injection Differential in "${params.parameter}"`,
        category: 'SQL Injection',
        severity: 'critical',
        confidence: 'firm',
        affectedComponent: `${new URL(params.targetUrl).pathname}?${params.parameter}=`,
        detectionMethod: 'Boolean True/False Response Length Differential',
        evidenceId: evId,
        verificationInstructions: `Compare responses between ${buildUrl('1 AND 1=1')} and ${buildUrl('1 AND 1=2')}.`,
        remediationGuidance: 'Replace concatenated SQL predicates with bound query parameters and strict integer/type validation.',
      });
      if (!res.deduplicated) findingsCreated++;
    }
    updateScanProgress(scanId, 75);

    // 4. Time-based differential check (safe bounded latency probe)
    const timeRes = await executeAndRecordHttp({
      url: buildUrl('1 AND SLEEP(1)'),
      method: params.method || 'GET',
      assetId: scope.asset?.id,
      organizationId: effOrgId,
      departmentId: effDeptId,
      scanId,
      signal: controller.signal,
      allowLocalFixture: scope.isLocalFixture,
    });
    const timeDelta = timeRes.durationMs - baseline.durationMs;
    const timeMatched = timeDelta >= 350;

    observations.push({
      technique: 'time_based',
      parameter: params.parameter,
      probe: '1 AND SLEEP(1)',
      indicatorMatched: timeMatched,
      dbmsHint: matchedDbms,
      baselineLength: baseline.sizeBytes,
      probeLength: timeRes.sizeBytes,
      baselineMs: baseline.durationMs,
      probeMs: timeRes.durationMs,
      statusCode: timeRes.statusCode,
      excerpt: `Baseline ${baseline.durationMs}ms vs Probe ${timeRes.durationMs}ms (delta +${timeDelta}ms)`,
    });

    if (timeMatched) {
      const evId = recordEvidence({
        scanId,
        assetId: scope.asset?.id,
        organizationId: effOrgId,
        departmentId: effDeptId,
        engineId: 'sqli',
        evidenceType: 'sqli_time_diff',
        title: `Time-based SQLi latency differential (+${timeDelta}ms) on "${params.parameter}"`,
        content: { baselineMs: baseline.durationMs, probeMs: timeRes.durationMs, deltaMs: timeDelta },
        rawExcerpt: `Baseline: ${baseline.durationMs}ms | Probe: ${timeRes.durationMs}ms`,
      });
      const res = recordFinding({
        scanId,
        assetId: scope.asset?.id,
        organizationId: effOrgId,
        departmentId: effDeptId,
        engineId: 'sqli',
        title: `Time-Based SQL Injection Latency Indicator in "${params.parameter}"`,
        category: 'SQL Injection',
        severity: 'high',
        confidence: 'tentative',
        affectedComponent: `${new URL(params.targetUrl).pathname}?${params.parameter}=`,
        detectionMethod: 'Safe Bounded Timing Differential Probe',
        evidenceId: evId,
        verificationInstructions: `Repeat timing comparison between baseline and delay probe to confirm reproducibility.`,
        remediationGuidance: 'Use parameterized SQL queries and strict input validation.',
      });
      if (!res.deduplicated) findingsCreated++;
    }

    completeScanJob(scanId);
    updateEngineHealth({
      engineId: 'sqli',
      status: 'OPERATIONAL',
      lastTestStatus: `Safe SQLi checks completed (${findingsCreated} findings, non-destructive)`,
    });

    return { scanId, observations, findingsCreated };
  } catch (err) {
    if (!controller.signal.aborted) {
      failScanJob(scanId, err instanceof Error ? err.message : 'SQLi check failed');
    }
    throw err;
  } finally {
    unregisterScanAbortController(scanId);
  }
}
