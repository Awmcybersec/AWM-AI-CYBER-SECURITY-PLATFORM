import fs from 'node:fs';
import {
  completeScanJob,
  createScanJob,
  failScanJob,
  recordEvidence,
  recordFinding,
  updateEngineHealth,
} from '@/lib/platform/jobs';
import { getEngagementById, recordDiscoveredAsset, validateEngagementTarget } from '@/lib/intelligence/assets-and-paths';
import { resolveWorkspaceFilePath } from '@/lib/runtime/local-executor';
import { runStructuredToolAndWait } from '@/lib/runtime/manager';
import { validateExecutionScope } from '@/lib/security/scope';
import { parseFfufJson, parseGobusterText, parseNmapXml, parseNucleiJsonl } from './parsers';
import type { PortScanResult } from '@/lib/engines/network';

function resolveAdapterContext(params: {
  engagementId?: string | null;
  organizationId?: string | null;
  departmentId?: string | null;
}) {
  const effOrgId = params.organizationId || 'org-default-enterprise';
  const effDeptId = params.departmentId ?? null;
  const resolvedEngagementId =
    params.engagementId ||
    getEngagementById(null, effOrgId)?.id ||
    (effOrgId === 'org-default-enterprise' ? 'engagement-local-lab' : undefined);
  const workspaceKey = resolvedEngagementId || `org-${effOrgId}`;
  return { effOrgId, effDeptId, resolvedEngagementId, workspaceKey };
}

export async function runNmapViaRuntime(params: {
  runtimeId: string;
  engagementId?: string;
  organizationId?: string | null;
  departmentId?: string | null;
  targetHost: string;
  profile: 'quick' | 'web' | 'database' | 'custom';
  customPorts?: number[];
  assetId?: string | null;
  approvalId?: string | null;
  startedBy: string;
}): Promise<{
  scanId: string;
  host: string;
  resolvedIps: string[];
  results: PortScanResult[];
  capabilityNote: string;
  rawOutput: string;
  pid: number | null;
  exitCode: number | null;
  runtimeUsed: string;
}> {
  const cleanHost = params.targetHost.replace(/^https?:\/\//i, '').split('/')[0].split(':')[0].trim();
  const { effOrgId, effDeptId, resolvedEngagementId, workspaceKey } = resolveAdapterContext(params);

  if (resolvedEngagementId) {
    const engCheck = validateEngagementTarget(resolvedEngagementId, cleanHost, effOrgId);
    if (!engCheck.allowed) throw new Error(engCheck.reason);
  }

  const scope = validateExecutionScope({
    target: cleanHost,
    engineId: 'network',
    requiresActiveApproval: true,
    assetId: params.assetId,
    approvalId: params.approvalId,
    organizationId: effOrgId,
  });
  if (!scope.allowed) throw new Error(scope.reason || 'Nmap execution requires authorized asset and approval');

  const portMap: Record<string, string> = {
    quick: '21,22,80,443,3000,3306,5432,6379,8080,8443',
    web: '80,443,3000,3001,5000,8000,8080,8443,8888,9000',
    database: '1433,1521,3306,5432,6379,9200,27017',
  };
  const portsArg =
    params.profile === 'custom' && params.customPorts?.length
      ? params.customPorts.filter((p) => p >= 1 && p <= 65535).slice(0, 100).join(',')
      : portMap[params.profile] || portMap.quick;

  const scanId = createScanJob({
    assetId: scope.asset?.id,
    engagementId: resolvedEngagementId ?? null,
    organizationId: effOrgId,
    departmentId: effDeptId,
    engineId: 'network',
    engineName: `Nmap External Discovery (${params.profile})`,
    mode: 'active',
    targetSummary: cleanHost,
    config: { runtimeId: params.runtimeId, binary: 'nmap', portsArg },
    startedBy: params.startedBy,
    approvalId: scope.approval?.id,
  });

  try {
    const execRec = await runStructuredToolAndWait({
      engagementId: workspaceKey,
      organizationId: effOrgId,
      departmentId: effDeptId,
      runtimeId: params.runtimeId,
      userEmail: params.startedBy,
      binary: 'nmap',
      args: ['-sT', '-sV', '--version-light', '-Pn', '-p', portsArg, '-oX', '-', cleanHost],
      timeoutMs: 90_000,
    });

    if (execRec.status === 'cancelled') {
      throw new Error('Cancelled');
    }
    if (execRec.status === 'failed' && !execRec.stdout_log.includes('<nmaprun')) {
      throw new Error(execRec.stderr_log || `nmap exited with code ${execRec.exit_code}`);
    }

    const parsedHosts = parseNmapXml(execRec.stdout_log);
    const first = parsedHosts[0];
    const resolvedIps = first ? first.addresses.map((a) => a.addr) : [];
    const results: PortScanResult[] = (first?.ports || []).map((p) => ({
      port: p.port,
      protocol: 'tcp',
      state: p.state === 'open' ? 'open' : p.state === 'filtered' ? 'timeout' : 'closed',
      serviceEstimate: p.service,
      confidence: p.product || p.version ? 'confirmed' : 'estimate',
      banner: p.banner,
      latencyMs: execRec.duration_ms ? Math.max(1, Math.round(execRec.duration_ms / Math.max(1, first.ports.length))) : 10,
    }));

    if (resolvedEngagementId) {
      recordDiscoveredAsset({
        engagementId: resolvedEngagementId,
        organizationId: effOrgId,
        departmentId: effDeptId,
        scanId,
        assetType: 'host',
        value: cleanHost,
        metadata: { resolvedIps, osMatches: first?.osMatches || [] },
        sourceEngine: 'nmap',
      });

      for (const r of results.filter((p) => p.state === 'open')) {
        recordDiscoveredAsset({
          engagementId: resolvedEngagementId,
          organizationId: effOrgId,
          departmentId: effDeptId,
          scanId,
          assetType: 'port',
          value: `${r.port}/${r.protocol}`,
          parentValue: cleanHost,
          metadata: { service: r.serviceEstimate, banner: r.banner },
          sourceEngine: 'nmap',
        });
      }
    }

    const evId = recordEvidence({
      scanId,
      assetId: scope.asset?.id,
      engagementId: resolvedEngagementId ?? null,
      organizationId: effOrgId,
      departmentId: effDeptId,
      engineId: 'network',
      evidenceType: 'nmap_xml',
      title: `Nmap Scan Output (${cleanHost}, PID ${execRec.pid ?? 'N/A'})`,
      content: { host: cleanHost, resolvedIps, results, pid: execRec.pid, exitCode: execRec.exit_code },
      rawExcerpt: execRec.stdout_log.slice(0, 12000),
    });

    for (const open of results.filter((r) => r.state === 'open')) {
      if ([3306, 5432, 6379, 27017, 2375].includes(open.port)) {
        recordFinding({
          scanId,
          assetId: scope.asset?.id,
          engagementId: resolvedEngagementId ?? null,
          organizationId: effOrgId,
          departmentId: effDeptId,
          engineId: 'network',
          title: `Exposed Internal Service Port ${open.port}/tcp (${open.serviceEstimate})`,
          category: 'Network Exposure',
          severity: 'high',
          confidence: 'confirmed',
          affectedComponent: `${cleanHost}:${open.port}`,
          detectionMethod: `Nmap Service Scan (-sT -sV on ${execRec.runtime_id})`,
          evidenceId: evId,
          verificationInstructions: `Verify Nmap XML output for ${cleanHost}:${open.port}.`,
          remediationGuidance: 'Restrict internal datastore ports via host firewall or private VPC security groups.',
        });
      }
    }

    completeScanJob(scanId);
    updateEngineHealth({
      engineId: 'network',
      status: 'OPERATIONAL',
      lastTestStatus: `Nmap completed on ${cleanHost} (${results.filter((r) => r.state === 'open').length} open)`,
    });

    return {
      scanId,
      host: cleanHost,
      resolvedIps,
      results,
      capabilityNote: `Executed real Nmap binary on runtime "${execRec.runtime_id}" (PID ${execRec.pid ?? 'N/A'}, Exit ${execRec.exit_code}).`,
      rawOutput: execRec.stdout_log,
      pid: execRec.pid,
      exitCode: execRec.exit_code,
      runtimeUsed: execRec.runtime_id,
    };
  } catch (err) {
    failScanJob(scanId, err instanceof Error ? err.message : 'Nmap runtime scan failed');
    throw err;
  }
}

export async function runNucleiViaRuntime(params: {
  runtimeId: string;
  engagementId?: string;
  organizationId?: string | null;
  departmentId?: string | null;
  baseUrl: string;
  assetId?: string | null;
  approvalId?: string | null;
  startedBy: string;
}) {
  const { effOrgId, effDeptId, resolvedEngagementId, workspaceKey } = resolveAdapterContext(params);
  if (resolvedEngagementId) {
    const engCheck = validateEngagementTarget(resolvedEngagementId, params.baseUrl, effOrgId);
    if (!engCheck.allowed) throw new Error(engCheck.reason);
  }

  const scope = validateExecutionScope({
    target: params.baseUrl,
    engineId: 'templates',
    requiresActiveApproval: true,
    assetId: params.assetId,
    approvalId: params.approvalId,
    organizationId: effOrgId,
  });
  if (!scope.allowed) throw new Error(scope.reason || 'Nuclei scan requires authorized asset and Human Approval');

  const scanId = createScanJob({
    assetId: scope.asset?.id,
    engagementId: resolvedEngagementId ?? null,
    organizationId: effOrgId,
    departmentId: effDeptId,
    engineId: 'templates',
    engineName: 'Nuclei External Template Engine',
    mode: 'active',
    targetSummary: params.baseUrl,
    config: { runtimeId: params.runtimeId, binary: 'nuclei' },
    startedBy: params.startedBy,
    approvalId: scope.approval?.id,
  });

  try {
    const execRec = await runStructuredToolAndWait({
      engagementId: workspaceKey,
      organizationId: effOrgId,
      departmentId: effDeptId,
      runtimeId: params.runtimeId,
      userEmail: params.startedBy,
      binary: 'nuclei',
      args: ['-u', params.baseUrl, '-jsonl', '-silent'],
      timeoutMs: 90_000,
    });

    const parsed = parseNucleiJsonl(execRec.stdout_log);
    const matches = parsed.map((m) => ({
      templateId: m.templateId,
      name: m.name,
      severity: m.severity,
      matchedUrl: m.matchedAt || params.baseUrl,
      evidence: m.description || m.matcherName || 'Nuclei JSONL match',
    }));

    const evId = recordEvidence({
      scanId,
      assetId: scope.asset?.id,
      engagementId: resolvedEngagementId ?? null,
      organizationId: effOrgId,
      departmentId: effDeptId,
      engineId: 'templates',
      evidenceType: 'nuclei_jsonl',
      title: `Nuclei JSONL Results (${matches.length} matches)`,
      content: parsed,
      rawExcerpt: execRec.stdout_log || execRec.stderr_log || '(No Nuclei detections)',
    });

    for (const m of parsed) {
      recordFinding({
        scanId,
        assetId: scope.asset?.id,
        engagementId: resolvedEngagementId ?? null,
        organizationId: effOrgId,
        departmentId: effDeptId,
        engineId: 'templates',
        title: m.name,
        category: 'Nuclei Template Detection',
        severity: m.severity,
        confidence: 'confirmed',
        affectedComponent: m.matchedAt || params.baseUrl,
        detectionMethod: `Nuclei (${m.templateId} on ${execRec.runtime_id})`,
        evidenceId: evId,
        verificationInstructions: `Inspect Nuclei JSONL record for template ${m.templateId} at ${m.matchedAt || params.baseUrl}.`,
        remediationGuidance: m.description || 'Review matched component and remediate misconfiguration/CVE.',
      });
    }

    completeScanJob(scanId);
    return {
      scanId,
      templatesExecuted: parsed.length,
      matches,
      rawOutput: execRec.stdout_log,
      pid: execRec.pid,
      exitCode: execRec.exit_code,
      runtimeUsed: execRec.runtime_id,
    };
  } catch (err) {
    failScanJob(scanId, err instanceof Error ? err.message : 'Nuclei execution failed');
    throw err;
  }
}

export async function runWebFuzzerViaRuntime(params: {
  runtimeId: string;
  tool: 'ffuf' | 'gobuster';
  engagementId?: string;
  organizationId?: string | null;
  departmentId?: string | null;
  urlTemplate: string;
  wordlist: string[];
  assetId?: string | null;
  approvalId?: string | null;
  startedBy: string;
}) {
  const { effOrgId, effDeptId, resolvedEngagementId, workspaceKey } = resolveAdapterContext(params);
  const sampleUrl = params.urlTemplate.replace(/FUZZ/g, 'health');
  if (resolvedEngagementId) {
    const engCheck = validateEngagementTarget(resolvedEngagementId, sampleUrl, effOrgId);
    if (!engCheck.allowed) throw new Error(engCheck.reason);
  }

  const scope = validateExecutionScope({
    target: sampleUrl,
    engineId: 'fuzzing',
    requiresActiveApproval: true,
    assetId: params.assetId,
    approvalId: params.approvalId,
    organizationId: effOrgId,
  });
  if (!scope.allowed) throw new Error(scope.reason || 'Fuzzer requires authorized scope and Human Approval');

  const scanId = createScanJob({
    assetId: scope.asset?.id,
    engagementId: resolvedEngagementId ?? null,
    organizationId: effOrgId,
    departmentId: effDeptId,
    engineId: 'fuzzing',
    engineName: `${params.tool.toUpperCase()} Runtime Fuzzer`,
    mode: 'active',
    targetSummary: params.urlTemplate,
    config: { runtimeId: params.runtimeId, binary: params.tool },
    startedBy: params.startedBy,
    approvalId: scope.approval?.id,
  });

  const cleanWords = (params.wordlist.length ? params.wordlist : ['admin', 'backup', 'robots.txt', 'health', 'openapi.json'])
    .map((w) => w.trim())
    .filter(Boolean)
    .slice(0, 120);
  const wlFilename = `.awm-wordlist-${scanId.slice(0, 8)}.txt`;
  const wlHostPath = resolveWorkspaceFilePath(workspaceKey, wlFilename);
  const outFilename = `.awm-ffuf-out-${scanId.slice(0, 8)}.json`;
  const outHostPath = resolveWorkspaceFilePath(workspaceKey, outFilename);
  fs.writeFileSync(wlHostPath, cleanWords.join('\n') + '\n', 'utf8');

  try {
    const args =
      params.tool === 'ffuf'
        ? ['-u', params.urlTemplate, '-w', wlHostPath, '-o', outHostPath, '-of', 'json', '-t', '5', '-s', '-mc', '200,204,301,302,307,401,403']
        : ['dir', '-u', params.urlTemplate.replace(/FUZZ/g, ''), '-w', wlHostPath, '-t', '5', '-q', '--no-error'];

    const execRec = await runStructuredToolAndWait({
      engagementId: workspaceKey,
      organizationId: effOrgId,
      departmentId: effDeptId,
      runtimeId: params.runtimeId,
      userEmail: params.startedBy,
      binary: params.tool,
      args,
      timeoutMs: 90_000,
    });

    const ffufRawJson = params.tool === 'ffuf' && fs.existsSync(outHostPath) ? fs.readFileSync(outHostPath, 'utf8') : '';
    const effectiveStdout = ffufRawJson || execRec.stdout_log;

    if (execRec.status === 'failed' && !effectiveStdout.trim()) {
      throw new Error(execRec.stderr_log || `${params.tool} failed with exit ${execRec.exit_code}`);
    }

    const hits =
      params.tool === 'ffuf'
        ? parseFfufJson(effectiveStdout)
        : parseGobusterText(execRec.stdout_log, params.urlTemplate);

    const evId = recordEvidence({
      scanId,
      assetId: scope.asset?.id,
      engagementId: resolvedEngagementId ?? null,
      organizationId: effOrgId,
      departmentId: effDeptId,
      engineId: 'fuzzing',
      evidenceType: `${params.tool}_output`,
      title: `${params.tool} Execution Output (${hits.length} hits)`,
      content: hits,
      rawExcerpt: (effectiveStdout || execRec.stderr_log).slice(0, 12000),
    });

    for (const h of hits) {
      if (resolvedEngagementId) {
        recordDiscoveredAsset({
          engagementId: resolvedEngagementId,
          organizationId: effOrgId,
          departmentId: effDeptId,
          scanId,
          assetType: 'url',
          value: h.url,
          parentValue: new URL(sampleUrl).host,
          metadata: { statusCode: h.statusCode, sizeBytes: h.sizeBytes },
          sourceEngine: params.tool,
        });
      }
      if (/admin|backup|config|secret|\.env|\.git/i.test(h.word) && h.statusCode === 200) {
        recordFinding({
          scanId,
          assetId: scope.asset?.id,
          engagementId: resolvedEngagementId ?? null,
          organizationId: effOrgId,
          departmentId: effDeptId,
          engineId: 'fuzzing',
          title: `Exposed Sensitive Route Discovered (${h.word})`,
          category: 'Content Discovery',
          severity: 'medium',
          confidence: 'confirmed',
          affectedComponent: h.url,
          detectionMethod: `${params.tool} Fuzzer (${execRec.runtime_id})`,
          evidenceId: evId,
          verificationInstructions: `Verify HTTP ${h.statusCode} response from ${h.url}.`,
          remediationGuidance: 'Remove sensitive/backup routes or enforce strict authentication.',
        });
      }
    }

    completeScanJob(scanId);
    updateEngineHealth({
      engineId: 'fuzzing',
      status: 'OPERATIONAL',
      lastTestStatus: `${params.tool} finished (${hits.length} hits)`,
    });

    return {
      scanId,
      totalTested: cleanWords.length,
      hits,
      rawOutput: effectiveStdout,
      pid: execRec.pid,
      exitCode: execRec.exit_code,
      runtimeUsed: execRec.runtime_id,
    };
  } catch (err) {
    failScanJob(scanId, err instanceof Error ? err.message : `${params.tool} failed`);
    throw err;
  } finally {
    for (const tmpPath of [wlHostPath, outHostPath]) {
      try {
        fs.rmSync(tmpPath, { force: true });
      } catch {
        // ignore
      }
    }
  }
}

export async function runSqlmapViaRuntime(params: {
  runtimeId: string;
  engagementId?: string;
  organizationId?: string | null;
  departmentId?: string | null;
  targetUrl: string;
  parameter: string;
  method?: 'GET' | 'POST';
  assetId?: string | null;
  approvalId?: string | null;
  startedBy: string;
}) {
  const { effOrgId, effDeptId, resolvedEngagementId, workspaceKey } = resolveAdapterContext(params);
  const cleanParam = params.parameter.replace(/[^a-zA-Z0-9_-]/g, '') || 'id';
  const u = new URL(params.targetUrl);
  if (params.method !== 'POST' && !u.searchParams.has(cleanParam)) {
    u.searchParams.set(cleanParam, '1');
  }
  const targetWithParam = u.toString();

  if (resolvedEngagementId) {
    const engCheck = validateEngagementTarget(resolvedEngagementId, targetWithParam, effOrgId);
    if (!engCheck.allowed) throw new Error(engCheck.reason);
  }

  const scope = validateExecutionScope({
    target: targetWithParam,
    engineId: 'sqli',
    requiresActiveApproval: true,
    assetId: params.assetId,
    approvalId: params.approvalId,
    organizationId: effOrgId,
  });
  if (!scope.allowed) throw new Error(scope.reason || 'SQLMap requires authorized scope and Human Approval');

  const scanId = createScanJob({
    assetId: scope.asset?.id,
    engagementId: resolvedEngagementId ?? null,
    organizationId: effOrgId,
    departmentId: effDeptId,
    engineId: 'sqli',
    engineName: 'SQLMap Non-Destructive Injection Check',
    mode: 'active',
    targetSummary: targetWithParam,
    config: { runtimeId: params.runtimeId, binary: 'sqlmap', parameter: cleanParam },
    startedBy: params.startedBy,
    approvalId: scope.approval?.id,
  });

  try {
    // Strictly non-destructive: detection only (--technique=EB, --level=1, --risk=1, no --dump / --tables / --os-shell)
    const args = [
      '-u',
      targetWithParam,
      '-p',
      cleanParam,
      '--batch',
      '--flush-session',
      '--technique=EB',
      '--level=1',
      '--risk=1',
      '--timeout=10',
      '--retries=1',
    ];
    if (params.method === 'POST') {
      args.push('--data', `${cleanParam}=1`);
    }

    const execRec = await runStructuredToolAndWait({
      engagementId: workspaceKey,
      organizationId: effOrgId,
      departmentId: effDeptId,
      runtimeId: params.runtimeId,
      userEmail: params.startedBy,
      binary: 'sqlmap',
      args,
      timeoutMs: 90_000,
    });

    const out = execRec.stdout_log + '\n' + execRec.stderr_log;
    const typeMatches = [...out.matchAll(/Type:\s*([^\r\n]+)\r?\n\s*Title:\s*([^\r\n]+)/gi)];
    const dbmsMatch = /back-end DBMS:\s*([^\r\n]+)/i.exec(out);
    const dbmsHint = dbmsMatch?.[1]?.trim() || null;

    const observations =
      typeMatches.length > 0
        ? typeMatches.map((m) => ({
            technique: (/boolean/i.test(m[1]) ? 'boolean_based' : /time/i.test(m[1]) ? 'time_based' : 'error_based') as
              | 'error_based'
              | 'boolean_based'
              | 'time_based'
              | 'union_indicator',
            parameter: cleanParam,
            probe: m[2].trim(),
            indicatorMatched: true,
            dbmsHint,
            baselineLength: 0,
            probeLength: 0,
            baselineMs: 0,
            probeMs: execRec.duration_ms || 0,
            statusCode: 200,
            excerpt: m[0],
          }))
        : [
            {
              technique: 'boolean_based' as const,
              parameter: cleanParam,
              probe: `sqlmap --technique=EB -p ${cleanParam}`,
              indicatorMatched: false,
              dbmsHint,
              baselineLength: 0,
              probeLength: 0,
              baselineMs: 0,
              probeMs: execRec.duration_ms || 0,
              statusCode: 200,
              excerpt: out.slice(-800),
            },
          ];

    const evId = recordEvidence({
      scanId,
      assetId: scope.asset?.id,
      engagementId: resolvedEngagementId ?? null,
      organizationId: effOrgId,
      departmentId: effDeptId,
      engineId: 'sqli',
      evidenceType: 'sqlmap_output',
      title: `SQLMap Non-Destructive Output (${typeMatches.length} indicators)`,
      content: { observations, dbmsHint, pid: execRec.pid, exitCode: execRec.exit_code },
      rawExcerpt: out.slice(0, 12000),
    });

    let findingsCreated = 0;
    if (typeMatches.length > 0) {
      recordFinding({
        scanId,
        assetId: scope.asset?.id,
        engagementId: resolvedEngagementId ?? null,
        organizationId: effOrgId,
        departmentId: effDeptId,
        engineId: 'sqli',
        title: `SQL Injection Confirmed by SQLMap on parameter "${cleanParam}"`,
        category: 'SQL Injection',
        severity: 'high',
        confidence: 'confirmed',
        affectedComponent: targetWithParam,
        detectionMethod: `SQLMap (${execRec.runtime_id}, --technique=EB)`,
        evidenceId: evId,
        verificationInstructions: `Review SQLMap detection output for parameter ${cleanParam}.`,
        remediationGuidance: 'Use parameterized prepared statements for every dynamic query parameter.',
      });
      findingsCreated = 1;
    }

    completeScanJob(scanId);
    updateEngineHealth({
      engineId: 'sqli',
      status: 'OPERATIONAL',
      lastTestStatus: `SQLMap completed on ${cleanParam} (${typeMatches.length} indicators)`,
    });

    return {
      scanId,
      observations,
      findingsCreated,
      rawOutput: out,
      pid: execRec.pid,
      exitCode: execRec.exit_code,
      runtimeUsed: execRec.runtime_id,
    };
  } catch (err) {
    failScanJob(scanId, err instanceof Error ? err.message : 'SQLMap runtime failed');
    throw err;
  }
}

export async function runDastKaliViaRuntime(params: {
  runtimeId: string;
  tool: 'whatweb' | 'nikto';
  engagementId?: string;
  organizationId?: string | null;
  departmentId?: string | null;
  targetUrl: string;
  assetId?: string | null;
  approvalId?: string | null;
  startedBy: string;
}) {
  const { effOrgId, effDeptId, resolvedEngagementId, workspaceKey } = resolveAdapterContext(params);
  if (resolvedEngagementId) {
    const engCheck = validateEngagementTarget(resolvedEngagementId, params.targetUrl, effOrgId);
    if (!engCheck.allowed) throw new Error(engCheck.reason);
  }

  const scope = validateExecutionScope({
    target: params.targetUrl,
    engineId: 'dast',
    requiresActiveApproval: true,
    assetId: params.assetId,
    approvalId: params.approvalId,
    organizationId: effOrgId,
  });
  if (!scope.allowed) throw new Error(scope.reason || 'Kali DAST scan requires authorized asset and Human Approval');

  const scanId = createScanJob({
    assetId: scope.asset?.id,
    engagementId: resolvedEngagementId ?? null,
    organizationId: effOrgId,
    departmentId: effDeptId,
    engineId: 'dast',
    engineName: `${params.tool.toUpperCase()} Kali Web Analysis`,
    mode: 'active',
    targetSummary: params.targetUrl,
    config: { runtimeId: params.runtimeId, binary: params.tool },
    startedBy: params.startedBy,
    approvalId: scope.approval?.id,
  });

  try {
    const args =
      params.tool === 'whatweb'
        ? ['--color=never', '--no-errors', params.targetUrl]
        : ['-h', params.targetUrl, '-maxtime', '25s', '-ask', 'no'];

    const execRec = await runStructuredToolAndWait({
      engagementId: workspaceKey,
      organizationId: effOrgId,
      departmentId: effDeptId,
      runtimeId: params.runtimeId,
      userEmail: params.startedBy,
      binary: params.tool,
      args,
      timeoutMs: 45_000,
    });

    const out = execRec.stdout_log + '\n' + execRec.stderr_log;
    const evId = recordEvidence({
      scanId,
      assetId: scope.asset?.id,
      engagementId: resolvedEngagementId ?? null,
      organizationId: effOrgId,
      departmentId: effDeptId,
      engineId: 'dast',
      evidenceType: `${params.tool}_output`,
      title: `${params.tool} Output (${params.targetUrl})`,
      content: { pid: execRec.pid, exitCode: execRec.exit_code, raw: out.slice(0, 8000) },
      rawExcerpt: out.slice(0, 12000),
    });

    let alertsCreated = 0;
    const hostLabel = new URL(params.targetUrl).host;

    if (params.tool === 'whatweb') {
      const techs = [...out.matchAll(/([A-Za-z0-9._-]+)\[([^\]]*)\]/g)].map((m) => `${m[1]} (${m[2]})`);
      if (resolvedEngagementId) {
        for (const tech of techs.slice(0, 20)) {
          recordDiscoveredAsset({
            engagementId: resolvedEngagementId,
            organizationId: effOrgId,
            departmentId: effDeptId,
            scanId,
            assetType: 'technology',
            value: tech,
            parentValue: hostLabel,
            metadata: { source: 'whatweb' },
            sourceEngine: 'whatweb',
          });
        }
      }
    } else {
      const niktoLines = out
        .split(/\r?\n/)
        .map((l) => l.trim())
        .filter((l) => l.startsWith('+ ') && !l.startsWith('+ Target ') && !l.startsWith('+ Start Time') && !l.startsWith('+ End Time'));
      for (const line of niktoLines.slice(0, 8)) {
        if (/(header|cookie|x-frame|x-content|missing|allowed|expose|server)/i.test(line)) {
          recordFinding({
            scanId,
            assetId: scope.asset?.id,
            engagementId: resolvedEngagementId ?? null,
            organizationId: effOrgId,
            departmentId: effDeptId,
            engineId: 'dast',
            title: `Nikto Observation: ${line.slice(2, 90)}`,
            category: 'Web Misconfiguration',
            severity: 'low',
            confidence: 'firm',
            affectedComponent: params.targetUrl,
            detectionMethod: `Nikto (${execRec.runtime_id})`,
            evidenceId: evId,
            verificationInstructions: line,
            remediationGuidance: 'Review web server security headers and endpoint exposure.',
          });
          alertsCreated++;
        }
      }
    }

    completeScanJob(scanId);
    return {
      scanId,
      discoveredEndpoints: [params.targetUrl],
      discoveredForms: [],
      alertsCreated,
      mode: 'active' as const,
      rawOutput: out,
      pid: execRec.pid,
      exitCode: execRec.exit_code,
      runtimeUsed: execRec.runtime_id,
    };
  } catch (err) {
    failScanJob(scanId, err instanceof Error ? err.message : `${params.tool} failed`);
    throw err;
  }
}

export async function runReconKaliViaRuntime(params: {
  runtimeId: string;
  engagementId?: string;
  organizationId?: string | null;
  departmentId?: string | null;
  domain: string;
  assetId?: string | null;
  startedBy: string;
}) {
  const cleanDomain = params.domain.trim().toLowerCase().replace(/^https?:\/\//, '').split('/')[0].split(':')[0];
  const { effOrgId, effDeptId, resolvedEngagementId, workspaceKey } = resolveAdapterContext(params);
  if (resolvedEngagementId) {
    const engCheck = validateEngagementTarget(resolvedEngagementId, cleanDomain, effOrgId);
    if (!engCheck.allowed) throw new Error(engCheck.reason);
  }

  const scope = validateExecutionScope({
    target: cleanDomain,
    engineId: 'recon',
    requiresActiveApproval: false,
    assetId: params.assetId,
    organizationId: effOrgId,
  });
  if (!scope.allowed) throw new Error(scope.reason || 'Reconnaissance domain outside authorized scope');

  const scanId = createScanJob({
    assetId: scope.asset?.id,
    engagementId: resolvedEngagementId ?? null,
    organizationId: effOrgId,
    departmentId: effDeptId,
    engineId: 'recon',
    engineName: 'DiG / WHOIS Kali DNS Recon',
    mode: 'passive',
    targetSummary: cleanDomain,
    config: { runtimeId: params.runtimeId, binary: 'dig' },
    startedBy: params.startedBy,
  });

  try {
    const execRec = await runStructuredToolAndWait({
      engagementId: workspaceKey,
      organizationId: effOrgId,
      departmentId: effDeptId,
      runtimeId: params.runtimeId,
      userEmail: params.startedBy,
      binary: 'dig',
      args: ['+noall', '+answer', cleanDomain, 'ANY'],
      timeoutMs: 25_000,
    });

    const aRecs: string[] = [];
    const nsRecs: string[] = [];
    const txtRecs: string[][] = [];
    const mxRecs: Array<{ exchange: string; priority: number }> = [];

    for (const line of execRec.stdout_log.split(/\r?\n/)) {
      const parts = line.trim().split(/\s+/);
      if (parts.length >= 5) {
        const type = parts[3].toUpperCase();
        const val = parts.slice(4).join(' ');
        if (type === 'A' || type === 'AAAA') aRecs.push(val);
        else if (type === 'NS') nsRecs.push(val);
        else if (type === 'TXT') txtRecs.push([val]);
        else if (type === 'MX') mxRecs.push({ priority: Number(parts[4]) || 10, exchange: parts[5] || val });
      }
    }

    if (resolvedEngagementId) {
      recordDiscoveredAsset({
        engagementId: resolvedEngagementId,
        organizationId: effOrgId,
        departmentId: effDeptId,
        scanId,
        assetType: 'domain',
        value: cleanDomain,
        metadata: { aRecs, nsRecs },
        sourceEngine: 'dig',
      });
    }

    recordEvidence({
      scanId,
      assetId: scope.asset?.id,
      engagementId: resolvedEngagementId ?? null,
      organizationId: effOrgId,
      departmentId: effDeptId,
      engineId: 'recon',
      evidenceType: 'dig_output',
      title: `DiG DNS Output (${cleanDomain})`,
      content: { aRecs, nsRecs, txtRecs, mxRecs, pid: execRec.pid },
      rawExcerpt: execRec.stdout_log || '(No DNS records returned)',
    });

    completeScanJob(scanId);
    return {
      scanId,
      domain: cleanDomain,
      wildcardDetected: false,
      ctLogStatus: 'Kali DiG DNS query executed directly',
      records: { a: aRecs, aaaa: [], mx: mxRecs, ns: nsRecs, txt: txtRecs, cname: [], soa: null },
      discoveredSubdomains: [],
      rawOutput: execRec.stdout_log,
      pid: execRec.pid,
      exitCode: execRec.exit_code,
      runtimeUsed: execRec.runtime_id,
    };
  } catch (err) {
    failScanJob(scanId, err instanceof Error ? err.message : 'Kali DNS recon failed');
    throw err;
  }
}

export async function runSslscanViaRuntime(params: {
  runtimeId: string;
  engagementId?: string;
  organizationId?: string | null;
  departmentId?: string | null;
  targetHost: string;
  port?: number;
  assetId?: string | null;
  startedBy: string;
}) {
  const cleanHost = params.targetHost.replace(/^https?:\/\//i, '').split('/')[0].split(':')[0].trim();
  const port = Math.max(1, Math.min(65535, Math.round(params.port ?? 443)));
  const { effOrgId, effDeptId, resolvedEngagementId, workspaceKey } = resolveAdapterContext(params);

  if (resolvedEngagementId) {
    const engCheck = validateEngagementTarget(resolvedEngagementId, cleanHost, effOrgId);
    if (!engCheck.allowed) throw new Error(engCheck.reason);
  }

  const scope = validateExecutionScope({
    target: cleanHost,
    engineId: 'dns_tls',
    requiresActiveApproval: false,
    assetId: params.assetId,
    organizationId: effOrgId,
  });
  if (!scope.allowed) throw new Error(scope.reason || 'Host not in authorized asset scope');

  const scanId = createScanJob({
    assetId: scope.asset?.id,
    engagementId: resolvedEngagementId ?? null,
    organizationId: effOrgId,
    departmentId: effDeptId,
    engineId: 'dns_tls',
    engineName: 'Kali SSLScan TLS & Cipher Audit',
    mode: 'passive',
    targetSummary: `${cleanHost}:${port}`,
    config: { runtimeId: params.runtimeId, binary: 'sslscan', port },
    startedBy: params.startedBy,
  });

  try {
    const execRec = await runStructuredToolAndWait({
      engagementId: workspaceKey,
      organizationId: effOrgId,
      departmentId: effDeptId,
      runtimeId: params.runtimeId,
      userEmail: params.startedBy,
      binary: 'sslscan',
      args: ['--no-colour', `${cleanHost}:${port}`],
      timeoutMs: 35_000,
    });

    const out = execRec.stdout_log || execRec.stderr_log || '';
    const connected = /Supported Server Cipher|TLSv1\./i.test(out);
    const tls13 = /TLSv1\.3\s+enabled/i.test(out);
    const tls12 = /TLSv1\.2\s+enabled/i.test(out);
    const weakProto = /(SSLv2|SSLv3|TLSv1\.0|TLSv1\.1)\s+enabled/i.test(out);
    const cipherMatch = /Accepted\s+TLSv1\.[23]\s+\d+\s+bits\s+([^\s]+)/i.exec(out);
    const subjectMatch = /Subject:\s*(.+)/i.exec(out);
    const issuerMatch = /Issuer:\s*(.+)/i.exec(out);
    const notAfterMatch = /Not valid after:\s*(.+)/i.exec(out);

    let daysRemaining: number | null = null;
    if (notAfterMatch?.[1]) {
      const ts = Date.parse(notAfterMatch[1].trim());
      if (Number.isFinite(ts)) {
        daysRemaining = Math.floor((ts - Date.now()) / (1000 * 60 * 60 * 24));
      }
    }

    const evId = recordEvidence({
      scanId,
      assetId: scope.asset?.id,
      engagementId: resolvedEngagementId ?? null,
      organizationId: effOrgId,
      departmentId: effDeptId,
      engineId: 'dns_tls',
      evidenceType: 'sslscan_output',
      title: `SSLScan Output (${cleanHost}:${port}, PID ${execRec.pid ?? 'N/A'})`,
      content: { host: cleanHost, port, connected, tls13, tls12, weakProto, pid: execRec.pid },
      rawExcerpt: out.slice(0, 12000) || '(No sslscan output returned)',
    });

    if (weakProto) {
      recordFinding({
        scanId,
        assetId: scope.asset?.id,
        engagementId: resolvedEngagementId ?? null,
        organizationId: effOrgId,
        departmentId: effDeptId,
        engineId: 'dns_tls',
        title: `Deprecated SSL/TLS Protocol Enabled on ${cleanHost}:${port}`,
        category: 'TLS Configuration',
        severity: 'medium',
        confidence: 'confirmed',
        affectedComponent: `${cleanHost}:${port}`,
        detectionMethod: `SSLScan (${execRec.runtime_id})`,
        evidenceId: evId,
        verificationInstructions: `Run sslscan --no-colour ${cleanHost}:${port} and verify enabled protocols.`,
        remediationGuidance: 'Disable SSLv2, SSLv3, TLS 1.0, and TLS 1.1; enforce TLS 1.2 and TLS 1.3.',
      });
    }

    completeScanJob(scanId);
    updateEngineHealth({
      engineId: 'dns_tls',
      status: 'OPERATIONAL',
      lastTestStatus: `SSLScan completed for ${cleanHost}:${port} on ${execRec.runtime_id}`,
    });

    return {
      scanId,
      host: cleanHost,
      port,
      tls: {
        connected,
        protocol: tls13 ? 'TLSv1.3' : tls12 ? 'TLSv1.2' : null,
        cipherName: cipherMatch?.[1] || null,
        authorized: !/Signature\s+failed|self-signed|expired/i.test(out) && connected,
        authorizationError: connected ? null : out.split(/\r?\n/).find(Boolean) || 'No TLS listener reachable',
        subject: subjectMatch?.[1] ? { CN: subjectMatch[1].trim() } : null,
        issuer: issuerMatch?.[1] ? { CN: issuerMatch[1].trim() } : null,
        validFrom: null,
        validTo: notAfterMatch?.[1]?.trim() || null,
        daysRemaining,
        subjectAltNames: [],
        fingerprint256: null,
        error: connected ? undefined : 'TLS endpoint unreachable from sslscan',
      },
      dnsSecurity: {
        spfPresent: false,
        dmarcPresent: false,
        caaPresent: false,
        txtRecords: [],
        dmarcRecords: [],
        caaRecords: [],
      },
      hstsHeader: null,
      rawOutput: out,
      runtimeUsed: execRec.runtime_id,
    };
  } catch (err) {
    failScanJob(scanId, err instanceof Error ? err.message : 'Kali SSLScan failed');
    throw err;
  }
}
