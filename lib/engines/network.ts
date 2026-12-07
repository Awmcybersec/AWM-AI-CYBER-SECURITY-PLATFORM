import dns from 'node:dns/promises';
import net from 'node:net';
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
import { validateExecutionScope, validateResolvedAddressSafety } from '@/lib/security/scope';
import { getEngagementById, recordDiscoveredAsset, validateEngagementTarget } from '@/lib/intelligence/assets-and-paths';

const COMMON_SERVICE_PORTS: Record<number, string> = {
  21: 'ftp',
  22: 'ssh',
  25: 'smtp',
  53: 'domain',
  80: 'http',
  110: 'pop3',
  143: 'imap',
  443: 'https',
  445: 'microsoft-ds',
  3000: 'http-alt / node',
  3306: 'mysql',
  5432: 'postgresql',
  6379: 'redis',
  8080: 'http-proxy',
  8443: 'https-alt',
  27017: 'mongodb',
};

const PROFILE_PORTS: Record<string, number[]> = {
  quick: [21, 22, 80, 443, 3000, 3306, 5432, 6379, 8080, 8443],
  web: [80, 443, 3000, 3001, 5000, 8000, 8080, 8443, 8888, 9000],
  database: [1433, 1521, 3306, 5432, 6379, 9200, 27017],
};

export interface PortScanResult {
  port: number;
  protocol: 'tcp';
  state: 'open' | 'closed' | 'timeout';
  serviceEstimate: string;
  confidence: 'confirmed' | 'estimate';
  banner: string;
  latencyMs: number;
}

function scanTcpPort(
  host: string,
  port: number,
  timeoutMs: number,
  signal: AbortSignal
): Promise<PortScanResult> {
  return new Promise((resolve) => {
    if (signal.aborted) {
      resolve({
        port,
        protocol: 'tcp',
        state: 'closed',
        serviceEstimate: COMMON_SERVICE_PORTS[port] || 'unknown',
        confidence: 'estimate',
        banner: '',
        latencyMs: 0,
      });
      return;
    }

    const start = performance.now();
    const socket = new net.Socket();
    let settled = false;
    let banner = '';
    let bannerTimer: NodeJS.Timeout | null = null;

    const finish = (state: 'open' | 'closed' | 'timeout') => {
      if (settled) return;
      settled = true;
      if (bannerTimer) {
        clearTimeout(bannerTimer);
        bannerTimer = null;
      }
      signal.removeEventListener('abort', onAbort);
      try {
        socket.destroy();
      } catch {
        // ignore
      }
      const latencyMs = Math.max(1, Math.round(performance.now() - start));
      let serviceEstimate = COMMON_SERVICE_PORTS[port] || 'unknown';
      let confidence: 'confirmed' | 'estimate' = 'estimate';

      if (banner) {
        if (/HTTP\/1\./i.test(banner)) {
          serviceEstimate = 'http';
          confidence = 'confirmed';
        } else if (/^SSH-/i.test(banner)) {
          serviceEstimate = 'ssh';
          confidence = 'confirmed';
        } else if (/Redis/i.test(banner)) {
          serviceEstimate = 'redis';
          confidence = 'confirmed';
        } else if (/MySQL/i.test(banner)) {
          serviceEstimate = 'mysql';
          confidence = 'confirmed';
        }
      }

      resolve({
        port,
        protocol: 'tcp',
        state,
        serviceEstimate,
        confidence,
        banner: banner.trim().slice(0, 240),
        latencyMs,
      });
    };

    const onAbort = () => finish('closed');
    signal.addEventListener('abort', onAbort, { once: true });

    socket.setTimeout(timeoutMs);

    socket.on('connect', () => {
      // Send lightweight HTTP HEAD probe on web-like ports to elicit server banner
      if ([80, 3000, 3001, 3005, 5000, 8000, 8080, 8888, 9000].includes(port)) {
        const safeHost = host.replace(/[\r\n\s]/g, '');
        socket.write(`HEAD / HTTP/1.0\r\nHost: ${safeHost}\r\n\r\n`);
      }
      bannerTimer = setTimeout(() => finish('open'), 180);
    });

    socket.on('data', (chunk) => {
      banner += chunk.toString('utf8');
      if (banner.length > 240) {
        finish('open');
      }
    });

    socket.on('timeout', () => finish('timeout'));
    socket.on('error', () => finish('closed'));

    socket.connect(port, host);
  });
}

export async function runNetworkDiscovery(params: {
  targetHost: string;
  profile: 'quick' | 'web' | 'database' | 'custom';
  customPorts?: number[];
  timeoutMs?: number;
  assetId?: string | null;
  engagementId?: string | null;
  organizationId?: string | null;
  departmentId?: string | null;
  approvalId?: string | null;
  startedBy: string;
}): Promise<{
  scanId: string;
  host: string;
  resolvedIps: string[];
  results: PortScanResult[];
  capabilityNote: string;
}> {
  if (typeof params.targetHost !== 'string' || params.targetHost.trim().length === 0) {
    throw new Error('Network targetHost is required.');
  }
  const cleanHost = params.targetHost.replace(/^https?:\/\//i, '').split('/')[0].split(':')[0].trim();
  const effOrgId = params.organizationId || 'org-default-enterprise';
  const effDeptId = params.departmentId ?? null;
  const resolvedEngagementId =
    params.engagementId ||
    getEngagementById(null, effOrgId)?.id ||
    (effOrgId === 'org-default-enterprise' ? 'engagement-local-lab' : undefined);

  if (resolvedEngagementId) {
    const engCheck = validateEngagementTarget(resolvedEngagementId, cleanHost, effOrgId);
    if (!engCheck.allowed) {
      throw new Error(engCheck.reason || 'Network target outside tenant engagement scope');
    }
  }

  const scope = validateExecutionScope({
    target: cleanHost,
    engineId: 'network',
    requiresActiveApproval: true,
    assetId: params.assetId,
    approvalId: params.approvalId,
    organizationId: effOrgId,
  });
  if (!scope.allowed) {
    throw new Error(scope.reason || 'Network scan target requires authorized asset and Human Approval');
  }

  const ports =
    params.profile === 'custom' && params.customPorts?.length
      ? Array.from(new Set(params.customPorts.filter((p) => p >= 1 && p <= 65535))).slice(0, 64)
      : PROFILE_PORTS[params.profile] || PROFILE_PORTS.quick;

  const scanId = createScanJob({
    assetId: scope.asset?.id,
    engagementId: resolvedEngagementId ?? null,
    organizationId: effOrgId,
    departmentId: effDeptId,
    engineId: 'network',
    engineName: `AWM Network Discovery (${params.profile})`,
    mode: 'active',
    targetSummary: cleanHost,
    config: { profile: params.profile, ports },
    startedBy: params.startedBy,
    approvalId: scope.approval?.id,
  });

  const controller = registerScanAbortController(scanId);
  const timeoutMs = Math.min(3000, Math.max(300, params.timeoutMs ?? 900));

  try {
    const dnsSafety = await validateResolvedAddressSafety(cleanHost, {
      allowLocalFixture: scope.isLocalFixture,
    });
    if (!dnsSafety.safe) {
      throw new Error(dnsSafety.error || 'Target host blocked by network address policy');
    }

    let resolvedIps: string[] = dnsSafety.resolvedIps;
    if (resolvedIps.length === 0) {
      if (net.isIP(cleanHost)) {
        resolvedIps = [cleanHost];
      } else {
        try {
          resolvedIps = await dns.resolve4(cleanHost);
        } catch {
          resolvedIps = [cleanHost];
        }
      }
    }

    const results: PortScanResult[] = [];
    let portIdx = 0;
    const workers = Math.min(4, ports.length);
    await Promise.all(
      Array.from({ length: workers }, async () => {
        while (portIdx < ports.length && !controller.signal.aborted) {
          const current = portIdx++;
          const r = await scanTcpPort(cleanHost, ports[current], timeoutMs, controller.signal);
          results.push(r);
          updateScanProgress(scanId, ((current + 1) / ports.length) * 95);
        }
      })
    );
    results.sort((a, b) => a.port - b.port);
    if (controller.signal.aborted) throw new Error('Cancelled');

    const openPorts = results.filter((r) => r.state === 'open');
    const evId = recordEvidence({
      scanId,
      assetId: scope.asset?.id,
      engagementId: resolvedEngagementId ?? null,
      organizationId: effOrgId,
      departmentId: effDeptId,
      engineId: 'network',
      evidenceType: 'port_inventory',
      title: `TCP Port Scan Inventory for ${cleanHost} (${openPorts.length} open)`,
      content: { host: cleanHost, resolvedIps, results },
      rawExcerpt: results
        .map((r) => `${r.port}/tcp ${r.state} [${r.confidence}] ${r.serviceEstimate} ${r.banner ? `| ${r.banner.split('\n')[0]}` : ''}`)
        .join('\n'),
    });

    if (resolvedEngagementId) {
      recordDiscoveredAsset({
        engagementId: resolvedEngagementId,
        organizationId: effOrgId,
        departmentId: effDeptId,
        scanId,
        assetType: 'host',
        value: cleanHost,
        metadata: { resolvedIps },
        sourceEngine: 'awm_network',
      });
    }

    for (const open of openPorts) {
      if (resolvedEngagementId) {
        recordDiscoveredAsset({
          engagementId: resolvedEngagementId,
          organizationId: effOrgId,
          departmentId: effDeptId,
          scanId,
          assetType: 'port',
          value: `${open.port}/${open.protocol}`,
          parentValue: cleanHost,
          metadata: { service: open.serviceEstimate, banner: open.banner },
          sourceEngine: 'awm_network',
        });
      }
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
          confidence: open.confidence === 'confirmed' ? 'confirmed' : 'firm',
          affectedComponent: `${cleanHost}:${open.port}`,
          detectionMethod: 'AWM TCP Connect Port & Banner Scanner',
          evidenceId: evId,
          verificationInstructions: `Verify TCP connectivity to ${cleanHost}:${open.port} from authorized assessment host.`,
          remediationGuidance: 'Restrict database/daemon ports via host firewall or private VPC security groups.',
        });
      }
    }

    completeScanJob(scanId);
    updateEngineHealth({
      engineId: 'network',
      status: 'OPERATIONAL',
      lastTestStatus: `Scanned ${ports.length} TCP ports on ${cleanHost} (${openPorts.length} open)`,
    });

    return {
      scanId,
      host: cleanHost,
      resolvedIps,
      results,
      capabilityNote:
        'Userspace TCP connect + banner probing executed. Raw SYN/ICMP/UDP packet scans require OS CAP_NET_RAW privileges.',
    };
  } catch (err) {
    if (!controller.signal.aborted) {
      failScanJob(scanId, err instanceof Error ? err.message : 'Network scan failed');
    }
    throw err;
  } finally {
    unregisterScanAbortController(scanId);
  }
}
