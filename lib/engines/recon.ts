import crypto from 'node:crypto';
import dns from 'node:dns/promises';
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

const DEFAULT_SUBDOMAINS = ['www', 'api', 'app', 'admin', 'dev', 'staging', 'mail', 'auth', 'portal', 'cdn'];

export async function runReconAssessment(params: {
  domain: string;
  includeSubdomains?: boolean;
  includeCtLogs?: boolean;
  assetId?: string | null;
  organizationId?: string | null;
  departmentId?: string | null;
  startedBy: string;
}): Promise<{
  scanId: string;
  domain: string;
  records: Record<string, unknown>;
  wildcardDetected: boolean;
  discoveredSubdomains: Array<{ subdomain: string; ips: string[]; source: string }>;
  ctLogStatus: string;
}> {
  const cleanDomain = params.domain
    .replace(/^https?:\/\//i, '')
    .split('/')[0]
    .split(':')[0]
    .trim()
    .toLowerCase();
  if (!/^(?:[a-z0-9](?:[a-z0-9.-]*[a-z0-9])?|\[[0-9a-f:.]+\])$/.test(cleanDomain)) {
    throw new Error('Recon target domain is invalid.');
  }

  const effOrgId = params.organizationId || 'org-default-enterprise';
  const effDeptId = params.departmentId ?? null;

  const scope = validateExecutionScope({
    target: cleanDomain,
    engineId: 'recon',
    requiresActiveApproval: false,
    assetId: params.assetId,
    organizationId: effOrgId,
  });
  if (!scope.allowed) {
    throw new Error(scope.reason || 'Domain is not registered as an authorized asset');
  }

  const scanId = createScanJob({
    assetId: scope.asset?.id,
    organizationId: effOrgId,
    departmentId: effDeptId,
    engineId: 'recon',
    engineName: 'AWM Reconnaissance Studio',
    mode: 'passive',
    targetSummary: cleanDomain,
    config: { includeSubdomains: params.includeSubdomains ?? true, includeCtLogs: params.includeCtLogs ?? true },
    startedBy: params.startedBy,
  });

  const controller = registerScanAbortController(scanId);

  try {
    const safeDns = async <T>(fn: () => Promise<T>): Promise<T | null> => {
      try {
        return await fn();
      } catch {
        return null;
      }
    };

    const [a, aaaa, mx, ns, txt, cname, soa] = await Promise.all([
      safeDns(() => dns.resolve4(cleanDomain)),
      safeDns(() => dns.resolve6(cleanDomain)),
      safeDns(() => dns.resolveMx(cleanDomain)),
      safeDns(() => dns.resolveNs(cleanDomain)),
      safeDns(() => dns.resolveTxt(cleanDomain)),
      safeDns(() => dns.resolveCname(cleanDomain)),
      safeDns(() => dns.resolveSoa(cleanDomain)),
    ]);

    const records = { a, aaaa, mx, ns, txt, cname, soa };
    updateScanProgress(scanId, 35);

    // Wildcard DNS check
    const nonce = `awm-wildcard-${crypto.randomBytes(5).toString('hex')}.${cleanDomain}`;
    const wildcardIps = await safeDns(() => dns.resolve4(nonce));
    const wildcardDetected = Boolean(wildcardIps && wildcardIps.length > 0);

    const subMap = new Map<string, { subdomain: string; ips: string[]; source: string }>();

    // Optional CT Log ingestion (crt.sh)
    let ctLogStatus = 'Skipped';
    if (params.includeCtLogs !== false) {
      try {
        const ctController = new AbortController();
        const timer = setTimeout(() => ctController.abort(), 4500);
        const res = await fetch(`https://crt.sh/?q=%25.${encodeURIComponent(cleanDomain)}&output=json`, {
          signal: ctController.signal,
        });
        clearTimeout(timer);
        if (res.ok) {
          const json = (await res.json()) as Array<{ name_value?: string }>;
          for (const entry of json.slice(0, 100)) {
            const names = (entry.name_value || '').split('\n');
            for (const n of names) {
              const cleaned = n.trim().toLowerCase().replace(/^\*\./, '');
              if (cleaned.endsWith(cleanDomain) && !subMap.has(cleaned)) {
                subMap.set(cleaned, { subdomain: cleaned, ips: [], source: 'Certificate Transparency (crt.sh)' });
              }
            }
          }
          ctLogStatus = `Ingested ${subMap.size} unique names from crt.sh`;
        } else {
          ctLogStatus = `crt.sh returned HTTP ${res.status}`;
        }
      } catch (err) {
        ctLogStatus = `CT lookup unavailable (${err instanceof Error ? err.message : 'network blocked'})`;
      }
    }
    updateScanProgress(scanId, 65);

    // Subdomain wordlist DNS resolution (skipped if wildcard DNS would falsify all probes)
    if (params.includeSubdomains !== false && !wildcardDetected && cleanDomain !== 'localhost' && !/^\d+\./.test(cleanDomain)) {
      for (const prefix of DEFAULT_SUBDOMAINS) {
        if (controller.signal.aborted) throw new Error('Cancelled');
        const sub = `${prefix}.${cleanDomain}`;
        const ips = await safeDns(() => dns.resolve4(sub));
        if (ips && ips.length > 0) {
          subMap.set(sub, { subdomain: sub, ips, source: 'DNS A Resolution' });
        }
      }
    }

    const discoveredSubdomains = Array.from(subMap.values());
    const evId = recordEvidence({
      scanId,
      assetId: scope.asset?.id,
      organizationId: effOrgId,
      departmentId: effDeptId,
      engineId: 'recon',
      evidenceType: 'dns_recon_map',
      title: `DNS & Subdomain Reconnaissance for ${cleanDomain}`,
      content: { records, wildcardDetected, discoveredSubdomains, ctLogStatus },
      rawExcerpt: `Domain: ${cleanDomain}\nA: ${JSON.stringify(a)}\nNS: ${JSON.stringify(ns)}\nWildcard: ${wildcardDetected}\nSubdomains: ${discoveredSubdomains.length}`,
    });

    const flatTxt = (txt || []).map((t) => t.join('')).join(' | ');
    if (a && a.length > 0 && !/v=spf1/i.test(flatTxt)) {
      recordFinding({
        scanId,
        assetId: scope.asset?.id,
        organizationId: effOrgId,
        departmentId: effDeptId,
        engineId: 'recon',
        title: `Missing SPF TXT Record on ${cleanDomain}`,
        category: 'DNS Security',
        severity: 'low',
        confidence: 'confirmed',
        affectedComponent: cleanDomain,
        detectionMethod: 'DNS TXT Enumeration',
        evidenceId: evId,
        verificationInstructions: `Run DNS TXT lookup for ${cleanDomain} and verify v=spf1 record presence.`,
        remediationGuidance: 'Publish an explicit SPF TXT policy to reduce domain spoofing risk.',
      });
    }

    completeScanJob(scanId);
    updateEngineHealth({
      engineId: 'recon',
      status: 'OPERATIONAL',
      lastTestStatus: `Enumerated DNS & ${discoveredSubdomains.length} subdomains for ${cleanDomain}`,
    });

    return {
      scanId,
      domain: cleanDomain,
      records,
      wildcardDetected,
      discoveredSubdomains,
      ctLogStatus,
    };
  } catch (err) {
    if (!controller.signal.aborted) {
      failScanJob(scanId, err instanceof Error ? err.message : 'Reconnaissance failed');
    }
    throw err;
  } finally {
    unregisterScanAbortController(scanId);
  }
}
