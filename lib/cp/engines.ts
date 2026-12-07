import crypto from 'node:crypto';
import dns from 'node:dns/promises';
import tls from 'node:tls';
import { getDb } from '@/lib/db';
import { validateResolvedAddressSafety, validateUrlSafety } from '@/lib/security/scope';
import type {
  CpDomainScope,
  CpEngineHealthRecord,
  CpEvidenceClassification,
} from '@/lib/types';

export interface CpEngineSpec {
  engineId: string;
  name: string;
  domainScope: CpDomainScope | 'universal';
  category: string;
  capabilities: string[];
  limitations: string;
}

export const CP_ENGINE_CATALOG: CpEngineSpec[] = [
  {
    engineId: 'cp_personal_identity_guard',
    name: 'Personal Identity & Account Breach Watch',
    domainScope: 'personal',
    category: 'Personal & Citizen Safety',
    capabilities: ['Identity exposure indicators', 'Credential stuffing detection', 'MFA posture audit'],
    limitations: 'Live external dark-web breach feeds require an external threat-intel provider API.',
  },
  {
    engineId: 'cp_personal_email_shield',
    name: 'Personal Email Safety & Phishing Analyzer',
    domainScope: 'personal',
    category: 'Personal & Citizen Safety',
    capabilities: ['SPF/DMARC lookup', 'Lookalike Reply-To mismatch', 'Suspicious URL & attachment scan'],
    limitations: 'Active mailbox blocking requires an external Email Gateway or IMAP OAuth connector.',
  },
  {
    engineId: 'cp_mobile_device_posture',
    name: 'Android & iOS Device Posture Guard',
    domainScope: 'personal',
    category: 'Personal & Citizen Safety',
    capabilities: ['OS patch telemetry check', 'Root/jailbreak indicator analysis', 'Permission & app risk evaluation'],
    limitations: 'Direct MDM containment on mobile devices requires Mobile MDM connector or uploaded telemetry.',
  },
  {
    engineId: 'cp_browser_dns_safety',
    name: 'Personal Web & DNS Safety Inspector',
    domainScope: 'personal',
    category: 'Personal & Citizen Safety',
    capabilities: ['Malicious URL & IP-literal heuristic detection', 'DNS resolution audit', 'TLS certificate verification'],
    limitations: 'Network-wide DNS sinkholing requires Firewall/DNS gateway connector.',
  },
  {
    engineId: 'cp_home_network_shield',
    name: 'Home Network & Router Guard',
    domainScope: 'personal',
    category: 'Personal & Citizen Safety',
    capabilities: ['Exposed management port check', 'Rogue DHCP/ARP anomaly flags', 'Weak UPnP/SMB posture audit'],
    limitations: 'Router firewall push requires router/UPnP or agent telemetry on local LAN.',
  },
  {
    engineId: 'cp_website_uptime_guard',
    name: 'Website Availability & Latency Monitor',
    domainScope: 'enterprise',
    category: 'Web & API Protection',
    capabilities: ['HTTP(S) liveness probes', 'Latency & status-code tracking', 'SSRF-safe DNS resolution'],
    limitations: 'Monitors authorized targets from platform runtime egress.',
  },
  {
    engineId: 'cp_tls_certificate_watch',
    name: 'TLS & Security Header Posture Guard',
    domainScope: 'enterprise',
    category: 'Web & API Protection',
    capabilities: ['X.509 expiry & protocol check', 'HSTS/CSP/XFO header audit', 'Mixed-content indicators'],
    limitations: 'TLS socket probe requires reachable HTTPS port.',
  },
  {
    engineId: 'cp_web_defacement_integrity',
    name: 'Website Defacement & SHA-256 Drift Guard',
    domainScope: 'enterprise',
    category: 'Web & API Protection',
    capabilities: ['SHA-256 DOM baseline capture', 'Defacement & injected script drift alerts', 'Route change tracking'],
    limitations: 'Dynamic anti-bot SPAs may exhibit expected hash variance without API normalization.',
  },
  {
    engineId: 'cp_api_abuse_shield',
    name: 'API Security, Rate-Limit & Error Leak Monitor',
    domainScope: 'enterprise',
    category: 'Web & API Protection',
    capabilities: ['Rate-limit header presence check', 'Stack-trace & secret error disclosure detection', 'Latency anomaly tracking'],
    limitations: 'Inline API throttling enforces via WAF/Gateway connector or controlled local rate-limit blocklist.',
  },
  {
    engineId: 'cp_email_phishing_guard',
    name: 'Enterprise Email Security & BEC Guard',
    domainScope: 'enterprise',
    category: 'Email & Collaboration Defense',
    capabilities: ['Live DNS SPF & DMARC checks', 'Reply-To spoofing detection', 'Executive BEC & executable attachment traps'],
    limitations: 'Auto-quarantine inside M365/Google Workspace requires Email Gateway connector.',
  },
  {
    engineId: 'cp_endpoint_edr_core',
    name: 'Endpoint EDR Behavior & Process Guard',
    domainScope: 'enterprise',
    category: 'Endpoint & Identity Defense',
    capabilities: ['Suspicious LOLBin/shell detection', 'Privilege escalation heuristics', 'Agent process telemetry correlation'],
    limitations: 'Live endpoint telemetry requires enrolled awm-protection-agent or EDR connector.',
  },
  {
    engineId: 'cp_file_integrity_monitor',
    name: 'File Integrity & Critical Binary SHA-256 Monitor',
    domainScope: 'enterprise',
    category: 'Endpoint & Identity Defense',
    capabilities: ['Baseline SHA-256 drift alerts', 'Unauthorized /etc /bin /System modifications', 'Tamper evidence chain'],
    limitations: 'Relies on agent FIM snapshots or uploaded file manifest digests.',
  },
  {
    engineId: 'cp_ransomware_behavior_guard',
    name: 'Ransomware Shadow-Copy & Encryption Guard',
    domainScope: 'enterprise',
    category: 'Endpoint & Identity Defense',
    capabilities: ['vssadmin/wbadmin shadow-copy deletion alerts', 'Mass rename/entropy spike signals', 'Early containment trigger'],
    limitations: 'Host isolation requires approved controlled containment or connected EDR.',
  },
  {
    engineId: 'cp_network_perimeter_ids',
    name: 'Network Perimeter, Firewall & IDS/IPS Analyzer',
    domainScope: 'enterprise',
    category: 'Network & Data Defense',
    capabilities: ['Port sweep & SYN flood telemetry', 'Beaconing interval detection', 'Dangerous open port alerts (23/445/3389)'],
    limitations: 'Hardware firewall rule pushes require connected Firewall or IDS/IPS connector.',
  },
  {
    engineId: 'cp_database_security_guard',
    name: 'Database Auth, Exfiltration & Query Guard',
    domainScope: 'enterprise',
    category: 'Network & Data Defense',
    capabilities: ['Brute-force auth detection', 'Bulk table dump/DROP DDL anomalies', 'Public DB exposure flags'],
    limitations: 'Deep query blocking requires connected Database Audit proxy.',
  },
  {
    engineId: 'cp_dlp_sensitive_inspector',
    name: 'DLP Secrets, PII & Cardholder Redaction Guard',
    domainScope: 'enterprise',
    category: 'Network & Data Defense',
    capabilities: ['Luhn payment card detection', 'Private key & cloud token regex scans', 'Sensitive export flagging'],
    limitations: 'Inspects ingested telemetry/payloads without storing unredacted card numbers.',
  },
  {
    engineId: 'cp_org_identity_protection',
    name: 'Enterprise IAM, Impossible Travel & Token Guard',
    domainScope: 'enterprise',
    category: 'Endpoint & Identity Defense',
    capabilities: ['MFA bypass & failed login bursts', 'Admin role escalation alerts', 'Local session revocation enforcement'],
    limitations: 'External Okta/Entra revocation requires Identity Provider connector.',
  },
  {
    engineId: 'cp_server_vm_health_guard',
    name: 'Physical Server & VM Compute Resource Guard',
    domainScope: 'infrastructure',
    category: 'Compute & Infrastructure',
    capabilities: ['CPU/RAM/disk saturation alerts', 'Kernel & SSH posture checks', 'Missed heartbeat OFFLINE tracking'],
    limitations: 'Requires enrolled host protection agent heartbeats.',
  },
  {
    engineId: 'cp_os_hardening_auditor',
    name: 'Multi-OS Baseline Hardening Auditor',
    domainScope: 'infrastructure',
    category: 'Compute & Infrastructure',
    capabilities: ['Linux/Windows/macOS firewall & SSH audit checks', 'Audit daemon verification', 'CIS-aligned drift telemetry'],
    limitations: 'Evaluates reported OS configuration posture from connected host agents.',
  },
  {
    engineId: 'cp_cloud_posture_guard',
    name: 'Cloud Infrastructure (AWS/Azure/GCP) Guard',
    domainScope: 'infrastructure',
    category: 'Compute & Infrastructure',
    capabilities: ['Public bucket & IAM wildcard drift alerts', 'Security group 0.0.0.0/0 checks', 'Control-plane audit signals'],
    limitations: 'Live cloud inventory polling requires Cloud AWS/Azure/GCP connector.',
  },
  {
    engineId: 'cp_container_k8s_shield',
    name: 'Container & Kubernetes Runtime Guard',
    domainScope: 'infrastructure',
    category: 'Compute & Infrastructure',
    capabilities: ['Privileged pod & hostPath alerts', 'Root container execution checks', 'Cluster API exposure monitoring'],
    limitations: 'Live cluster admission enforcement requires Kubernetes connector.',
  },
  {
    engineId: 'cp_backup_recovery_verifier',
    name: 'Backup Integrity & Ransomware Recovery Verifier',
    domainScope: 'infrastructure',
    category: 'Compute & Infrastructure',
    capabilities: ['Strict 64-char SHA-256 backup validation', 'Active CRITICAL alert gate before clean restore', 'RPO/RTO compliance'],
    limitations: 'Immutable snapshot locking on external storage requires Backup Vault connector.',
  },
  {
    engineId: 'cp_ioc_threat_correlator',
    name: 'Live Threat Intel & SOC IOC Matcher',
    domainScope: 'universal',
    category: 'Correlation & Governance',
    capabilities: ['Cross-matches telemetry IPs/domains/hashes against soc_iocs', 'Real-time IOC hit counting', 'SOC alert bridging'],
    limitations: 'External MISP/STIX feed sync requires configured threat-intel provider.',
  },
  {
    engineId: 'cp_ddos_traffic_anomaly',
    name: 'DDoS & Traffic Flood Anomaly Detector',
    domainScope: 'universal',
    category: 'Correlation & Governance',
    capabilities: ['HTTP 429/503 surge correlation', 'Bandwidth & connection spike flags', 'Upstream mitigation gating'],
    limitations: 'Volumetric BGP/anycast scrubbing requires DDoS Mitigation connector.',
  },
  {
    engineId: 'cp_policy_compliance_evaluator',
    name: 'Continuous Policy, Heartbeat & Drift Evaluator',
    domainScope: 'universal',
    category: 'Correlation & Governance',
    capabilities: ['Automated status recomputation', 'Heartbeat timeout OFFLINE transitions', 'Human approval gate enforcement'],
    limitations: 'Strict zero-trust model: never promotes unverified assets to PROTECTED.',
  },
  {
    engineId: 'cp_forensic_evidence_sealer',
    name: 'Telemetry & Incident Forensic SHA-256 Sealer',
    domainScope: 'universal',
    category: 'Correlation & Governance',
    capabilities: ['SHA-256 sealing of raw telemetry', 'Dual-write bridging to SOC SIEM', 'Immutable posture report digests'],
    limitations: 'Full legal chain-of-custody transfers link to Investigation Case Evidence Vault.',
  },
];

export interface EngineDetectionFinding {
  engineId: string;
  title: string;
  description: string;
  severity: 'CRITICAL' | 'HIGH' | 'MEDIUM' | 'LOW' | 'INFO';
  classification: CpEvidenceClassification;
  mitreTactic?: string;
  mitreTechnique?: string;
  recommendedAction: string;
  evidence: Record<string, unknown>;
}

export function syncCpEngineCatalog(): CpEngineHealthRecord[] {
  const db = getDb();
  const now = new Date().toISOString();
  const upsert = db.prepare(`
    INSERT INTO cp_engine_health (
      engine_id, name, domain_scope, category, version, health_status, execution_status,
      capabilities_json, limitations, executions_count, last_executed_at, last_error, updated_at
    ) VALUES (?, ?, ?, ?, '1.0.0', 'OPERATIONAL', 'IDLE', ?, ?, 0, NULL, NULL, ?)
    ON CONFLICT(engine_id) DO UPDATE SET
      name = excluded.name,
      domain_scope = excluded.domain_scope,
      category = excluded.category,
      capabilities_json = excluded.capabilities_json,
      limitations = excluded.limitations,
      updated_at = excluded.updated_at
  `);

  for (const spec of CP_ENGINE_CATALOG) {
    upsert.run(
      spec.engineId,
      spec.name,
      spec.domainScope,
      spec.category,
      JSON.stringify(spec.capabilities),
      spec.limitations,
      now
    );
  }

  return db
    .prepare('SELECT * FROM cp_engine_health ORDER BY domain_scope, category, name')
    .all() as unknown as CpEngineHealthRecord[];
}

export function markCpEngineExecution(params: {
  engineId: string;
  executionStatus: 'COMPLETED' | 'FAILED';
  error?: string | null;
}) {
  const db = getDb();
  const now = new Date().toISOString();
  db.prepare(`
    UPDATE cp_engine_health
    SET execution_status = ?,
        health_status = CASE WHEN ? = 'FAILED' THEN 'DEGRADED' ELSE 'OPERATIONAL' END,
        executions_count = executions_count + 1,
        last_executed_at = ?,
        last_error = ?,
        updated_at = ?
    WHERE engine_id = ?
  `).run(
    params.executionStatus,
    params.executionStatus,
    now,
    params.error || null,
    now,
    params.engineId
  );
}

async function probeTlsCertificate(hostname: string, port = 443): Promise<{
  checked: boolean;
  valid?: boolean;
  daysRemaining?: number;
  protocol?: string | null;
  subject?: string;
  issuer?: string;
  error?: string;
}> {
  return new Promise((resolve) => {
    const socket = tls.connect(
      {
        host: hostname,
        port,
        servername: hostname,
        rejectUnauthorized: false,
        timeout: 4000,
      },
      () => {
        try {
          const cert = socket.getPeerCertificate();
          const authorized = socket.authorized;
          const protocol = socket.getProtocol();
          const validToMs = cert?.valid_to ? Date.parse(cert.valid_to) : NaN;
          const daysRemaining = Number.isFinite(validToMs)
            ? Math.floor((validToMs - Date.now()) / 86400_000)
            : undefined;
          socket.end();
          resolve({
            checked: true,
            valid: authorized,
            daysRemaining,
            protocol: protocol || undefined,
            subject: Array.isArray(cert?.subject?.CN) ? cert.subject.CN[0] : cert?.subject?.CN,
            issuer: (() => {
              const raw = cert?.issuer?.O || cert?.issuer?.CN;
              return Array.isArray(raw) ? raw[0] : raw;
            })(),
          });
        } catch (err) {
          socket.destroy();
          resolve({ checked: false, error: err instanceof Error ? err.message : 'TLS read error' });
        }
      }
    );
    socket.on('timeout', () => {
      socket.destroy();
      resolve({ checked: false, error: 'TLS probe timed out' });
    });
    socket.on('error', (err) => {
      resolve({ checked: false, error: err.message });
    });
  });
}

export async function runWebsiteProtectionCheck(params: {
  url: string;
  previousBodySha256?: string | null;
  allowLocalFixture: boolean;
  organizationId: string;
  departmentId?: string | null;
}): Promise<{
  reachable: boolean;
  statusCode: number | null;
  latencyMs: number;
  bodySha256: string | null;
  missingSecurityHeaders: string[];
  discoveredPaths: string[];
  tls: Record<string, unknown>;
  dnsRecords: Record<string, unknown>;
  findings: EngineDetectionFinding[];
  limitations: string[];
}> {
  const safety = validateUrlSafety(params.url);
  if (!safety.valid || !safety.parsed) {
    throw new Error(safety.error || 'Unsafe website URL.');
  }
  const dnsSafety = await validateResolvedAddressSafety(params.url, {
    allowLocalFixture: params.allowLocalFixture,
  });
  if (!dnsSafety.safe) {
    throw new Error(dnsSafety.error || 'SSRF validation blocked target.');
  }

  const parsed = safety.parsed;
  const findings: EngineDetectionFinding[] = [];
  const limitations: string[] = [];
  let statusCode: number | null = null;
  let bodySha256: string | null = null;
  let missingSecurityHeaders: string[] = [];
  const discoveredPaths: string[] = [];
  const start = Date.now();
  let reachable = false;

  try {
    const res = await fetch(params.url, {
      method: 'GET',
      signal: AbortSignal.timeout(6000),
      redirect: 'manual',
    });
    statusCode = res.status;
    reachable = res.status < 500;
    const text = await res.text();
    bodySha256 = crypto.createHash('sha256').update(text).digest('hex');

    const headersLower = new Map<string, string>();
    res.headers.forEach((v, k) => headersLower.set(k.toLowerCase(), v));
    const expectedHeaders = [
      'content-security-policy',
      'x-content-type-options',
      'x-frame-options',
      'referrer-policy',
    ];
    if (parsed.protocol === 'https:') expectedHeaders.push('strict-transport-security');
    missingSecurityHeaders = expectedHeaders.filter((h) => !headersLower.has(h));

    if (missingSecurityHeaders.length > 0) {
      findings.push({
        engineId: 'cp_tls_certificate_watch',
        title: `Missing Web Security Headers (${missingSecurityHeaders.join(', ')})`,
        description: `HTTP probe to ${params.url} did not return recommended protective headers: ${missingSecurityHeaders.join(', ')}.`,
        severity: missingSecurityHeaders.includes('content-security-policy') ? 'MEDIUM' : 'LOW',
        classification: 'misconfiguration',
        recommendedAction: 'Configure reverse proxy or Next.js/web server security headers.',
        evidence: { url: params.url, statusCode, missingSecurityHeaders },
      });
    }

    if (params.previousBodySha256 && params.previousBodySha256 !== bodySha256) {
      findings.push({
        engineId: 'cp_web_defacement_integrity',
        title: 'Website DOM/Content SHA-256 Drift Detected',
        description: `Observed response body hash (${bodySha256.slice(0, 12)}...) differs from stored baseline (${params.previousBodySha256.slice(0, 12)}...).`,
        severity: 'MEDIUM',
        classification: 'anomaly',
        mitreTactic: 'Impact',
        mitreTechnique: 'T1491',
        recommendedAction: 'Inspect deployment diffs or verify authorized content updates before re-baselining.',
        evidence: { previousSha256: params.previousBodySha256, currentSha256: bodySha256 },
      });
    }

    const linkRegex = /href=["']([^"'#]+)["']/gi;
    let m: RegExpExecArray | null;
    while ((m = linkRegex.exec(text)) && discoveredPaths.length < 15) {
      if (m[1].startsWith('/')) discoveredPaths.push(m[1]);
    }
    if (res.status >= 500) {
      findings.push({
        engineId: 'cp_website_uptime_guard',
        title: `Website Returning Server Error HTTP ${res.status}`,
        description: `${params.url} responded with HTTP ${res.status}.`,
        severity: 'HIGH',
        classification: 'anomaly',
        recommendedAction: 'Check upstream application logs and health endpoints.',
        evidence: { url: params.url, statusCode: res.status },
      });
    }
  } catch (err) {
    findings.push({
      engineId: 'cp_website_uptime_guard',
      title: 'Protected Website Unreachable During Probe',
      description: `Live probe to ${params.url} failed: ${err instanceof Error ? err.message : 'network failure'}.`,
      severity: 'CRITICAL',
      classification: 'anomaly',
      recommendedAction: 'Verify web server uptime, DNS resolution, and firewall ingress.',
      evidence: { url: params.url, error: err instanceof Error ? err.message : 'fetch_failed' },
    });
  }

  const latencyMs = Date.now() - start;

  let tlsInfo: Record<string, unknown> = { checked: false, reason: 'Plain HTTP endpoint' };
  if (parsed.protocol === 'https:') {
    const port = parsed.port ? Number(parsed.port) : 443;
    const probed = await probeTlsCertificate(parsed.hostname, port);
    tlsInfo = probed;
    if (probed.checked && (probed.valid === false || (probed.daysRemaining !== undefined && probed.daysRemaining < 14))) {
      findings.push({
        engineId: 'cp_tls_certificate_watch',
        title: probed.valid === false ? 'Invalid TLS Certificate Trust Chain' : `TLS Certificate Expiring Soon (${probed.daysRemaining}d)`,
        description: `TLS check for ${parsed.hostname}:${port} reported valid=${String(probed.valid)}, daysRemaining=${String(probed.daysRemaining)}.`,
        severity: probed.valid === false || (probed.daysRemaining ?? 99) <= 0 ? 'CRITICAL' : 'HIGH',
        classification: 'misconfiguration',
        recommendedAction: 'Renew or re-issue TLS certificate via ACME/PKI before expiry.',
        evidence: probed,
      });
    }
  } else {
    limitations.push('Target uses HTTP without TLS; transport encryption is not verified.');
  }

  let dnsRecords: Record<string, unknown> = { resolvedIps: dnsSafety.resolvedIps };
  if (!params.allowLocalFixture) {
    try {
      const mx = await dns.resolveMx(parsed.hostname).catch(() => []);
      const txt = await dns.resolveTxt(parsed.hostname).catch(() => []);
      dnsRecords = { resolvedIps: dnsSafety.resolvedIps, mxCount: mx.length, txtCount: txt.length };
    } catch {
      // ignore non-critical DNS records
    }
  }

  markCpEngineExecution({ engineId: 'cp_website_uptime_guard', executionStatus: 'COMPLETED' });
  markCpEngineExecution({ engineId: 'cp_tls_certificate_watch', executionStatus: 'COMPLETED' });
  markCpEngineExecution({ engineId: 'cp_web_defacement_integrity', executionStatus: 'COMPLETED' });

  return {
    reachable,
    statusCode,
    latencyMs,
    bodySha256,
    missingSecurityHeaders,
    discoveredPaths,
    tls: tlsInfo,
    dnsRecords,
    findings,
    limitations,
  };
}

export async function runApiProtectionCheck(params: {
  url: string;
  allowLocalFixture: boolean;
  organizationId: string;
  departmentId?: string | null;
}): Promise<{
  reachable: boolean;
  statusCode: number | null;
  latencyMs: number;
  hasRateLimitHeaders: boolean;
  findings: EngineDetectionFinding[];
}> {
  const safety = validateUrlSafety(params.url);
  if (!safety.valid) throw new Error(safety.error || 'Unsafe API URL.');
  const dnsSafety = await validateResolvedAddressSafety(params.url, {
    allowLocalFixture: params.allowLocalFixture,
  });
  if (!dnsSafety.safe) throw new Error(dnsSafety.error || 'SSRF validation blocked API URL.');

  const findings: EngineDetectionFinding[] = [];
  const start = Date.now();
  let statusCode: number | null = null;
  let reachable = false;
  let hasRateLimitHeaders = false;

  try {
    const res = await fetch(params.url, {
      method: 'GET',
      headers: { Accept: 'application/json' },
      signal: AbortSignal.timeout(6000),
      redirect: 'manual',
    });
    statusCode = res.status;
    reachable = res.status < 500;
    const text = await res.text();
    hasRateLimitHeaders = Boolean(
      res.headers.get('x-ratelimit-limit') ||
        res.headers.get('ratelimit-limit') ||
        res.headers.get('retry-after')
    );

    if (!hasRateLimitHeaders) {
      findings.push({
        engineId: 'cp_api_abuse_shield',
        title: 'API Rate-Limit Telemetry Headers Absent',
        description: `Endpoint ${params.url} did not advertise X-RateLimit-Limit or RateLimit-Limit headers.`,
        severity: 'LOW',
        classification: 'misconfiguration',
        recommendedAction: 'Enforce API gateway rate limiting and expose standard rate-limit headers.',
        evidence: { url: params.url, statusCode },
      });
    }

    if (/(stack\s*trace|syntaxerror|sqlite_error|econnrefused|traceback\s*\(most recent)/i.test(text)) {
      findings.push({
        engineId: 'cp_api_abuse_shield',
        title: 'API Internal Error Stack-Trace Disclosure',
        description: `API response body from ${params.url} contains internal runtime stack or database error text.`,
        severity: 'HIGH',
        classification: 'misconfiguration',
        recommendedAction: 'Sanitize API error responses and emit opaque correlation IDs only.',
        evidence: { url: params.url, statusCode, sample: text.slice(0, 220) },
      });
    }
  } catch (err) {
    findings.push({
      engineId: 'cp_api_abuse_shield',
      title: 'Protected API Endpoint Unreachable',
      description: `API liveness check failed: ${err instanceof Error ? err.message : 'network error'}.`,
      severity: 'CRITICAL',
      classification: 'anomaly',
      recommendedAction: 'Inspect API process health and network ingress.',
      evidence: { url: params.url },
    });
  }

  markCpEngineExecution({ engineId: 'cp_api_abuse_shield', executionStatus: 'COMPLETED' });
  return {
    reachable,
    statusCode,
    latencyMs: Date.now() - start,
    hasRateLimitHeaders,
    findings,
  };
}

export async function runEmailSecurityAnalysis(params: {
  domain?: string;
  sender?: string;
  replyTo?: string;
  subject?: string;
  bodyText?: string;
  attachmentNames?: string[];
  checkLiveDns?: boolean;
}): Promise<{
  spfRecord: string | null;
  dmarcRecord: string | null;
  findings: EngineDetectionFinding[];
  limitations: string[];
}> {
  const findings: EngineDetectionFinding[] = [];
  const limitations: string[] = [];
  let spfRecord: string | null = null;
  let dmarcRecord: string | null = null;

  const domain =
    params.domain?.trim() ||
    (params.sender?.includes('@') ? params.sender.split('@')[1]?.trim() : '');

  if (params.checkLiveDns && domain && !domain.endsWith('.local') && !domain.endsWith('.invalid')) {
    try {
      const txtRecords = await dns.resolveTxt(domain);
      const flat = txtRecords.map((chunks) => chunks.join(''));
      spfRecord = flat.find((r) => r.toLowerCase().startsWith('v=spf1')) || null;
      if (!spfRecord) {
        findings.push({
          engineId: 'cp_email_phishing_guard',
          title: `Missing SPF Record on ${domain}`,
          description: `Live DNS TXT query for ${domain} returned no v=spf1 sender authorization record.`,
          severity: 'MEDIUM',
          classification: 'misconfiguration',
          recommendedAction: 'Publish an explicit v=spf1 TXT record restricting authorized mail relays.',
          evidence: { domain },
        });
      }
    } catch (err) {
      limitations.push(`Live SPF DNS lookup failed for ${domain}: ${err instanceof Error ? err.message : 'DNS error'}`);
    }

    try {
      const dmarcRecords = await dns.resolveTxt(`_dmarc.${domain}`);
      const flat = dmarcRecords.map((chunks) => chunks.join(''));
      dmarcRecord = flat.find((r) => r.toLowerCase().startsWith('v=dmarc1')) || null;
      if (!dmarcRecord) {
        findings.push({
          engineId: 'cp_email_phishing_guard',
          title: `Missing DMARC Policy on _dmarc.${domain}`,
          description: `No DMARC TXT policy found for _dmarc.${domain}; domain is exposed to display-name/envelope spoofing.`,
          severity: 'MEDIUM',
          classification: 'misconfiguration',
          recommendedAction: 'Publish v=DMARC1; p=quarantine or p=reject TXT record.',
          evidence: { domain },
        });
      }
    } catch {
      limitations.push(`No _dmarc.${domain} TXT record retrieved during live DNS lookup.`);
    }
  }

  const senderDomain = params.sender?.includes('@') ? params.sender.split('@')[1].toLowerCase().trim() : '';
  const replyDomain = params.replyTo?.includes('@') ? params.replyTo.split('@')[1].toLowerCase().trim() : '';
  if (senderDomain && replyDomain && senderDomain !== replyDomain) {
    findings.push({
      engineId: 'cp_email_phishing_guard',
      title: 'BEC / Phishing Reply-To Domain Mismatch',
      description: `Sender domain (${senderDomain}) does not match Reply-To domain (${replyDomain}), a primary Business Email Compromise indicator.`,
      severity: 'HIGH',
      classification: 'suspicious',
      mitreTactic: 'Initial Access',
      mitreTechnique: 'T1566.002',
      recommendedAction: 'Quarantine message, warn recipient, and inspect outbound mail gateway headers.',
      evidence: { sender: params.sender, replyTo: params.replyTo },
    });
  }

  const dangerousAttachments = (params.attachmentNames || []).filter((name) =>
    /\.(exe|scr|bat|cmd|ps1|vbs|js|hta|iso|img|lnk|xlsm|docm)$/i.test(name.trim())
  );
  if (dangerousAttachments.length > 0) {
    findings.push({
      engineId: 'cp_personal_email_shield',
      title: `Dangerous Executable / Macro Attachment Detected (${dangerousAttachments.join(', ')})`,
      description: `Email carries high-risk executable or macro-enabled payload attachment(s): ${dangerousAttachments.join(', ')}.`,
      severity: 'CRITICAL',
      classification: 'confirmed_malicious',
      mitreTactic: 'Execution',
      mitreTechnique: 'T1204.002',
      recommendedAction: 'Block/quarantine email attachment immediately before user opening.',
      evidence: { dangerousAttachments },
    });
  }

  const bodyAndSubj = `${params.subject || ''}\n${params.bodyText || ''}`;
  if (/\bhttps?:\/\/\d{1,3}(?:\.\d{1,3}){3}/i.test(bodyAndSubj) || /\b(wire transfer|urgent invoice|verify your password|suspended account)\b/i.test(bodyAndSubj)) {
    findings.push({
      engineId: 'cp_browser_dns_safety',
      title: 'Credential Phishing / Urgent Financial Lure Indicator',
      description: 'Message body contains direct IP-literal URL or high-urgency social-engineering lure terminology.',
      severity: 'HIGH',
      classification: 'suspicious',
      mitreTactic: 'Initial Access',
      mitreTechnique: 'T1566',
      recommendedAction: 'Warn user, sinkhole suspicious host/IP if confirmed malicious, and audit mailbox rules.',
      evidence: { subject: params.subject || '', sender: params.sender || '' },
    });
  }

  markCpEngineExecution({ engineId: 'cp_email_phishing_guard', executionStatus: 'COMPLETED' });
  markCpEngineExecution({ engineId: 'cp_personal_email_shield', executionStatus: 'COMPLETED' });
  return { spfRecord, dmarcRecord, findings, limitations };
}

export function evaluateTelemetryWithNativeEngines(params: {
  organizationId: string;
  assetId?: string | null;
  assetCategory?: string;
  osFamily?: string;
  sourceType: string;
  eventCategory: string;
  summary: string;
  payload: Record<string, unknown>;
}): EngineDetectionFinding[] {
  const findings: EngineDetectionFinding[] = [];
  const p = params.payload || {};
  const cmd = String(p.command_line || p.commandLine || '');
  const proc = String(p.process_name || p.processName || '');
  const combinedText = `${params.summary} ${cmd} ${proc} ${JSON.stringify(p)}`;

  // 1. Ransomware behavior check
  if (/(vssadmin\s+delete\s+shadows|wbadmin\s+delete\s+catalog|bcdedit\s+\/set\s+.*recoveryenabled\s+no|mass_encrypt|ransom_note)/i.test(combinedText)) {
    findings.push({
      engineId: 'cp_ransomware_behavior_guard',
      title: 'Ransomware Behavior Detected (Shadow Copy Deletion / Recovery Sabotage)',
      description: `Telemetry indicates ransomware pre-encryption sabotage (${cmd || params.summary}).`,
      severity: 'CRITICAL',
      classification: 'confirmed_malicious',
      mitreTactic: 'Impact',
      mitreTechnique: 'T1490',
      recommendedAction: 'Trigger human-approved host isolation and verify immutable backup snapshot SHA-256.',
      evidence: { process: proc, commandLine: cmd },
    });
    markCpEngineExecution({ engineId: 'cp_ransomware_behavior_guard', executionStatus: 'COMPLETED' });
  }

  // 2. Endpoint EDR LOLBins / reverse shell check
  if (/(powershell\s+-enc|certutil\s+-urlcache|\/dev\/tcp\/|nc\s+-e\s+|mimikatz|chmod\s+\+s\s+\/bin)/i.test(combinedText)) {
    findings.push({
      engineId: 'cp_endpoint_edr_core',
      title: `Suspicious Endpoint Process Execution (${proc || 'shell'})`,
      description: `EDR rules matched high-risk execution signature in command line or process telemetry.`,
      severity: 'HIGH',
      classification: 'suspicious',
      mitreTactic: 'Execution',
      mitreTechnique: 'T1059',
      recommendedAction: 'Triage parent process tree and isolate host if unauthorized.',
      evidence: { process: proc, commandLine: cmd },
    });
    markCpEngineExecution({ engineId: 'cp_endpoint_edr_core', executionStatus: 'COMPLETED' });
  }

  // 3. Server/VM compute anomaly
  const cpu = Number(p.cpu_percent);
  const mem = Number(p.memory_percent);
  const disk = Number(p.disk_percent);
  if ((Number.isFinite(cpu) && cpu >= 95) || (Number.isFinite(mem) && mem >= 95) || (Number.isFinite(disk) && disk >= 95)) {
    findings.push({
      engineId: 'cp_server_vm_health_guard',
      title: 'Compute Resource Exhaustion Threshold Exceeded',
      description: `Host telemetry exceeded 95% threshold (CPU=${String(p.cpu_percent)}%, MEM=${String(p.memory_percent)}%, DISK=${String(p.disk_percent)}%).`,
      severity: 'HIGH',
      classification: 'anomaly',
      recommendedAction: 'Inspect runaway processes, cryptomining activity, or log-volume saturation.',
      evidence: { cpu: p.cpu_percent, mem: p.memory_percent, disk: p.disk_percent },
    });
    markCpEngineExecution({ engineId: 'cp_server_vm_health_guard', executionStatus: 'COMPLETED' });
  }

  // 4. OS hardening posture check
  if (p.firewall_enabled === false || p.ssh_password_auth === true || p.audit_logging_enabled === false) {
    findings.push({
      engineId: 'cp_os_hardening_auditor',
      title: 'OS Hardening Baseline Misconfiguration',
      description: `Host reported weakened controls (firewall_enabled=${String(p.firewall_enabled)}, ssh_password_auth=${String(p.ssh_password_auth)}, audit_logging_enabled=${String(p.audit_logging_enabled)}).`,
      severity: 'MEDIUM',
      classification: 'misconfiguration',
      recommendedAction: 'Enable host firewall, enforce SSH key-only auth, and enable kernel audit logging.',
      evidence: {
        firewall_enabled: p.firewall_enabled,
        ssh_password_auth: p.ssh_password_auth,
        audit_logging_enabled: p.audit_logging_enabled,
      },
    });
    markCpEngineExecution({ engineId: 'cp_os_hardening_auditor', executionStatus: 'COMPLETED' });
  }

  // 5. File integrity monitoring drift
  if (p.fim_drift === true || p.modified_critical_file) {
    findings.push({
      engineId: 'cp_file_integrity_monitor',
      title: `Critical File Integrity SHA-256 Drift (${String(p.modified_critical_file || 'system file')})`,
      description: 'Protected host reported unexpected SHA-256 modification on monitored system path.',
      severity: 'HIGH',
      classification: 'suspicious',
      mitreTactic: 'Persistence',
      mitreTechnique: 'T1543',
      recommendedAction: 'Compare modified file hash against package manifest and check actor session.',
      evidence: { file: p.modified_critical_file, expectedSha: p.expected_sha256, observedSha: p.observed_sha256 },
    });
    markCpEngineExecution({ engineId: 'cp_file_integrity_monitor', executionStatus: 'COMPLETED' });
  }

  // 6. Identity / DB brute-force
  const failedLogins = Number(p.failed_logins || p.failed_attempts || 0);
  if (failedLogins >= 10) {
    const isDb = params.assetCategory === 'database' || params.sourceType.includes('db');
    const engId = isDb ? 'cp_database_security_guard' : 'cp_org_identity_protection';
    findings.push({
      engineId: engId,
      title: `Credential Brute-Force Spike (${failedLogins} failed attempts)`,
      description: `Observed ${failedLogins} consecutive authentication failures targeting ${String(p.user_name || p.target || 'account')}.`,
      severity: failedLogins >= 25 ? 'CRITICAL' : 'HIGH',
      classification: 'suspicious',
      mitreTactic: 'Credential Access',
      mitreTechnique: 'T1110',
      recommendedAction: 'Block offending source IP and trigger session revocation if compromise suspected.',
      evidence: { failedLogins, src_ip: p.src_ip, user_name: p.user_name },
    });
    markCpEngineExecution({ engineId: engId, executionStatus: 'COMPLETED' });
  }

  // 7. DLP secrets / private key check
  if (/(-----BEGIN (?:RSA|EC|OPENSSH) PRIVATE KEY-----|AKIA[0-9A-Z]{16}|ghp_[A-Za-z0-9]{20,})/.test(combinedText)) {
    findings.push({
      engineId: 'cp_dlp_sensitive_inspector',
      title: 'DLP Alert: Unencrypted Secret Key or Cloud Credential in Telemetry',
      description: 'Sensitive credential material pattern matched within monitored telemetry stream.',
      severity: 'CRITICAL',
      classification: 'misconfiguration',
      recommendedAction: 'Rotate exposed credential immediately and scrub source payload.',
      evidence: { sourceType: params.sourceType, redactedMatch: true },
    });
    markCpEngineExecution({ engineId: 'cp_dlp_sensitive_inspector', executionStatus: 'COMPLETED' });
  }

  // 8. Cloud / Container runtime drift
  if (p.privileged_container === true || p.public_bucket_acl === true || p.sg_open_0000 === true) {
    const isCloud = p.public_bucket_acl === true || p.sg_open_0000 === true;
    const engId = isCloud ? 'cp_cloud_posture_guard' : 'cp_container_k8s_shield';
    findings.push({
      engineId: engId,
      title: isCloud ? 'Cloud Exposure Drift (Public Storage / Unrestricted Ingress)' : 'Privileged Container Runtime Detected',
      description: 'Infrastructure telemetry detected high-risk privilege or public ingress drift.',
      severity: 'HIGH',
      classification: 'misconfiguration',
      recommendedAction: 'Restrict IAM/security-group CIDR or enforce non-root PodSecurity policy.',
      evidence: {
        privileged_container: p.privileged_container,
        public_bucket_acl: p.public_bucket_acl,
        sg_open_0000: p.sg_open_0000,
      },
    });
    markCpEngineExecution({ engineId: engId, executionStatus: 'COMPLETED' });
  }

  // 9. Personal Identity & Credential Exposure Check
  if (
    p.breach_exposed === true ||
    p.mfa_enabled === false ||
    p.password_reused === true ||
    Number(p.credential_stuffing_attempts || 0) >= 5
  ) {
    findings.push({
      engineId: 'cp_personal_identity_guard',
      title: p.breach_exposed ? 'Personal Account Exposure / Breach Indicator' : 'Personal Account Identity Hygiene Risk',
      description: `Identity telemetry flagged risk indicators (breach_exposed=${String(p.breach_exposed)}, mfa_enabled=${String(p.mfa_enabled)}, credential_stuffing_attempts=${String(p.credential_stuffing_attempts || 0)}).`,
      severity: p.breach_exposed ? 'CRITICAL' : 'HIGH',
      classification: p.breach_exposed ? 'confirmed_malicious' : 'misconfiguration',
      mitreTactic: 'Credential Access',
      mitreTechnique: 'T1110.004',
      recommendedAction: 'Rotate exposed password immediately and enable phishing-resistant MFA.',
      evidence: {
        breach_exposed: p.breach_exposed,
        mfa_enabled: p.mfa_enabled,
        credential_stuffing_attempts: p.credential_stuffing_attempts,
      },
    });
    markCpEngineExecution({ engineId: 'cp_personal_identity_guard', executionStatus: 'COMPLETED' });
  }

  // 10. Mobile Device Posture Guard
  if (
    p.root_detected === true ||
    p.jailbreak_detected === true ||
    p.os_outdated === true ||
    p.screen_lock_enabled === false ||
    p.usb_debugging_enabled === true
  ) {
    const compromised = p.root_detected === true || p.jailbreak_detected === true;
    findings.push({
      engineId: 'cp_mobile_device_posture',
      title: compromised ? 'Mobile Device Root/Jailbreak Integrity Alert' : 'Mobile Device Security Posture Weakened',
      description: `Device telemetry flagged integrity or lock posture risks (root=${String(p.root_detected)}, jailbreak=${String(p.jailbreak_detected)}, os_outdated=${String(p.os_outdated)}, screen_lock=${String(p.screen_lock_enabled)}).`,
      severity: compromised ? 'CRITICAL' : 'MEDIUM',
      classification: compromised ? 'suspicious' : 'misconfiguration',
      recommendedAction: compromised
        ? 'Quarantine corporate/personal tokens and perform device integrity recovery.'
        : 'Enable device passcode/biometric lock, disable USB debugging, and install OS updates.',
      evidence: {
        root_detected: p.root_detected,
        jailbreak_detected: p.jailbreak_detected,
        os_outdated: p.os_outdated,
        screen_lock_enabled: p.screen_lock_enabled,
      },
    });
    markCpEngineExecution({ engineId: 'cp_mobile_device_posture', executionStatus: 'COMPLETED' });
  }

  // 11. Home Network & Router Guard
  const exposedPorts = Array.isArray(p.exposed_ports) ? p.exposed_ports.map((x) => Number(x)) : [];
  if (
    p.exposed_router_admin === true ||
    p.upnp_enabled === true ||
    p.rogue_dhcp_detected === true ||
    p.default_router_creds === true ||
    ((params.assetCategory === 'home_network' || params.sourceType.includes('home')) &&
      exposedPorts.some((port) => [23, 445, 3389, 7547].includes(port)))
  ) {
    findings.push({
      engineId: 'cp_home_network_shield',
      title: p.rogue_dhcp_detected ? 'Rogue DHCP / LAN Spoofing Indicator' : 'Home Router & LAN Exposure Detected',
      description: `Home network telemetry detected unsafe router/LAN exposure (admin_exposed=${String(p.exposed_router_admin)}, upnp=${String(p.upnp_enabled)}, ports=${JSON.stringify(exposedPorts)}).`,
      severity: p.rogue_dhcp_detected || p.default_router_creds ? 'CRITICAL' : 'HIGH',
      classification: p.rogue_dhcp_detected ? 'suspicious' : 'misconfiguration',
      recommendedAction: 'Disable WAN router management and UPnP, change default router credentials, and block SMB/Telnet ports.',
      evidence: {
        exposed_router_admin: p.exposed_router_admin,
        upnp_enabled: p.upnp_enabled,
        rogue_dhcp_detected: p.rogue_dhcp_detected,
        exposed_ports: exposedPorts,
      },
    });
    markCpEngineExecution({ engineId: 'cp_home_network_shield', executionStatus: 'COMPLETED' });
  }

  // 12. Network Perimeter & IDS/IPS Analyzer
  if (
    p.port_sweep_detected === true ||
    Number(p.syn_flood_rate || 0) >= 100 ||
    p.beaconing_detected === true ||
    Boolean(p.ids_signature_match) ||
    (params.assetCategory !== 'home_network' && exposedPorts.some((port) => [23, 445, 3389, 5900].includes(port)))
  ) {
    findings.push({
      engineId: 'cp_network_perimeter_ids',
      title: p.beaconing_detected
        ? 'Suspicious C2 Beaconing Pattern Detected'
        : p.ids_signature_match
          ? `IDS Signature Alert: ${String(p.ids_signature_match)}`
          : 'Network Perimeter Sweep / High-Risk Port Exposure',
      description: `Perimeter telemetry reported network anomaly or unsafe exposed ports (${JSON.stringify(exposedPorts)}).`,
      severity: p.beaconing_detected || p.ids_signature_match ? 'CRITICAL' : 'HIGH',
      classification: p.beaconing_detected || p.ids_signature_match ? 'suspicious' : 'misconfiguration',
      mitreTactic: p.beaconing_detected ? 'Command and Control' : 'Discovery',
      mitreTechnique: p.beaconing_detected ? 'T1071' : 'T1046',
      recommendedAction: 'Block offending source IP via perimeter firewall rule or review IDS packet capture.',
      evidence: {
        src_ip: p.src_ip,
        port_sweep_detected: p.port_sweep_detected,
        syn_flood_rate: p.syn_flood_rate,
        beaconing_detected: p.beaconing_detected,
        ids_signature_match: p.ids_signature_match,
        exposed_ports: exposedPorts,
      },
    });
    markCpEngineExecution({ engineId: 'cp_network_perimeter_ids', executionStatus: 'COMPLETED' });
  }

  // 13. DDoS & Traffic Flood Anomaly Detector
  if (
    p.http_429_503_spike === true ||
    p.ddos_anomaly === true ||
    Number(p.requests_per_sec || 0) >= 500 ||
    Number(p.active_connections || 0) >= 2000
  ) {
    findings.push({
      engineId: 'cp_ddos_traffic_anomaly',
      title: 'DDoS / Abnormal Traffic Flood Surge Detected',
      description: `Edge telemetry exceeded flood threshold (rps=${String(p.requests_per_sec || 0)}, connections=${String(p.active_connections || 0)}, http_429_503_spike=${String(p.http_429_503_spike)}).`,
      severity: Number(p.requests_per_sec || 0) >= 2000 || p.ddos_anomaly ? 'CRITICAL' : 'HIGH',
      classification: 'anomaly',
      mitreTactic: 'Impact',
      mitreTechnique: 'T1498',
      recommendedAction: 'Enable strict API rate limiting, WAF challenge, or upstream DDoS scrubbing connector.',
      evidence: {
        requests_per_sec: p.requests_per_sec,
        active_connections: p.active_connections,
        http_429_503_spike: p.http_429_503_spike,
      },
    });
    markCpEngineExecution({ engineId: 'cp_ddos_traffic_anomaly', executionStatus: 'COMPLETED' });
  }

  // 14. Match against live SOC IOCs table
  const candidates = [p.src_ip, p.dst_ip, p.domain, p.file_sha256, p.sha256]
    .map((v) => (typeof v === 'string' ? v.trim().toLowerCase() : ''))
    .filter(Boolean);
  if (candidates.length > 0) {
    try {
      const db = getDb();
      for (const val of candidates) {
        const hit = db
          .prepare("SELECT id, indicator_type, threat_family, severity FROM soc_iocs WHERE lower(value) = ? AND status = 'active' LIMIT 1")
          .get(val) as { id: string; indicator_type: string; threat_family: string; severity: string } | undefined;
        if (hit) {
          db.prepare('UPDATE soc_iocs SET hit_count = hit_count + 1, last_seen = ? WHERE id = ?')
            .run(new Date().toISOString(), hit.id);
          findings.push({
            engineId: 'cp_ioc_threat_correlator',
            title: `Live Threat Intel IOC Match: ${val} (${hit.threat_family})`,
            description: `Telemetry indicator ${val} matched active ${hit.indicator_type} IOC in SOC threat feed.`,
            severity: hit.severity.toUpperCase() === 'CRITICAL' ? 'CRITICAL' : 'HIGH',
            classification: 'confirmed_malicious',
            mitreTactic: 'Command and Control',
            mitreTechnique: 'T1071',
            recommendedAction: 'Block matched indicator at perimeter and inspect affected host.',
            evidence: { iocId: hit.id, value: val, threatFamily: hit.threat_family },
          });
          markCpEngineExecution({ engineId: 'cp_ioc_threat_correlator', executionStatus: 'COMPLETED' });
        }
      }
    } catch {
      // non-fatal if soc_iocs unavailable
    }
  }

  return findings;
}
