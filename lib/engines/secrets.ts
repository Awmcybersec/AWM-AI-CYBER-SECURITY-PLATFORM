import {
  completeScanJob,
  createScanJob,
  failScanJob,
  isScanCancelled,
  recordEvidence,
  recordFinding,
  registerScanAbortController,
  updateEngineHealth,
  unregisterScanAbortController,
} from '@/lib/platform/jobs';
import { compileSafeRegex } from '@/lib/security/regex';
import type { Severity } from '@/lib/types';

export interface SecretScanInput {
  filename: string;
  content: string;
}

export interface SecretMatch {
  filename: string;
  line: number;
  ruleName: string;
  severity: Severity;
  maskedValue: string;
  entropy: number;
}

function shannonEntropy(str: string): number {
  const counts = new Map<string, number>();
  for (const ch of str) counts.set(ch, (counts.get(ch) || 0) + 1);
  let entropy = 0;
  for (const count of counts.values()) {
    const p = count / str.length;
    entropy -= p * Math.log2(p);
  }
  return Number(entropy.toFixed(2));
}

export function maskSecret(raw: string): string {
  const trimmed = raw.trim();
  if (trimmed.length <= 8) return '••••••••';
  return `${trimmed.slice(0, 4)}${'•'.repeat(Math.min(14, trimmed.length - 8))}${trimmed.slice(-4)}`;
}

const SECRET_RULES: Array<{
  name: string;
  severity: Severity;
  regex: RegExp;
  minEntropy: number;
}> = [
  {
    name: 'AWS Access Key ID',
    severity: 'critical',
    regex: /\b((?:AKIA|ASIA)[0-9A-Z]{16})\b/g,
    minEntropy: 2.5,
  },
  {
    name: 'GitHub Personal Access Token',
    severity: 'critical',
    regex: /\b(gh[pousr]_[A-Za-z0-9_]{24,}|github_pat_[A-Za-z0-9_]{24,})\b/g,
    minEntropy: 3.0,
  },
  {
    name: 'Google / Gemini API Key Pattern',
    severity: 'critical',
    regex: /\b(AIza[0-9A-Za-z\-_]{30,})\b/g,
    minEntropy: 3.2,
  },
  {
    name: 'Stripe Live Secret Key',
    severity: 'critical',
    regex: /\b(sk_live_[0-9a-zA-Z]{20,})\b/g,
    minEntropy: 3.0,
  },
  {
    name: 'Slack Token',
    severity: 'high',
    regex: /\b(xox[baprs]-[0-9A-Za-z\-]{16,})\b/g,
    minEntropy: 3.0,
  },
  {
    name: 'Private Key PEM Block',
    severity: 'critical',
    regex: /(-----BEGIN (?:RSA |EC |DSA |OPENSSH )?PRIVATE KEY-----)/g,
    minEntropy: 2.0,
  },
  {
    name: 'Database Connection URI with Credentials',
    severity: 'high',
    regex: /\b((?:postgres|postgresql|mysql|mongodb(?:\+srv)?|redis):\/\/[^:\s]+:[^@\s]{4,}@[^\s"']+)/gi,
    minEntropy: 2.5,
  },
  {
    name: 'Generic High-Entropy Secret Assignment',
    severity: 'high',
    regex: /(?:api_?key|secret_?key|auth_?token|client_?secret|db_?password)\s*[:=]\s*["']([A-Za-z0-9\/+_\-]{16,})["']/gi,
    minEntropy: 3.3,
  },
];

export function runSecretsScan(params: {
  files: SecretScanInput[];
  customRegex?: string;
  assetId?: string | null;
  organizationId?: string | null;
  departmentId?: string | null;
  startedBy: string;
}): { scanId: string; matches: SecretMatch[] } {
  if (!params.files || params.files.length === 0) {
    throw new Error('Provide at least one file or git diff to scan.');
  }
  if (params.files.length > 50) {
    throw new Error('Secrets scanner accepts at most 50 files per scan.');
  }
  const totalBytes = params.files.reduce((acc, f) => acc + Buffer.byteLength(f.content || '', 'utf8'), 0);
  if (totalBytes > 2 * 1024 * 1024) {
    throw new Error('Total uploaded content exceeds 2MB secrets scanner limit.');
  }

  // Validate custom regex BEFORE creating scan job
  const customRx = params.customRegex ? compileSafeRegex(params.customRegex, 'g') : null;
  const effOrgId = params.organizationId || 'org-default-enterprise';
  const effDeptId = params.departmentId ?? null;

  const scanId = createScanJob({
    assetId: params.assetId ?? null,
    organizationId: effOrgId,
    departmentId: effDeptId,
    engineId: 'secrets',
    engineName: 'AWM Secrets Scanner',
    mode: 'static',
    targetSummary: `${params.files.length} file(s) / diff`,
    config: { hasCustomRule: Boolean(params.customRegex) },
    startedBy: params.startedBy,
  });

  try {
    const matches: SecretMatch[] = [];
    const controller = registerScanAbortController(scanId);

    for (const file of params.files) {
      if (controller.signal.aborted || isScanCancelled(scanId)) {
        throw new Error('Secrets analysis cancelled or timed out.');
      }
      const lines = file.content.split(/\r?\n/);
      for (let i = 0; i < lines.length; i++) {
        const line = lines[i];
        if (/example|placeholder|your_key_here|MY_GEMINI_API_KEY/i.test(line)) continue;

        for (const rule of SECRET_RULES) {
          rule.regex.lastIndex = 0;
          let m: RegExpExecArray | null;
          while ((m = rule.regex.exec(line)) !== null) {
            const candidate = m[1] || m[0];
            const entropy = shannonEntropy(candidate);
            if (entropy >= rule.minEntropy) {
              matches.push({
                filename: file.filename,
                line: i + 1,
                ruleName: rule.name,
                severity: rule.severity,
                maskedValue: maskSecret(candidate),
                entropy,
              });
            }
          }
        }

        if (customRx) {
          customRx.lastIndex = 0;
          let cm: RegExpExecArray | null;
          while ((cm = customRx.exec(line)) !== null) {
            const candidate = cm[1] || cm[0];
            matches.push({
              filename: file.filename,
              line: i + 1,
              ruleName: 'Custom AWM Secret Rule',
              severity: 'high',
              maskedValue: maskSecret(candidate),
              entropy: shannonEntropy(candidate),
            });
          }
        }
      }
    }

    if (matches.length > 0) {
      const evId = recordEvidence({
        scanId,
        assetId: params.assetId ?? null,
        organizationId: effOrgId,
        departmentId: effDeptId,
        engineId: 'secrets',
        evidenceType: 'masked_secrets',
        title: `Masked Secret Detections (${matches.length} hits)`,
        content: matches,
        rawExcerpt: matches
          .map((m) => `${m.filename}:${m.line} [${m.ruleName}] masked=${m.maskedValue} entropy=${m.entropy}`)
          .join('\n'),
      });

      for (const m of matches) {
        recordFinding({
          scanId,
          assetId: params.assetId ?? null,
          organizationId: effOrgId,
          departmentId: effDeptId,
          engineId: 'secrets',
          title: `Exposed ${m.ruleName} in ${m.filename}:${m.line}`,
          category: 'Secret Exposure',
          severity: m.severity,
          confidence: 'confirmed',
          affectedComponent: `${m.filename}:${m.line} (${m.maskedValue})`,
          detectionMethod: 'AWM Deterministic Pattern + Shannon Entropy Check (Masked)',
          evidenceId: evId,
          verificationInstructions: `Inspect ${m.filename} line ${m.line} directly in repository; secret is intentionally masked in AWM.`,
          remediationGuidance: 'Revoke and rotate the exposed credential immediately, remove from history, and move to a secret manager.',
        });
      }
    }

    unregisterScanAbortController(scanId);
    completeScanJob(scanId);
    updateEngineHealth({
      engineId: 'secrets',
      status: 'OPERATIONAL',
      lastTestStatus: `Scanned ${params.files.length} file(s) (${matches.length} masked secrets found)`,
    });

    return { scanId, matches };
  } catch (err) {
    failScanJob(scanId, err instanceof Error ? err.message : 'Secrets scan failed');
    unregisterScanAbortController(scanId);
    throw err;
  }
}
