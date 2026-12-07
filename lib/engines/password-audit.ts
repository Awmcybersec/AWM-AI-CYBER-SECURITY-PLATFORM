import crypto from 'node:crypto';
import fs from 'node:fs';
import {
  completeScanJob,
  createScanJob,
  failScanJob,
  recordEvidence,
  recordFinding,
  updateEngineHealth,
} from '@/lib/platform/jobs';
import { getEngagementById, validateEngagementTarget } from '@/lib/intelligence/assets-and-paths';
import { resolveWorkspaceFilePath } from '@/lib/runtime/local-executor';
import { runStructuredToolAndWait } from '@/lib/runtime/manager';
import { validateExecutionScope } from '@/lib/security/scope';

export interface HashClassification {
  inputPreview: string;
  detectedType: string;
  hashcatMode: number | null;
  johnFormat: string | null;
  confidence: 'confirmed' | 'firm' | 'tentative';
  salted: boolean;
  notes: string;
}

export interface PasswordStrengthReport {
  length: number;
  entropyBits: number;
  charClasses: string[];
  weaknesses: string[];
  grade: 'CRITICAL' | 'WEAK' | 'MODERATE' | 'STRONG';
}

export function classifyHashFormat(rawHash: string): HashClassification {
  const h = rawHash.trim();
  const preview = h.length > 24 ? `${h.slice(0, 12)}...${h.slice(-6)}` : `${h.slice(0, 6)}...`;

  if (/^\$2[aby]\$\d{2}\$[./A-Za-z0-9]{53}$/.test(h)) {
    return {
      inputPreview: preview,
      detectedType: 'bcrypt (Blowfish)',
      hashcatMode: 3200,
      johnFormat: 'bcrypt',
      confidence: 'confirmed',
      salted: true,
      notes: 'Adaptive key-stretching hash. Resistant to fast GPU brute-force unless cost factor < 10 or password is weak.',
    };
  }
  if (/^\$argon2(id|i|d)\$/i.test(h)) {
    return {
      inputPreview: preview,
      detectedType: 'Argon2 (id/i/d)',
      hashcatMode: null,
      johnFormat: 'argon2',
      confidence: 'confirmed',
      salted: true,
      notes: 'Memory-hard modern password hashing scheme (OWASP recommended).',
    };
  }
  if (/^\$6\$/.test(h)) {
    return {
      inputPreview: preview,
      detectedType: 'sha512crypt (Unix /etc/shadow)',
      hashcatMode: 1800,
      johnFormat: 'sha512crypt',
      confidence: 'confirmed',
      salted: true,
      notes: 'Standard Linux SHA-512 crypt format.',
    };
  }
  if (/^\$5\$/.test(h)) {
    return {
      inputPreview: preview,
      detectedType: 'sha256crypt (Unix)',
      hashcatMode: 7400,
      johnFormat: 'sha256crypt',
      confidence: 'confirmed',
      salted: true,
      notes: 'Unix SHA-256 crypt format.',
    };
  }
  if (/^\$1\$/.test(h)) {
    return {
      inputPreview: preview,
      detectedType: 'md5crypt (Legacy Unix)',
      hashcatMode: 500,
      johnFormat: 'md5crypt',
      confidence: 'confirmed',
      salted: true,
      notes: 'Legacy MD5 crypt format — migrate to Argon2id or yescrypt.',
    };
  }
  if (/^pbkdf2_sha256\$\d+\$/i.test(h)) {
    return {
      inputPreview: preview,
      detectedType: 'Django PBKDF2-SHA256',
      hashcatMode: 10000,
      johnFormat: 'PBKDF2-HMAC-SHA256',
      confidence: 'confirmed',
      salted: true,
      notes: 'Standard Django PBKDF2 hash.',
    };
  }
  if (/^eyJ[A-Za-z0-9_-]+\.eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+$/.test(h)) {
    return {
      inputPreview: preview,
      detectedType: 'JWT (HMAC/Signature Token)',
      hashcatMode: 16500,
      johnFormat: 'HMAC-SHA256',
      confidence: 'confirmed',
      salted: false,
      notes: 'JSON Web Token signature; verify HS256 secret complexity.',
    };
  }
  if (/^[a-f0-9]{32}$/i.test(h)) {
    return {
      inputPreview: preview,
      detectedType: 'MD5 or NTLM (32 hex chars)',
      hashcatMode: 0,
      johnFormat: 'Raw-MD5 / NT',
      confidence: 'firm',
      salted: false,
      notes: 'Unsalted 128-bit digest (either raw MD5 or Windows NTLM mode 1000). High cracking speed.',
    };
  }
  if (/^[a-f0-9]{40}$/i.test(h)) {
    return {
      inputPreview: preview,
      detectedType: 'SHA-1 (40 hex chars)',
      hashcatMode: 100,
      johnFormat: 'Raw-SHA1',
      confidence: 'firm',
      salted: false,
      notes: 'Unsalted SHA-1 digest. Deprecated for credential storage.',
    };
  }
  if (/^[a-f0-9]{64}$/i.test(h)) {
    return {
      inputPreview: preview,
      detectedType: 'SHA-256 (64 hex chars)',
      hashcatMode: 1400,
      johnFormat: 'Raw-SHA256',
      confidence: 'firm',
      salted: false,
      notes: 'Fast unsalted SHA-256 digest without key stretching.',
    };
  }
  if (/^[a-f0-9]{128}$/i.test(h)) {
    return {
      inputPreview: preview,
      detectedType: 'SHA-512 (128 hex chars)',
      hashcatMode: 1700,
      johnFormat: 'Raw-SHA512',
      confidence: 'firm',
      salted: false,
      notes: 'Fast unsalted SHA-512 digest without key stretching.',
    };
  }
  if (/^[^:]+::[^:]*:[a-f0-9]{16}:[a-f0-9]{32}:[a-f0-9]+$/i.test(h)) {
    return {
      inputPreview: preview,
      detectedType: 'NetNTLMv2',
      hashcatMode: 5600,
      johnFormat: 'netntlmv2',
      confidence: 'confirmed',
      salted: true,
      notes: 'SMB/HTTP NTLMv2 challenge-response capture.',
    };
  }

  return {
    inputPreview: preview,
    detectedType: 'Unclassified / Custom Encoding',
    hashcatMode: null,
    johnFormat: null,
    confidence: 'tentative',
    salted: false,
    notes: 'Does not match standard hash signatures; check if Base64 or application-specific HMAC.',
  };
}

export function analyzePasswordPolicyStrength(candidate: string): PasswordStrengthReport {
  const length = candidate.length;
  let charsetSize = 0;
  const charClasses: string[] = [];
  if (/[a-z]/.test(candidate)) {
    charsetSize += 26;
    charClasses.push('lowercase');
  }
  if (/[A-Z]/.test(candidate)) {
    charsetSize += 26;
    charClasses.push('uppercase');
  }
  if (/[0-9]/.test(candidate)) {
    charsetSize += 10;
    charClasses.push('digits');
  }
  if (/[^a-zA-Z0-9]/.test(candidate)) {
    charsetSize += 32;
    charClasses.push('symbols');
  }

  const entropyBits = length > 0 && charsetSize > 0 ? Math.round(length * Math.log2(charsetSize) * 10) / 10 : 0;
  const weaknesses: string[] = [];
  if (length < 12) weaknesses.push('Below NIST/OWASP 12-character minimum recommendation');
  if (charClasses.length < 3) weaknesses.push('Fewer than 3 character classes');
  if (/(password|admin|qwerty|12345|letmein|welcome|changeme)/i.test(candidate)) {
    weaknesses.push('Contains high-frequency dictionary pattern');
  }
  if (/(.)\1{2,}/.test(candidate)) weaknesses.push('Contains repeated character sequences');

  let grade: PasswordStrengthReport['grade'] = 'STRONG';
  if (entropyBits < 35 || weaknesses.some((w) => w.includes('dictionary'))) grade = 'CRITICAL';
  else if (entropyBits < 50 || length < 10) grade = 'WEAK';
  else if (entropyBits < 70 || weaknesses.length > 0) grade = 'MODERATE';

  return { length, entropyBits, charClasses, weaknesses, grade };
}

export async function runPasswordAudit(params: {
  action: 'identify_and_policy' | 'verify_wordlist' | 'runtime_crack';
  engagementId?: string;
  organizationId?: string | null;
  departmentId?: string | null;
  hashes?: string[];
  policyCandidate?: string;
  wordlist?: string[];
  runtimeId?: string;
  tool?: 'hashcat' | 'john';
  hashMode?: number;
  assetId?: string | null;
  approvalId?: string | null;
  startedBy: string;
}) {
  const effOrgId = params.organizationId || 'org-default-enterprise';
  const effDeptId = params.departmentId ?? null;
  const resolvedEngagementId =
    params.engagementId ||
    getEngagementById(null, effOrgId)?.id ||
    (effOrgId === 'org-default-enterprise' ? 'engagement-local-lab' : undefined);
  const workspaceKey = resolvedEngagementId || `org-${effOrgId}`;

  if (params.engagementId) {
    const engCheck = validateEngagementTarget(params.engagementId, 'offline-audit', effOrgId);
    if (!engCheck.allowed) throw new Error(engCheck.reason);
  }

  const hashes = (params.hashes || []).map((h) => h.trim()).filter(Boolean).slice(0, 50);

  if (params.action === 'identify_and_policy') {
    const classifications = hashes.map(classifyHashFormat);
    const policyReport = params.policyCandidate !== undefined ? analyzePasswordPolicyStrength(params.policyCandidate) : null;

    const scanId = createScanJob({
      engagementId: resolvedEngagementId ?? null,
      organizationId: effOrgId,
      departmentId: effDeptId,
      engineId: 'password_audit',
      engineName: 'AWM Password & Hash Audit (Classification + Policy)',
      mode: 'static',
      targetSummary: `${classifications.length} hash(es)`,
      config: { action: params.action, hashCount: classifications.length },
      startedBy: params.startedBy,
    });

    const evId = recordEvidence({
      scanId,
      engagementId: resolvedEngagementId ?? null,
      organizationId: effOrgId,
      departmentId: effDeptId,
      engineId: 'password_audit',
      evidenceType: 'hash_audit',
      title: `Hash Classification & Entropy Audit (${classifications.length} hashes)`,
      content: { classifications, policyReport },
      rawExcerpt: classifications.map((c) => `${c.inputPreview} -> ${c.detectedType} (HC=${c.hashcatMode ?? 'N/A'})`).join('\n'),
    });

    for (const c of classifications) {
      if (!c.salted && c.hashcatMode !== null) {
        recordFinding({
          scanId,
          engagementId: resolvedEngagementId ?? null,
          organizationId: effOrgId,
          departmentId: effDeptId,
          engineId: 'password_audit',
          title: `Weak / Unsalted Password Hash Algorithm Detected (${c.detectedType})`,
          category: 'Cryptographic Storage',
          severity: 'high',
          confidence: c.confidence,
          affectedComponent: `Hash ${c.inputPreview}`,
          detectionMethod: 'AWM Deterministic Hash Classifier',
          evidenceId: evId,
          verificationInstructions: `Inspect hash prefix/length format (${c.detectedType}, Hashcat mode ${c.hashcatMode}).`,
          remediationGuidance: 'Migrate credential storage to Argon2id or high-work-factor bcrypt with unique per-user salts.',
        });
      }
    }

    completeScanJob(scanId);
    updateEngineHealth({
      engineId: 'password_audit',
      status: 'OPERATIONAL',
      lastTestStatus: `Classified ${classifications.length} hash(es)`,
    });

    return { scanId, classifications, policyReport, matches: [], runtimeOutput: null };
  }

  // Wordlist verification or external Hashcat/John requires authorized scope + Human Approval
  if (resolvedEngagementId) {
    const engCheck = validateEngagementTarget(resolvedEngagementId, 'offline-audit', effOrgId);
    if (!engCheck.allowed) throw new Error(engCheck.reason);
  }

  const scope = validateExecutionScope({
    target: '127.0.0.1',
    engineId: 'password_audit',
    requiresActiveApproval: true,
    assetId: params.assetId,
    approvalId: params.approvalId,
    organizationId: effOrgId,
  });
  if (!scope.allowed) {
    throw new Error(scope.reason || 'Offline password auditing requires authorized scope and Human Approval.');
  }

  if (params.action === 'verify_wordlist') {
    const words = (params.wordlist || []).map((w) => w.trim()).filter(Boolean).slice(0, 100);
    if (hashes.length === 0 || words.length === 0) {
      throw new Error('Provide at least one hash and wordlist candidate for controlled verification.');
    }

    const scanId = createScanJob({
      assetId: scope.asset?.id,
      engagementId: resolvedEngagementId ?? null,
      organizationId: effOrgId,
      departmentId: effDeptId,
      engineId: 'password_audit',
      engineName: 'AWM Controlled Fast-Hash Wordlist Verification',
      mode: 'active',
      targetSummary: `${hashes.length} hash(es) / ${words.length} word(s)`,
      config: { hashCount: hashes.length, wordCount: words.length },
      startedBy: params.startedBy,
      approvalId: scope.approval?.id,
    });

    const matches: Array<{ hashPreview: string; algorithm: string; matchedLength: number; maskedMatch: string }> = [];
    for (const h of hashes) {
      const lower = h.toLowerCase();
      for (const word of words) {
        let matchedAlgo: string | null = null;
        if (/^[a-f0-9]{32}$/.test(lower) && crypto.createHash('md5').update(word).digest('hex') === lower) {
          matchedAlgo = 'MD5';
        } else if (/^[a-f0-9]{40}$/.test(lower) && crypto.createHash('sha1').update(word).digest('hex') === lower) {
          matchedAlgo = 'SHA-1';
        } else if (/^[a-f0-9]{64}$/.test(lower) && crypto.createHash('sha256').update(word).digest('hex') === lower) {
          matchedAlgo = 'SHA-256';
        }
        if (matchedAlgo) {
          matches.push({
            hashPreview: `${lower.slice(0, 10)}...`,
            algorithm: matchedAlgo,
            matchedLength: word.length,
            maskedMatch: `${word.slice(0, 1)}${'*'.repeat(Math.max(2, word.length - 1))}`,
          });
          break;
        }
      }
    }

    const evId = recordEvidence({
      scanId,
      assetId: scope.asset?.id,
      engagementId: resolvedEngagementId ?? null,
      organizationId: effOrgId,
      departmentId: effDeptId,
      engineId: 'password_audit',
      evidenceType: 'wordlist_audit',
      title: `Controlled Hash Verification (${matches.length} weak password match(es))`,
      content: { testedHashes: hashes.length, testedWords: words.length, matches },
      rawExcerpt: matches.map((m) => `${m.hashPreview} (${m.algorithm}) matched weak candidate [len=${m.matchedLength}]`).join('\n') || 'No dictionary matches in bounded verification list.',
    });

    for (const m of matches) {
      recordFinding({
        scanId,
        assetId: scope.asset?.id,
        engagementId: resolvedEngagementId ?? null,
        organizationId: effOrgId,
        departmentId: effDeptId,
        engineId: 'password_audit',
        title: `Crackable Credential Digest (${m.algorithm}, Weak Dictionary Password)`,
        category: 'Weak Credential',
        severity: 'critical',
        confidence: 'confirmed',
        affectedComponent: `Digest ${m.hashPreview}`,
        detectionMethod: 'AWM Authorized Offline Hash Verification',
        evidenceId: evId,
        verificationInstructions: `Digest ${m.hashPreview} verified against authorized test wordlist (masked ${m.maskedMatch}).`,
        remediationGuidance: 'Force immediate credential rotation, enforce 14+ character password policy, and adopt Argon2id.',
      });
    }

    completeScanJob(scanId);
    return {
      scanId,
      classifications: hashes.map(classifyHashFormat),
      policyReport: null,
      matches,
      runtimeOutput: null,
    };
  }

  // Runtime execution using real Hashcat or John binary on selected runtime
  const tool = params.tool || 'john';
  const runtimeId = params.runtimeId || 'auto';
  const scanId = createScanJob({
    assetId: scope.asset?.id,
    engagementId: resolvedEngagementId ?? null,
    organizationId: effOrgId,
    departmentId: effDeptId,
    engineId: 'password_audit',
    engineName: `AWM ${tool.toUpperCase()} Runtime Password Audit`,
    mode: 'active',
    targetSummary: `${hashes.length} hash(es) on ${runtimeId}`,
    config: { tool, runtimeId, hashMode: params.hashMode ?? null },
    startedBy: params.startedBy,
    approvalId: scope.approval?.id,
  });

  const cleanupFiles: string[] = [];
  try {
    let execRec;
    if (tool === 'john' && hashes.length > 0) {
      const hashFile = resolveWorkspaceFilePath(workspaceKey, `.awm-john-hashes-${scanId.slice(0, 8)}.txt`);
      const wlFile = resolveWorkspaceFilePath(workspaceKey, `.awm-john-wl-${scanId.slice(0, 8)}.txt`);
      const potFile = resolveWorkspaceFilePath(workspaceKey, `.awm-john-pot-${scanId.slice(0, 8)}.pot`);
      cleanupFiles.push(hashFile, wlFile, potFile);

      const words = (params.wordlist || []).map((w) => w.trim()).filter(Boolean).slice(0, 200);
      const effectiveWords = words.length > 0 ? words : ['password', 'admin123', 'letmein', 'qwerty', 'awm-test'];
      fs.writeFileSync(hashFile, hashes.join('\n') + '\n', 'utf8');
      fs.writeFileSync(wlFile, effectiveWords.join('\n') + '\n', 'utf8');

      const classified = classifyHashFormat(hashes[0]);
      const johnFormat =
        classified.johnFormat === 'Raw-MD5 / NT'
          ? 'Raw-MD5'
          : classified.johnFormat && !classified.johnFormat.includes(' ')
            ? classified.johnFormat
            : null;

      const args = [
        ...(johnFormat ? [`--format=${johnFormat}`] : []),
        `--pot=${potFile}`,
        `--wordlist=${wlFile}`,
        hashFile,
      ];
      execRec = await runStructuredToolAndWait({
        engagementId: workspaceKey,
        organizationId: effOrgId,
        departmentId: effDeptId,
        runtimeId,
        userEmail: params.startedBy,
        binary: 'john',
        args,
        timeoutMs: 60_000,
      });

      const showRec = await runStructuredToolAndWait({
        engagementId: workspaceKey,
        organizationId: effOrgId,
        departmentId: effDeptId,
        runtimeId,
        userEmail: params.startedBy,
        binary: 'john',
        args: [...(johnFormat ? [`--format=${johnFormat}`] : []), `--pot=${potFile}`, '--show', hashFile],
        timeoutMs: 20_000,
      });
      if (showRec.stdout_log.trim()) {
        execRec = {
          ...execRec,
          stdout_log: `${execRec.stdout_log}\n--- john --show ---\n${showRec.stdout_log}`.trim(),
        };
      }
    } else {
      const args = tool === 'hashcat' ? ['--version'] : ['--list=build-info'];
      execRec = await runStructuredToolAndWait({
        engagementId: workspaceKey,
        organizationId: effOrgId,
        departmentId: effDeptId,
        runtimeId,
        userEmail: params.startedBy,
        binary: tool,
        args,
        timeoutMs: 60_000,
      });
    }

    if (execRec.status === 'failed' && execRec.exit_code !== 0) {
      throw new Error(execRec.stderr_log || execRec.stdout_log || `${tool} exited with code ${execRec.exit_code}`);
    }

    recordEvidence({
      scanId,
      assetId: scope.asset?.id,
      engagementId: resolvedEngagementId ?? null,
      organizationId: effOrgId,
      departmentId: effDeptId,
      engineId: 'password_audit',
      evidenceType: `${tool}_runtime`,
      title: `${tool} Runtime Execution (${runtimeId})`,
      content: { pid: execRec.pid, exitCode: execRec.exit_code, stdout: execRec.stdout_log },
      rawExcerpt: execRec.stdout_log || execRec.stderr_log,
    });

    completeScanJob(scanId);
    return {
      scanId,
      classifications: hashes.map(classifyHashFormat),
      policyReport: null,
      matches: [],
      runtimeOutput: {
        pid: execRec.pid,
        exitCode: execRec.exit_code,
        stdout: execRec.stdout_log,
        stderr: execRec.stderr_log,
        runtimeId: execRec.runtime_id,
      },
    };
  } catch (err) {
    failScanJob(scanId, err instanceof Error ? err.message : 'Password audit runtime execution failed');
    throw err;
  } finally {
    for (const f of cleanupFiles) {
      try {
        fs.rmSync(f, { force: true });
      } catch {
        // ignore
      }
    }
  }
}
