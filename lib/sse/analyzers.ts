import crypto from 'node:crypto';
import * as acorn from 'acorn';
import { runCloudIacAnalysis } from '@/lib/engines/cloud-iac';
import { runContainerSecurityAnalysis } from '@/lib/engines/container';
import { analyzeJwtToken } from '@/lib/engines/jwt';
import { runMobileApkAnalysis } from '@/lib/engines/mobile';
import { runSastAnalysis } from '@/lib/engines/sast';
import { runScaAnalysis } from '@/lib/engines/sca';
import { maskSecret, runSecretsScan } from '@/lib/engines/secrets';
import type {
  SseConfidence,
  SseFindingDomain,
  SseSeverity,
  SseSourceFileEntry,
} from '@/lib/types';
import type { ProjectDiscoverySummary } from './ingestion';

export interface NormalizedAnalyzerFinding {
  sourceType: 'native_engine' | 'ai_agent' | 'correlated';
  sourceId: string;
  title: string;
  category: string;
  domain: SseFindingDomain;
  severity: SseSeverity;
  confidence: SseConfidence;
  filePath: string;
  lineNumber: number;
  evidence: string;
  rootCause: string;
  technicalExplanation: string;
  potentialImpact: string;
  recommendedRemediation: string;
  cweId: string | null;
  owaspCategory: string | null;
  cvssScore: number | null;
  correlatedSources?: string[];
}

export interface NativeSuiteExecutionResult {
  findings: NormalizedAnalyzerFinding[];
  executedAnalyzers: Array<{
    id: string;
    name: string;
    kind: 'reused_awm_engine' | 'new_native_analyzer';
    status: 'completed' | 'skipped' | 'failed';
    findingsCount: number;
    note: string;
  }>;
  coveragePct: number;
  limitations: string[];
}

function mapSeverity(raw: string): SseSeverity {
  const up = raw.toUpperCase();
  if (up === 'CRITICAL') return 'CRITICAL';
  if (up === 'HIGH') return 'HIGH';
  if (up === 'MEDIUM') return 'MEDIUM';
  if (up === 'LOW') return 'LOW';
  return 'INFORMATIONAL';
}

function mapConfidence(raw: string): SseConfidence {
  const low = raw.toLowerCase();
  if (low === 'confirmed') return 'confirmed';
  if (low === 'firm' || low === 'strongly_suspected') return 'strongly_suspected';
  if (low === 'tentative' || low === 'potential' || low === 'potential_weakness') return 'potential_weakness';
  return 'informational';
}

function inferDomain(filePath: string, category: string, title: string): SseFindingDomain {
  const txt = `${filePath} ${category} ${title}`.toLowerCase();
  if (txt.includes('sql') || txt.includes('database') || txt.includes('migration') || txt.includes('schema') || txt.includes('prisma')) {
    return 'database';
  }
  if (txt.includes('jwt') || txt.includes('auth') || txt.includes('rbac') || txt.includes('session') || txt.includes('cookie') || txt.includes('credential')) {
    return 'auth';
  }
  if (txt.includes('dependency') || txt.includes('cve') || txt.includes('sca') || txt.includes('supply')) {
    return 'supply_chain';
  }
  if (txt.includes('docker') || txt.includes('kubernetes') || txt.includes('terraform') || txt.includes('iac') || txt.includes('container')) {
    return 'infrastructure';
  }
  if (txt.includes('android') || txt.includes('mobile') || txt.includes('apk')) {
    return 'mobile';
  }
  if (txt.includes('/api/') || txt.includes('api') || txt.includes('cors') || txt.includes('graphql')) {
    return 'api';
  }
  if (txt.includes('xss') || txt.includes('dom') || txt.includes('innerhtml') || filePath.endsWith('.tsx') || filePath.endsWith('.jsx')) {
    return 'frontend';
  }
  return 'backend';
}

function defaultCweForCategory(category: string, title: string): { cwe: string; owasp: string; cvss: number } {
  const txt = `${category} ${title}`.toLowerCase();
  if (txt.includes('sql')) return { cwe: 'CWE-89', owasp: 'A03:2021-Injection', cvss: 8.8 };
  if (txt.includes('command')) return { cwe: 'CWE-78', owasp: 'A03:2021-Injection', cvss: 9.4 };
  if (txt.includes('eval') || txt.includes('code injection')) return { cwe: 'CWE-94', owasp: 'A03:2021-Injection', cvss: 9.1 };
  if (txt.includes('xss') || txt.includes('scripting')) return { cwe: 'CWE-79', owasp: 'A03:2021-Injection', cvss: 6.5 };
  if (txt.includes('path traversal')) return { cwe: 'CWE-22', owasp: 'A01:2021-Broken Access Control', cvss: 7.5 };
  if (txt.includes('secret') || txt.includes('credential')) return { cwe: 'CWE-798', owasp: 'A07:2021-Identification and Authentication Failures', cvss: 8.2 };
  if (txt.includes('deserialization')) return { cwe: 'CWE-502', owasp: 'A08:2021-Software and Data Integrity Failures', cvss: 8.6 };
  if (txt.includes('dependency') || txt.includes('cve')) return { cwe: 'CWE-1104', owasp: 'A06:2021-Vulnerable and Outdated Components', cvss: 7.5 };
  if (txt.includes('auth') || txt.includes('jwt') || txt.includes('session')) return { cwe: 'CWE-287', owasp: 'A07:2021-Identification and Authentication Failures', cvss: 7.4 };
  if (txt.includes('cors') || txt.includes('config') || txt.includes('header')) return { cwe: 'CWE-16', owasp: 'A05:2021-Security Misconfiguration', cvss: 5.9 };
  if (txt.includes('bug') || txt.includes('exception') || txt.includes('null')) return { cwe: 'CWE-390', owasp: 'A04:2021-Insecure Design', cvss: 5.0 };
  if (txt.includes('performance') || txt.includes('n+1') || txt.includes('redos')) return { cwe: 'CWE-400', owasp: 'A04:2021-Insecure Design', cvss: 5.3 };
  return { cwe: 'CWE-710', owasp: 'A04:2021-Insecure Design', cvss: 4.3 };
}

function stripTsBasic(code: string): string {
  return code
    .replace(/:\s*[A-Za-z0-9_<>\[\]|&\s]+(?=[=;,)])/g, '')
    .replace(/\bas\s+[A-Za-z0-9_<>\[\]]+/g, '')
    .replace(/^interface\s+\w+\s*\{[^}]*\}/gm, '')
    .replace(/^type\s+\w+\s*=[^;]+;/gm, '');
}

function tryParseAcorn(content: string): acorn.Node | null {
  try {
    return acorn.parse(content, { ecmaVersion: 'latest', sourceType: 'module', locations: true });
  } catch {
    try {
      return acorn.parse(stripTsBasic(content), { ecmaVersion: 'latest', sourceType: 'module', locations: true });
    } catch {
      return null;
    }
  }
}

function snippetAt(lines: string[], lineOneBased: number): string {
  const from = Math.max(0, lineOneBased - 2);
  const to = Math.min(lines.length, lineOneBased + 2);
  return lines
    .slice(from, to)
    .map((l, i) => `${from + i + 1}: ${l}`)
    .join('\n');
}

// 1. Database Security & Schema/Query Analyzer
function runDatabaseSecurityAnalyzer(files: SseSourceFileEntry[]): NormalizedAnalyzerFinding[] {
  const findings: NormalizedAnalyzerFinding[] = [];
  for (const file of files) {
    const lines = file.content.split(/\r?\n/);
    const isSql = file.language === 'sql' || file.path.endsWith('.prisma');
    for (let i = 0; i < lines.length; i++) {
      const line = lines[i];
      const lineNo = i + 1;
      if (/^\s*(?:--|#|\/\/)/.test(line)) continue;

      if (/(?:SELECT|INSERT|UPDATE|DELETE)\b.*\$\{[^}]+\}/i.test(line) || /["'`](?:SELECT|DELETE|UPDATE)\s+.*["'`]\s*\+\s*[A-Za-z_]/i.test(line)) {
        findings.push({
          sourceType: 'native_engine',
          sourceId: 'native_db_security',
          title: 'Unparameterized SQL String Interpolation / Concatenation',
          category: 'Database SQL Injection Sink',
          domain: 'database',
          severity: 'CRITICAL',
          confidence: 'confirmed',
          filePath: file.path,
          lineNumber: lineNo,
          evidence: snippetAt(lines, lineNo),
          rootCause: 'Dynamic variables are concatenated directly into SQL command text instead of bound parameters.',
          technicalExplanation: 'String interpolation inside SQL queries permits attacker-controlled syntax injection to alter query predicates or execute unintended statements.',
          potentialImpact: 'Unauthorized database read, modification, privilege escalation, or full table compromise.',
          recommendedRemediation: 'Replace interpolated strings with parameterized queries (? or $1 placeholders) via prepared statements or ORM query builders.',
          cweId: 'CWE-89',
          owaspCategory: 'A03:2021-Injection',
          cvssScore: 9.1,
        });
      }

      if (isSql && /\b(?:DELETE\s+FROM|UPDATE\s+\w+\s+SET)\b/i.test(line) && !/\bWHERE\b/i.test(line)) {
        findings.push({
          sourceType: 'native_engine',
          sourceId: 'native_db_security',
          title: 'Unscoped SQL UPDATE/DELETE Without WHERE Clause',
          category: 'Unsafe Database Migration / Query',
          domain: 'database',
          severity: 'HIGH',
          confidence: 'strongly_suspected',
          filePath: file.path,
          lineNumber: lineNo,
          evidence: snippetAt(lines, lineNo),
          rootCause: 'Bulk mutation statement appears without a row-filtering WHERE predicate on the same line.',
          technicalExplanation: 'Executing unscoped DELETE or UPDATE in migration/operational SQL mutates every row in the table.',
          potentialImpact: 'Mass data corruption or irreversible data loss across tenant records.',
          recommendedRemediation: 'Add an explicit WHERE filter or wrap destructive schema migrations in verified transactional guards.',
          cweId: 'CWE-284',
          owaspCategory: 'A04:2021-Insecure Design',
          cvssScore: 7.4,
        });
      }

      if (isSql && /\b(?:password|secret|ssn|private_key)\b/i.test(line) && !/hash|encrypted|digest/i.test(line)) {
        findings.push({
          sourceType: 'native_engine',
          sourceId: 'native_db_security',
          title: 'Potential Plaintext Sensitive Column Name in Schema',
          category: 'Sensitive Data Storage Design',
          domain: 'database',
          severity: 'MEDIUM',
          confidence: 'potential_weakness',
          filePath: file.path,
          lineNumber: lineNo,
          evidence: snippetAt(lines, lineNo),
          rootCause: 'Column identifier implies sensitive secret/PII without a hash/encrypted suffix.',
          technicalExplanation: 'Schema definitions storing passwords or secrets without explicit hashing/encryption naming risk accidental plaintext persistence.',
          potentialImpact: 'Credential or PII exposure if database snapshots or backups leak.',
          recommendedRemediation: 'Store passwords strictly via scrypt/Argon2 hashes (e.g., password_hash) and encrypt sensitive PII at rest.',
          cweId: 'CWE-312',
          owaspCategory: 'A02:2021-Cryptographic Failures',
          cvssScore: 5.9,
        });
      }

      if (/\.(?:$queryRawUnsafe|\$executeRawUnsafe|sequelize\.query\(|knex\.raw\()/i.test(line)) {
        findings.push({
          sourceType: 'native_engine',
          sourceId: 'native_db_security',
          title: 'Dangerous ORM Raw Unparameterized Query Method',
          category: 'ORM Raw Query Sink',
          domain: 'database',
          severity: 'HIGH',
          confidence: 'confirmed',
          filePath: file.path,
          lineNumber: lineNo,
          evidence: snippetAt(lines, lineNo),
          rootCause: 'ORM escape-hatch raw SQL execution API is invoked.',
          technicalExplanation: 'Methods such as $queryRawUnsafe bypass ORM parameterization guarantees.',
          potentialImpact: 'SQL injection if any external input flows into the SQL expression.',
          recommendedRemediation: 'Use safe typed ORM queries or $queryRaw tagged templates with bound parameters.',
          cweId: 'CWE-89',
          owaspCategory: 'A03:2021-Injection',
          cvssScore: 8.4,
        });
      }
    }
  }
  return findings;
}

// 2. Configuration & Headers Security Analyzer
function runConfigAndHeadersAnalyzer(files: SseSourceFileEntry[]): NormalizedAnalyzerFinding[] {
  const findings: NormalizedAnalyzerFinding[] = [];
  for (const file of files) {
    const lines = file.content.split(/\r?\n/);
    for (let i = 0; i < lines.length; i++) {
      const line = lines[i];
      const lineNo = i + 1;

      if (/NODE_TLS_REJECT_UNAUTHORIZED\s*=\s*["']?0["']?|rejectUnauthorized\s*:\s*false|sslmode\s*=\s*disable|verify\s*=\s*False/i.test(line)) {
        findings.push({
          sourceType: 'native_engine',
          sourceId: 'native_config_headers',
          title: 'TLS Certificate Verification Disabled',
          category: 'Transport & TLS Misconfiguration',
          domain: 'infrastructure',
          severity: 'HIGH',
          confidence: 'confirmed',
          filePath: file.path,
          lineNumber: lineNo,
          evidence: snippetAt(lines, lineNo),
          rootCause: 'TLS certificate validation is explicitly disabled in runtime or client configuration.',
          technicalExplanation: 'Disabling TLS verification allows active Man-in-the-Middle interception with self-signed or forged certificates.',
          potentialImpact: 'Credential interception, API payload tampering, and session hijacking.',
          recommendedRemediation: 'Remove rejectUnauthorized: false / verify=False and install trusted CA certificates instead.',
          cweId: 'CWE-295',
          owaspCategory: 'A02:2021-Cryptographic Failures',
          cvssScore: 7.4,
        });
      }

      if (/Access-Control-Allow-Origin["']?\s*[:,]\s*["']\*["']|cors\(\s*\)/i.test(line)) {
        const hasCreds = /credentials\s*:\s*true/i.test(file.content);
        findings.push({
          sourceType: 'native_engine',
          sourceId: 'native_config_headers',
          title: hasCreds
            ? 'Permissive CORS Origin (*) Combined with Credentials'
            : 'Wildcard / Unrestricted CORS Configuration',
          category: 'CORS Misconfiguration',
          domain: 'api',
          severity: hasCreds ? 'HIGH' : 'MEDIUM',
          confidence: 'strongly_suspected',
          filePath: file.path,
          lineNumber: lineNo,
          evidence: snippetAt(lines, lineNo),
          rootCause: 'CORS policy allows arbitrary cross-origin callers without an origin allowlist.',
          technicalExplanation: 'Unrestricted CORS weakens browser same-origin boundaries on authenticated or sensitive API responses.',
          potentialImpact: 'Cross-origin data exfiltration from authenticated browser sessions.',
          recommendedRemediation: 'Configure an explicit allowlist of trusted origins and validate origin headers strictly.',
          cweId: 'CWE-942',
          owaspCategory: 'A05:2021-Security Misconfiguration',
          cvssScore: hasCreds ? 7.5 : 5.3,
        });
      }

      if (/httpOnly\s*:\s*false/i.test(line)) {
        findings.push({
          sourceType: 'native_engine',
          sourceId: 'native_config_headers',
          title: 'Session Cookie Configured Without HttpOnly Flag (httpOnly: false)',
          category: 'Session Cookie Hardening',
          domain: 'auth',
          severity: 'HIGH',
          confidence: 'confirmed',
          filePath: file.path,
          lineNumber: lineNo,
          evidence: snippetAt(lines, lineNo),
          rootCause: 'Cookie option explicitly sets httpOnly to false.',
          technicalExplanation: 'Cookies accessible to document.cookie can be stolen by any client-side XSS injection.',
          potentialImpact: 'Session token theft and full account takeover if XSS exists.',
          recommendedRemediation: 'Set httpOnly: true, secure: process.env.NODE_ENV === "production", and sameSite: "lax".',
          cweId: 'CWE-1004',
          owaspCategory: 'A05:2021-Security Misconfiguration',
          cvssScore: 6.8,
        });
      }

      if ((file.language === 'env' || file.path.toLowerCase().includes('settings')) && /^\s*DEBUG\s*=\s*(?:true|1)\b/i.test(line)) {
        findings.push({
          sourceType: 'native_engine',
          sourceId: 'native_config_headers',
          title: 'Debug Mode Enabled in Configuration',
          category: 'Debug Flag Exposure',
          domain: 'infrastructure',
          severity: 'MEDIUM',
          confidence: 'strongly_suspected',
          filePath: file.path,
          lineNumber: lineNo,
          evidence: snippetAt(lines, lineNo),
          rootCause: 'DEBUG flag defaults to enabled in committed configuration.',
          technicalExplanation: 'Production servers running with DEBUG=true may disclose stack traces, SQL queries, and internal environment keys.',
          potentialImpact: 'Internal architecture and credential leakage via verbose error pages.',
          recommendedRemediation: 'Default DEBUG=false and enable verbose diagnostics only in isolated local development.',
          cweId: 'CWE-489',
          owaspCategory: 'A05:2021-Security Misconfiguration',
          cvssScore: 5.3,
        });
      }
    }
  }
  return findings;
}

// 3. Deterministic Software Bug Detector
function runSoftwareBugAnalyzer(files: SseSourceFileEntry[]): NormalizedAnalyzerFinding[] {
  const findings: NormalizedAnalyzerFinding[] = [];
  for (const file of files) {
    const lines = file.content.split(/\r?\n/);

    // AST-powered checks for JS/TS
    if (file.language === 'javascript' || file.language === 'typescript') {
      const ast = tryParseAcorn(file.content);
      if (ast) {
        const walk = (node: unknown) => {
          if (!node || typeof node !== 'object') return;
          const n = node as Record<string, unknown>;
          const loc = n.loc as { start?: { line?: number } } | undefined;
          const lineNo = loc?.start?.line ?? 1;

          if (n.type === 'CatchClause') {
            const body = n.body as { body?: unknown[] } | undefined;
            if (body && Array.isArray(body.body) && body.body.length === 0) {
              findings.push({
                sourceType: 'native_engine',
                sourceId: 'native_bug_detector',
                title: 'Empty catch Block Swallows Runtime Errors Silently',
                category: 'Error Handling Defect',
                domain: 'bug',
                severity: 'MEDIUM',
                confidence: 'confirmed',
                filePath: file.path,
                lineNumber: lineNo,
                evidence: snippetAt(lines, lineNo),
                rootCause: 'try/catch block contains zero statements inside the catch body.',
                technicalExplanation: 'Silent error swallowing masks failures, leaves state partially mutated, and defeats diagnostic logging.',
                potentialImpact: 'Silent data corruption, missed authorization/validation failures, and difficult incident debugging.',
                recommendedRemediation: 'Log the error safely or rethrow/handle the failure state explicitly.',
                cweId: 'CWE-390',
                owaspCategory: 'A09:2021-Security Logging and Monitoring Failures',
                cvssScore: 4.8,
              });
            }
          }

          if (n.type === 'BinaryExpression' && (n.operator === '==' || n.operator === '!=')) {
            const right = n.right as { type?: string; value?: unknown } | undefined;
            if (right && right.value !== null) {
              findings.push({
                sourceType: 'native_engine',
                sourceId: 'native_bug_detector',
                title: `Loose Equality Operator (${String(n.operator)}) Risking Type Coercion Bug`,
                category: 'Type Coercion Bug',
                domain: 'bug',
                severity: 'LOW',
                confidence: 'confirmed',
                filePath: file.path,
                lineNumber: lineNo,
                evidence: snippetAt(lines, lineNo),
                rootCause: `Uses abstract comparison "${String(n.operator)}" instead of strict equality.`,
                technicalExplanation: 'JavaScript loose equality coerces operands across types (e.g., 0 == "" or "0" == false), leading to subtle authorization and validation bugs.',
                potentialImpact: 'Unexpected conditional branches or weak check bypasses.',
                recommendedRemediation: `Replace "${String(n.operator)}" with strict "${String(n.operator)}=".`,
                cweId: 'CWE-697',
                owaspCategory: 'A04:2021-Insecure Design',
                cvssScore: 3.7,
              });
            }
          }

          for (const val of Object.values(n)) {
            if (Array.isArray(val)) for (const item of val) walk(item);
            else if (val && typeof val === 'object') walk(val);
          }
        };
        walk(ast);
      }
    }

    // Multi-language deterministic bug heuristics
    for (let i = 0; i < lines.length; i++) {
      const line = lines[i];
      const lineNo = i + 1;
      if (/^\s*(?:\/\/|#|\/\*|\*)/.test(line)) continue;

      if (/JSON\.parse\(/.test(line) && !/try\s*\{/.test(lines.slice(Math.max(0, i - 8), i + 1).join('\n'))) {
        findings.push({
          sourceType: 'native_engine',
          sourceId: 'native_bug_detector',
          title: 'Unguarded JSON.parse() Call Without try/catch Error Boundary',
          category: 'Unhandled Exception Risk',
          domain: 'bug',
          severity: 'MEDIUM',
          confidence: 'strongly_suspected',
          filePath: file.path,
          lineNumber: lineNo,
          evidence: snippetAt(lines, lineNo),
          rootCause: 'JSON.parse() is called outside a visible try/catch handler.',
          technicalExplanation: 'Malformed JSON input throws SyntaxError synchronously and can crash request handlers or terminate worker processes.',
          potentialImpact: 'Service unavailability (DoS) on malformed payloads.',
          recommendedRemediation: 'Wrap JSON.parse() in a try/catch block returning a validated 400 error or fallback.',
          cweId: 'CWE-248',
          owaspCategory: 'A04:2021-Insecure Design',
          cvssScore: 5.3,
        });
      }

      if (file.language === 'python' && /except\s*:\s*(?:pass|\.\.\.)/.test(line)) {
        findings.push({
          sourceType: 'native_engine',
          sourceId: 'native_bug_detector',
          title: 'Bare Python "except: pass" Swallows All Exceptions',
          category: 'Error Handling Defect',
          domain: 'bug',
          severity: 'MEDIUM',
          confidence: 'confirmed',
          filePath: file.path,
          lineNumber: lineNo,
          evidence: snippetAt(lines, lineNo),
          rootCause: 'Bare except clause silently ignores SystemExit, KeyboardInterrupt, and application errors.',
          technicalExplanation: 'Catching all BaseException subclasses and passing silently conceals logic failures.',
          potentialImpact: 'Silent operational failures and unsafe control flow continuation.',
          recommendedRemediation: 'Catch specific exception types and log/handle errors explicitly.',
          cweId: 'CWE-396',
          owaspCategory: 'A09:2021-Security Logging and Monitoring Failures',
          cvssScore: 4.5,
        });
      }
    }
  }
  return findings;
}

// 4. Code Quality Analyzer
function runCodeQualityAnalyzer(files: SseSourceFileEntry[]): NormalizedAnalyzerFinding[] {
  const findings: NormalizedAnalyzerFinding[] = [];
  for (const file of files) {
    if (!['typescript', 'javascript', 'python', 'java', 'php', 'go', 'csharp'].includes(file.language)) continue;
    const lines = file.content.split(/\r?\n/);

    if (lines.length > 550) {
      findings.push({
        sourceType: 'native_engine',
        sourceId: 'native_code_quality',
        title: `Oversized Source Module (${lines.length} lines)`,
        category: 'Maintainability & Modularity',
        domain: 'quality',
        severity: 'LOW',
        confidence: 'confirmed',
        filePath: file.path,
        lineNumber: 1,
        evidence: `${file.path} contains ${lines.length} lines of code (>550 threshold).`,
        rootCause: 'Multiple responsibilities are concentrated inside a single source file.',
        technicalExplanation: 'Monolithic source files increase cognitive complexity, merge conflict frequency, and regression probability.',
        potentialImpact: 'Slower review velocity and higher defect density during future changes.',
        recommendedRemediation: 'Decompose into focused domain modules with explicit interfaces.',
        cweId: 'CWE-1120',
        owaspCategory: 'A04:2021-Insecure Design',
        cvssScore: 2.0,
      });
    }

    // Nesting depth estimation
    let maxDepth = 0;
    let maxDepthLine = 1;
    let depth = 0;
    for (let i = 0; i < lines.length; i++) {
      const l = lines[i];
      for (const ch of l) {
        if (ch === '{') {
          depth++;
          if (depth > maxDepth) {
            maxDepth = depth;
            maxDepthLine = i + 1;
          }
        } else if (ch === '}') {
          depth = Math.max(0, depth - 1);
        }
      }
    }
    if (maxDepth >= 7) {
      findings.push({
        sourceType: 'native_engine',
        sourceId: 'native_code_quality',
        title: `Deep Control-Flow Nesting (Depth ${maxDepth})`,
        category: 'Cyclomatic Complexity',
        domain: 'quality',
        severity: 'LOW',
        confidence: 'confirmed',
        filePath: file.path,
        lineNumber: maxDepthLine,
        evidence: snippetAt(lines, maxDepthLine),
        rootCause: 'Deeply nested conditional and loop blocks reduce readability.',
        technicalExplanation: `Nesting depth reached ${maxDepth} levels near line ${maxDepthLine}.`,
        potentialImpact: 'Increased chance of missed edge cases and unreachable paths.',
        recommendedRemediation: 'Apply early returns / guard clauses and extract helper functions.',
        cweId: 'CWE-1121',
        owaspCategory: 'A04:2021-Insecure Design',
        cvssScore: 2.0,
      });
    }

    // Duplication check on normalized non-empty lines (>= 6 consecutive identical lines)
    const blockMap = new Map<string, number>();
    const cleanLines = lines.map((l) => l.trim());
    let dupReported = false;
    for (let i = 0; i <= cleanLines.length - 6; i++) {
      const slice = cleanLines.slice(i, i + 6);
      if (slice.some((s) => s.length < 12 || s.startsWith('import ') || s.startsWith('//'))) continue;
      const hash = crypto.createHash('sha1').update(slice.join('\n')).digest('hex');
      const prev = blockMap.get(hash);
      if (prev !== undefined && !dupReported) {
        dupReported = true;
        findings.push({
          sourceType: 'native_engine',
          sourceId: 'native_code_quality',
          title: `Duplicated 6+ Line Code Block (lines ${prev + 1} and ${i + 1})`,
          category: 'Code Duplication',
          domain: 'quality',
          severity: 'INFORMATIONAL',
          confidence: 'confirmed',
          filePath: file.path,
          lineNumber: i + 1,
          evidence: slice.join('\n'),
          rootCause: 'Identical non-trivial logic repeated inside module.',
          technicalExplanation: 'Duplicated code means bug fixes or security patches must be applied in multiple places.',
          potentialImpact: 'Inconsistent patch coverage and maintenance drift.',
          recommendedRemediation: 'Extract shared logic into a single reusable helper function.',
          cweId: 'CWE-1041',
          owaspCategory: 'A04:2021-Insecure Design',
          cvssScore: 1.5,
        });
      } else {
        blockMap.set(hash, i);
      }
    }
  }
  return findings;
}

// 5. Performance Engineering Analyzer
function runPerformanceAnalyzer(files: SseSourceFileEntry[]): NormalizedAnalyzerFinding[] {
  const findings: NormalizedAnalyzerFinding[] = [];
  for (const file of files) {
    const lines = file.content.split(/\r?\n/);
    const isRouteOrAsync = /\/api\/|route\.|controller|service|async\s+function|async\s*\(/i.test(`${file.path}\n${file.content}`);

    for (let i = 0; i < lines.length; i++) {
      const line = lines[i];
      const lineNo = i + 1;
      if (/^\s*(?:\/\/|#)/.test(line)) continue;

      if (isRouteOrAsync && /\bfs\.(?:readFileSync|writeFileSync|existsSync|readdirSync|statSync)|child_process\.execSync/.test(line)) {
        findings.push({
          sourceType: 'native_engine',
          sourceId: 'native_performance',
          title: 'Synchronous Blocking Filesystem/Process Call on Async Execution Path',
          category: 'Event Loop Blocking',
          domain: 'performance',
          severity: 'MEDIUM',
          confidence: 'strongly_suspected',
          filePath: file.path,
          lineNumber: lineNo,
          evidence: snippetAt(lines, lineNo),
          rootCause: 'Blocking *Sync I/O call blocks Node.js single-threaded event loop during concurrent requests.',
          technicalExplanation: 'Blocking filesystem or subprocess calls stall all concurrent connections until completion.',
          potentialImpact: 'Severe latency spikes and throughput degradation under concurrent load.',
          recommendedRemediation: 'Migrate to async promises equivalents (fs/promises readFile, writeFile, stat).',
          cweId: 'CWE-1050',
          owaspCategory: 'A04:2021-Insecure Design',
          cvssScore: 4.3,
        });
      }

      if (/\bfor\s*\(/.test(line)) {
        const windowStr = lines.slice(i + 1, Math.min(lines.length, i + 12)).join('\n');
        if (/\bfor\s*\(/.test(windowStr) && !/break\b/.test(windowStr)) {
          findings.push({
            sourceType: 'native_engine',
            sourceId: 'native_performance',
            title: 'Nested Loop Pattern (Potential O(n²) Algorithmic Complexity)',
            category: 'Algorithmic Complexity',
            domain: 'performance',
            severity: 'LOW',
            confidence: 'potential_weakness',
            filePath: file.path,
            lineNumber: lineNo,
            evidence: snippetAt(lines, lineNo),
            rootCause: 'Nested iterative loop without indexed Set/Map lookup.',
            technicalExplanation: 'Nested loops over growing collections scale quadratically and degrade latency.',
            potentialImpact: 'CPU exhaustion on large input datasets.',
            recommendedRemediation: 'Pre-index the inner collection using a Set or Map for O(1) lookups.',
            cweId: 'CWE-407',
            owaspCategory: 'A04:2021-Insecure Design',
            cvssScore: 3.5,
          });
        }
        if (/\bawait\s+(?:db|prisma|fetch|axios|pool\.query)/i.test(windowStr)) {
          findings.push({
            sourceType: 'native_engine',
            sourceId: 'native_performance',
            title: 'Sequential Await Database/Network Call Inside Loop (N+1 Pattern)',
            category: 'N+1 Query / Network Bottleneck',
            domain: 'performance',
            severity: 'MEDIUM',
            confidence: 'strongly_suspected',
            filePath: file.path,
            lineNumber: lineNo,
            evidence: snippetAt(lines, lineNo),
            rootCause: 'Database or HTTP I/O is awaited sequentially per loop iteration.',
            technicalExplanation: 'Executing N serial queries/requests multiplies round-trip latency by item count.',
            potentialImpact: 'Request timeouts and database connection pool exhaustion.',
            recommendedRemediation: 'Batch queries using IN (...) / Promise.all / bulk fetch prior to iteration.',
            cweId: 'CWE-1049',
            owaspCategory: 'A04:2021-Insecure Design',
            cvssScore: 4.8,
          });
        }
      }
    }
  }
  return findings;
}

// 6. Architecture & Dependency Graph Analyzer
function runArchitectureAnalyzer(files: SseSourceFileEntry[]): NormalizedAnalyzerFinding[] {
  const findings: NormalizedAnalyzerFinding[] = [];
  const graph = new Map<string, string[]>();
  const pathSet = new Set(files.map((f) => f.path));

  const resolveImport = (fromFile: string, spec: string): string | null => {
    if (spec.startsWith('@/')) {
      const target = spec.slice(2);
      for (const ext of ['', '.ts', '.tsx', '.js', '.jsx', '/index.ts', '/index.tsx', '/index.js']) {
        if (pathSet.has(target + ext)) return target + ext;
      }
    } else if (spec.startsWith('.')) {
      const dir = fromFile.includes('/') ? fromFile.slice(0, fromFile.lastIndexOf('/')) : '';
      const rawParts = [...(dir ? dir.split('/') : []), ...spec.split('/')];
      const resolved: string[] = [];
      for (const seg of rawParts) {
        if (!seg || seg === '.') continue;
        if (seg === '..') resolved.pop();
        else resolved.push(seg);
      }
      const joined = resolved.join('/');
      for (const ext of ['', '.ts', '.tsx', '.js', '.jsx', '/index.ts', '/index.tsx']) {
        if (pathSet.has(joined + ext)) return joined + ext;
      }
    }
    return null;
  };

  for (const file of files) {
    const deps: string[] = [];
    const importRx = /(?:import\s+[\s\S]*?\s+from\s+|require\()\s*['"]([^'"]+)['"]/g;
    let m: RegExpExecArray | null;
    while ((m = importRx.exec(file.content)) !== null) {
      const target = resolveImport(file.path, m[1]);
      if (target) deps.push(target);
    }
    graph.set(file.path, Array.from(new Set(deps)));

    if (deps.length >= 16) {
      findings.push({
        sourceType: 'native_engine',
        sourceId: 'native_architecture',
        title: `High Architectural Fan-Out (${deps.length} internal imports)`,
        category: 'Architecture Coupling',
        domain: 'architecture',
        severity: 'LOW',
        confidence: 'confirmed',
        filePath: file.path,
        lineNumber: 1,
        evidence: `Imports ${deps.length} internal modules: ${deps.slice(0, 8).join(', ')}...`,
        rootCause: 'Module coordinates too many internal subsystems directly.',
        technicalExplanation: 'High fan-out creates brittle dependency webs and complicates isolated testing.',
        potentialImpact: 'Tight architectural coupling and cascading change impact.',
        recommendedRemediation: 'Introduce facade/service boundaries or dependency inversion.',
        cweId: 'CWE-1047',
        owaspCategory: 'A04:2021-Insecure Design',
        cvssScore: 2.0,
      });
    }

    // Layer leak check: client React UI component importing node:sqlite or DB client directly
    if (
      (file.path.endsWith('.tsx') || file.path.endsWith('.jsx')) &&
      /'use client'/.test(file.content.slice(0, 120)) &&
      /node:sqlite|from ['"]@\/lib\/db['"]|createConnection\(/i.test(file.content)
    ) {
      findings.push({
        sourceType: 'native_engine',
        sourceId: 'native_architecture',
        title: 'Client UI Component References Server Database Layer',
        category: 'Architectural Layer Violation',
        domain: 'architecture',
        severity: 'HIGH',
        confidence: 'confirmed',
        filePath: file.path,
        lineNumber: 1,
        evidence: 'Client component marked "use client" contains server DB import/reference.',
        rootCause: 'UI presentation layer crosses server persistence boundary.',
        technicalExplanation: 'Server database drivers cannot safely run inside client bundles and risk leaking server secrets or breaking builds.',
        potentialImpact: 'Build failures or inadvertent exposure of internal backend schemas.',
        recommendedRemediation: 'Move database access exclusively to server API routes or Server Actions.',
        cweId: 'CWE-602',
        owaspCategory: 'A04:2021-Insecure Design',
        cvssScore: 6.5,
      });
    }
  }

  // Detect 2-node / small circular dependency cycles deterministically
  const reportedCycles = new Set<string>();
  for (const [a, aDeps] of graph.entries()) {
    for (const b of aDeps) {
      const bDeps = graph.get(b) || [];
      if (bDeps.includes(a)) {
        const key = [a, b].sort().join('<->');
        if (!reportedCycles.has(key)) {
          reportedCycles.add(key);
          findings.push({
            sourceType: 'native_engine',
            sourceId: 'native_architecture',
            title: `Circular Module Dependency (${a} <-> ${b})`,
            category: 'Circular Dependency',
            domain: 'architecture',
            severity: 'LOW',
            confidence: 'confirmed',
            filePath: a,
            lineNumber: 1,
            evidence: `${a} imports ${b}, and ${b} imports ${a}.`,
            rootCause: 'Bidirectional coupling between two source modules.',
            technicalExplanation: 'Circular imports lead to undefined module exports during initialization and fragile bundling.',
            potentialImpact: 'Runtime initialization errors and tight coupling.',
            recommendedRemediation: 'Extract shared types/utilities into a third lower-level module.',
            cweId: 'CWE-1047',
            owaspCategory: 'A04:2021-Insecure Design',
            cvssScore: 2.0,
          });
        }
      }
    }
  }

  return findings;
}

export async function runNativeSoftwareEngineeringSuite(params: {
  projectName: string;
  files: SseSourceFileEntry[];
  discovery: ProjectDiscoverySummary;
  organizationId: string;
  departmentId: string | null;
  startedBy: string;
  enabledAnalyzers?: string[];
}): Promise<NativeSuiteExecutionResult> {
  const allow = (id: string) =>
    !params.enabledAnalyzers || params.enabledAnalyzers.length === 0 || params.enabledAnalyzers.includes(id);

  const findings: NormalizedAnalyzerFinding[] = [];
  const executedAnalyzers: NativeSuiteExecutionResult['executedAnalyzers'] = [];
  const limitations: string[] = [];

  // A1. Reuse existing AWM SAST Engine
  if (allow('sast')) {
    const sastEligible = params.files.filter((f) =>
      ['javascript', 'typescript', 'python', 'java', 'php', 'go', 'c_cpp'].includes(f.language)
    );
    if (sastEligible.length === 0) {
      executedAnalyzers.push({
        id: 'sast',
        name: 'AWM Native SAST Engine (AST + Taint)',
        kind: 'reused_awm_engine',
        status: 'skipped',
        findingsCount: 0,
        note: 'No JS/TS/Py/Java/PHP/Go/C++ source files found.',
      });
    } else {
      let count = 0;
      for (let i = 0; i < sastEligible.length; i += 45) {
        const batch = sastEligible.slice(i, i + 45).map((f) => ({
          filename: f.path,
          content: f.content,
          language: f.language,
        }));
        const res = runSastAnalysis({
          files: batch,
          projectName: params.projectName,
          organizationId: params.organizationId,
          departmentId: params.departmentId,
          startedBy: params.startedBy,
        });
        for (const issue of res.issues) {
          count++;
          const meta = defaultCweForCategory(issue.category, issue.title);
          findings.push({
            sourceType: 'native_engine',
            sourceId: 'awm_sast_engine',
            title: issue.title,
            category: issue.category,
            domain: inferDomain(issue.filename, issue.category, issue.title),
            severity: mapSeverity(issue.severity),
            confidence: mapConfidence(issue.confidence),
            filePath: issue.filename,
            lineNumber: issue.startLine,
            evidence: issue.snippet,
            rootCause: `${issue.detectionMethod} detected ${issue.category} pattern.`,
            technicalExplanation: `${issue.category} identified at ${issue.filename}:${issue.startLine}-${issue.endLine}.`,
            potentialImpact: `Security risk classified under ${meta.owasp}.`,
            recommendedRemediation: issue.remediation,
            cweId: meta.cwe,
            owaspCategory: meta.owasp,
            cvssScore: meta.cvss,
          });
        }
      }
      executedAnalyzers.push({
        id: 'sast',
        name: 'AWM Native SAST Engine (AST + Taint)',
        kind: 'reused_awm_engine',
        status: 'completed',
        findingsCount: count,
        note: `Analyzed ${sastEligible.length} source files.`,
      });
    }
  }

  // A2. Reuse existing AWM Secrets Scanner (always masks secret values)
  if (allow('secrets')) {
    let count = 0;
    for (let i = 0; i < params.files.length; i += 45) {
      const batch = params.files.slice(i, i + 45).map((f) => ({ filename: f.path, content: f.content }));
      const res = runSecretsScan({
        files: batch,
        organizationId: params.organizationId,
        departmentId: params.departmentId,
        startedBy: params.startedBy,
      });
      for (const m of res.matches) {
        count++;
        findings.push({
          sourceType: 'native_engine',
          sourceId: 'awm_secrets_engine',
          title: `Exposed ${m.ruleName}`,
          category: 'Secret Exposure',
          domain: 'auth',
          severity: mapSeverity(m.severity),
          confidence: 'confirmed',
          filePath: m.filename,
          lineNumber: m.line,
          evidence: `Masked value: ${m.maskedValue} (Shannon entropy ${m.entropy})`,
          rootCause: 'Credential or secret token literal committed directly inside source/configuration.',
          technicalExplanation: `Deterministic regex + Shannon entropy check matched ${m.ruleName} in ${m.filename}:${m.line}.`,
          potentialImpact: 'Credential theft, unauthorized API/infrastructure access.',
          recommendedRemediation: 'Revoke and rotate the credential immediately and inject secrets at runtime via environment/secret manager.',
          cweId: 'CWE-798',
          owaspCategory: 'A07:2021-Identification and Authentication Failures',
          cvssScore: 8.5,
        });
      }
    }
    executedAnalyzers.push({
      id: 'secrets',
      name: 'AWM Native Secrets Scanner',
      kind: 'reused_awm_engine',
      status: 'completed',
      findingsCount: count,
      note: `Scanned ${params.files.length} files (all values masked).`,
    });
  }

  // A3. Reuse existing AWM SCA Dependency Scanner
  if (allow('sca')) {
    const manifests = params.files.filter((f) => {
      const l = f.path.toLowerCase();
      return (
        l.endsWith('package.json') ||
        l.endsWith('requirements.txt') ||
        l.endsWith('pom.xml') ||
        l.endsWith('.csproj')
      );
    });
    if (manifests.length === 0) {
      executedAnalyzers.push({
        id: 'sca',
        name: 'AWM Native SCA & Dependency Analyzer',
        kind: 'reused_awm_engine',
        status: 'skipped',
        findingsCount: 0,
        note: 'No supported manifests (package.json, requirements.txt, pom.xml, .csproj) present.',
      });
    } else {
      let count = 0;
      for (const mf of manifests) {
        const lower = mf.path.toLowerCase();
        const manifestType: 'npm' | 'pypi' | 'maven' | 'nuget' = lower.endsWith('requirements.txt')
          ? 'pypi'
          : lower.endsWith('pom.xml')
            ? 'maven'
            : lower.endsWith('.csproj')
              ? 'nuget'
              : 'npm';
        try {
          const res = await runScaAnalysis({
            manifestType,
            manifestContent: mf.content,
            projectName: params.projectName,
            enableLiveOsv: false,
            organizationId: params.organizationId,
            departmentId: params.departmentId,
            startedBy: params.startedBy,
          });
          for (const v of res.vulnerabilities) {
            count++;
            findings.push({
              sourceType: 'native_engine',
              sourceId: 'awm_sca_engine',
              title: `${v.cve}: ${v.title} (${v.packageName}@${v.version})`,
              category: 'Vulnerable Dependency',
              domain: 'supply_chain',
              severity: mapSeverity(v.severity),
              confidence: 'confirmed',
              filePath: mf.path,
              lineNumber: 1,
              evidence: `${v.packageName}@${v.version} matched ${v.cve} (${v.source})`,
              rootCause: `Outdated ${manifestType} dependency pinned to vulnerable version ${v.version}.`,
              technicalExplanation: `${v.cve} affects ${v.packageName} version ${v.version}.`,
              potentialImpact: 'Known security exploitability through third-party package surface.',
              recommendedRemediation: `Upgrade ${v.packageName} to ${v.fixedVersion} or newer.`,
              cweId: 'CWE-1104',
              owaspCategory: 'A06:2021-Vulnerable and Outdated Components',
              cvssScore: v.severity === 'critical' ? 9.0 : 7.5,
            });
          }
          for (const lr of res.licenseRisks) {
            count++;
            findings.push({
              sourceType: 'native_engine',
              sourceId: 'awm_sca_engine',
              title: `Copyleft License Risk (${lr.license} in ${lr.packageName})`,
              category: 'Dependency License Risk',
              domain: 'supply_chain',
              severity: 'LOW',
              confidence: 'confirmed',
              filePath: mf.path,
              lineNumber: 1,
              evidence: `${lr.packageName} uses license ${lr.license}`,
              rootCause: 'Strong copyleft license declared in manifest.',
              technicalExplanation: lr.risk,
              potentialImpact: 'Legal redistribution compliance obligation.',
              recommendedRemediation: 'Review licensing terms with legal compliance or substitute with permissive alternative.',
              cweId: null,
              owaspCategory: 'A06:2021-Vulnerable and Outdated Components',
              cvssScore: 2.0,
            });
          }
        } catch {
          // Empty dependencies object in manifest — skip cleanly without breaking suite
        }
      }
      executedAnalyzers.push({
        id: 'sca',
        name: 'AWM Native SCA & Dependency Analyzer',
        kind: 'reused_awm_engine',
        status: 'completed',
        findingsCount: count,
        note: `Audited ${manifests.length} manifest(s) offline via AWM local advisory catalog.`,
      });
    }
  }

  // A4. Reuse AWM Container & Cloud IaC Engines
  if (allow('container_iac')) {
    const dockerfiles = params.files.filter((f) => f.language === 'dockerfile');
    const iacFiles = params.files.filter(
      (f) => f.language === 'terraform' || (f.language === 'yaml' && /(kind:|services:)/i.test(f.content))
    );
    let count = 0;

    for (const df of dockerfiles) {
      const res = runContainerSecurityAnalysis({
        dockerfileContent: df.content,
        imageName: df.path,
        organizationId: params.organizationId,
        departmentId: params.departmentId,
        startedBy: params.startedBy,
      });
      for (const issue of res.issues) {
        count++;
        findings.push({
          sourceType: 'native_engine',
          sourceId: 'awm_container_engine',
          title: issue.title,
          category: 'Container Security',
          domain: 'infrastructure',
          severity: mapSeverity(issue.severity),
          confidence: 'confirmed',
          filePath: df.path,
          lineNumber: issue.line,
          evidence: issue.detail,
          rootCause: 'Dockerfile violates container hardening policy.',
          technicalExplanation: issue.detail,
          potentialImpact: 'Container privilege escalation or supply-chain integrity weakness.',
          recommendedRemediation: issue.remediation,
          cweId: 'CWE-250',
          owaspCategory: 'A05:2021-Security Misconfiguration',
          cvssScore: issue.severity === 'high' ? 7.3 : 5.0,
        });
      }
    }

    for (const iac of iacFiles) {
      const res = runCloudIacAnalysis({
        iacFormat: iac.language === 'terraform' ? 'terraform' : 'auto',
        content: iac.content,
        filename: iac.path,
        organizationId: params.organizationId,
        departmentId: params.departmentId,
        startedBy: params.startedBy,
      });
      for (const issue of res.issues) {
        count++;
        findings.push({
          sourceType: 'native_engine',
          sourceId: 'awm_cloud_iac_engine',
          title: issue.title,
          category: issue.category,
          domain: 'infrastructure',
          severity: mapSeverity(issue.severity),
          confidence: 'confirmed',
          filePath: iac.path,
          lineNumber: 1,
          evidence: `${issue.resource}: ${issue.detail}`,
          rootCause: 'Infrastructure-as-Code template defines insecure cloud or cluster posture.',
          technicalExplanation: issue.detail,
          potentialImpact: 'Cloud/cluster privilege escalation, public exposure, or unencrypted storage.',
          recommendedRemediation: issue.remediation,
          cweId: 'CWE-732',
          owaspCategory: 'A05:2021-Security Misconfiguration',
          cvssScore: issue.severity === 'critical' ? 9.0 : 7.0,
        });
      }
    }

    executedAnalyzers.push({
      id: 'container_iac',
      name: 'AWM Container & Cloud IaC Engines',
      kind: 'reused_awm_engine',
      status: dockerfiles.length + iacFiles.length > 0 ? 'completed' : 'skipped',
      findingsCount: count,
      note:
        dockerfiles.length + iacFiles.length > 0
          ? `Inspected ${dockerfiles.length} Dockerfile(s) and ${iacFiles.length} IaC/K8s manifest(s).`
          : 'No Dockerfiles, Compose, K8s, or Terraform manifests detected.',
    });
  }

  // A5. Reuse Mobile & JWT Analyzers where relevant artifacts exist
  if (allow('mobile_jwt')) {
    let count = 0;
    const androidManifests = params.files.filter((f) => f.path.toLowerCase().endsWith('androidmanifest.xml'));
    for (const mf of androidManifests) {
      const res = await runMobileApkAnalysis({
        manifestXmlText: mf.content,
        appLabel: params.projectName,
        organizationId: params.organizationId,
        departmentId: params.departmentId,
        startedBy: params.startedBy,
      });
      for (const issue of res.issues) {
        if (issue.severity === 'info') continue;
        count++;
        findings.push({
          sourceType: 'native_engine',
          sourceId: 'awm_mobile_engine',
          title: issue.title,
          category: issue.category,
          domain: 'mobile',
          severity: mapSeverity(issue.severity),
          confidence: 'confirmed',
          filePath: mf.path,
          lineNumber: 1,
          evidence: issue.detail,
          rootCause: 'Insecure Android manifest configuration flag or exported component.',
          technicalExplanation: issue.detail,
          potentialImpact: 'Mobile IPC hijacking, cleartext traffic interception, or backup leakage.',
          recommendedRemediation: issue.remediation,
          cweId: 'CWE-926',
          owaspCategory: 'M8:2024-Security Misconfiguration',
          cvssScore: 6.5,
        });
      }
    }

    // Check literal embedded JWTs in source/config
    for (const file of params.files) {
      const jwtMatch = /\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]*\b/.exec(file.content);
      if (jwtMatch) {
        try {
          const jwtRes = analyzeJwtToken({
            token: jwtMatch[0],
            targetLabel: file.path,
            organizationId: params.organizationId,
            departmentId: params.departmentId,
            startedBy: params.startedBy,
          });
          for (const issue of jwtRes.issues) {
            count++;
            findings.push({
              sourceType: 'native_engine',
              sourceId: 'awm_jwt_engine',
              title: `${issue.title} (Token in ${file.path})`,
              category: 'JWT Security',
              domain: 'auth',
              severity: mapSeverity(issue.severity),
              confidence: 'confirmed',
              filePath: file.path,
              lineNumber: 1,
              evidence: `Token prefix ${maskSecret(jwtMatch[0])} — ${issue.detail}`,
              rootCause: 'Literal JWT embedded in source exhibits security weaknesses.',
              technicalExplanation: issue.detail,
              potentialImpact: 'Authentication bypass or long-lived hardcoded token exposure.',
              recommendedRemediation: issue.remediation,
              cweId: 'CWE-347',
              owaspCategory: 'A07:2021-Identification and Authentication Failures',
              cvssScore: 7.5,
            });
          }
        } catch {
          // malformed token string ignored
        }
      }
    }

    executedAnalyzers.push({
      id: 'mobile_jwt',
      name: 'AWM Mobile & JWT Security Engines',
      kind: 'reused_awm_engine',
      status: count > 0 || androidManifests.length > 0 ? 'completed' : 'skipped',
      findingsCount: count,
      note: `Checked ${androidManifests.length} Android manifest(s) and embedded JWT tokens.`,
    });
  }

  // B1-B6. New Native Deterministic Software Analyzers
  const nativeModules: Array<{
    id: string;
    name: string;
    fn: () => NormalizedAnalyzerFinding[];
  }> = [
    {
      id: 'database_security',
      name: 'AWM Database Security & Schema Analyzer',
      fn: () => runDatabaseSecurityAnalyzer(params.files),
    },
    {
      id: 'config_headers',
      name: 'AWM Configuration & Headers Security Analyzer',
      fn: () => runConfigAndHeadersAnalyzer(params.files),
    },
    {
      id: 'bug_detector',
      name: 'AWM Deterministic Software Bug Detector',
      fn: () => runSoftwareBugAnalyzer(params.files),
    },
    {
      id: 'code_quality',
      name: 'AWM Software Code Quality Analyzer',
      fn: () => runCodeQualityAnalyzer(params.files),
    },
    {
      id: 'performance',
      name: 'AWM Performance Engineering Analyzer',
      fn: () => runPerformanceAnalyzer(params.files),
    },
    {
      id: 'architecture',
      name: 'AWM Software Architecture & Dependency Graph Analyzer',
      fn: () => runArchitectureAnalyzer(params.files),
    },
  ];

  for (const mod of nativeModules) {
    if (!allow(mod.id)) continue;
    try {
      const modFindings = mod.fn();
      findings.push(...modFindings);
      executedAnalyzers.push({
        id: mod.id,
        name: mod.name,
        kind: 'new_native_analyzer',
        status: 'completed',
        findingsCount: modFindings.length,
        note: `Deterministically evaluated ${params.files.length} files offline.`,
      });
    } catch (err) {
      executedAnalyzers.push({
        id: mod.id,
        name: mod.name,
        kind: 'new_native_analyzer',
        status: 'failed',
        findingsCount: 0,
        note: err instanceof Error ? err.message : 'Analyzer error',
      });
    }
  }

  limitations.push('Static assessment reflects uploaded/connected snapshot only; live DAST requires running application target.');
  if (params.discovery.testFiles.length === 0) {
    limitations.push('No automated unit/integration test files detected in repository snapshot.');
  }

  const completedCount = executedAnalyzers.filter((e) => e.status === 'completed').length;
  const totalEvaluated = Math.max(1, executedAnalyzers.length);
  const coveragePct = Math.round((completedCount / totalEvaluated) * 100);

  return {
    findings: correlateAndDeduplicateFindings(findings),
    executedAnalyzers,
    coveragePct,
    limitations,
  };
}

export function correlateAndDeduplicateFindings(
  rawFindings: NormalizedAnalyzerFinding[]
): NormalizedAnalyzerFinding[] {
  const buckets = new Map<string, NormalizedAnalyzerFinding & { sources: Set<string> }>();
  const rank: Record<SseSeverity, number> = {
    CRITICAL: 5,
    HIGH: 4,
    MEDIUM: 3,
    LOW: 2,
    INFORMATIONAL: 1,
  };

  for (const f of rawFindings) {
    const key = `${f.filePath}|${f.lineNumber}|${f.cweId || f.category}`.toLowerCase();
    const existing = buckets.get(key);
    if (!existing) {
      buckets.set(key, {
        ...f,
        sources: new Set([f.sourceId]),
      });
    } else {
      existing.sources.add(f.sourceId);
      if (f.correlatedSources) {
        for (const s of f.correlatedSources) existing.sources.add(s);
      }
      if (rank[f.severity] > rank[existing.severity]) {
        existing.severity = f.severity;
      }
      if (existing.sources.size > 1) {
        existing.sourceType = 'correlated';
        existing.confidence = 'confirmed';
      }
      if (!existing.evidence.includes(f.evidence.slice(0, 40))) {
        existing.evidence = `${existing.evidence}\n[Correlated ${f.sourceId}]: ${f.evidence}`.slice(0, 4000);
      }
    }
  }

  return Array.from(buckets.values()).map(({ sources, ...rest }) => ({
    ...rest,
    correlatedSources: Array.from(sources),
  }));
}
