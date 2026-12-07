import * as acorn from 'acorn';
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
import type { Confidence, Severity } from '@/lib/types';

export interface SastSourceFile {
  filename: string;
  content: string;
  language?: string;
}

export interface SastIssue {
  filename: string;
  language: string;
  startLine: number;
  endLine: number;
  title: string;
  category: string;
  severity: Severity;
  confidence: Confidence;
  detectionMethod: string;
  snippet: string;
  remediation: string;
}

function detectLanguage(filename: string, explicit?: string): string {
  if (explicit) return explicit.toLowerCase();
  const ext = filename.split('.').pop()?.toLowerCase() || '';
  if (['js', 'jsx', 'mjs', 'cjs'].includes(ext)) return 'javascript';
  if (['ts', 'tsx'].includes(ext)) return 'typescript';
  if (ext === 'py') return 'python';
  if (ext === 'java') return 'java';
  if (ext === 'php') return 'php';
  if (ext === 'go') return 'go';
  if (['c', 'cpp', 'cc', 'h', 'hpp'].includes(ext)) return 'c_cpp';
  return 'unknown';
}

function getLineSnippet(lines: string[], startLine: number, endLine: number): string {
  const from = Math.max(0, startLine - 2);
  const to = Math.min(lines.length, endLine + 1);
  return lines
    .slice(from, to)
    .map((l, idx) => `${from + idx + 1}: ${l}`)
    .join('\n');
}

function stripTsAnnotationsForAcorn(code: string): string {
  // Lightweight TS type stripping fallback if Acorn encounters TS annotations
  return code
    .replace(/:\s*[A-Za-z0-9_<>\[\]|&\s]+(?=[=;,)])/g, '')
    .replace(/\bas\s+[A-Za-z0-9_<>\[\]]+/g, '')
    .replace(/^interface\s+\w+\s*\{[^}]*\}/gm, '')
    .replace(/^type\s+\w+\s*=[^;]+;/gm, '');
}

function walkAst(node: unknown, visitor: (n: Record<string, unknown>) => void) {
  if (!node || typeof node !== 'object') return;
  const obj = node as Record<string, unknown>;
  if (typeof obj.type === 'string') {
    visitor(obj);
  }
  for (const val of Object.values(obj)) {
    if (Array.isArray(val)) {
      for (const item of val) walkAst(item, visitor);
    } else if (val && typeof val === 'object') {
      walkAst(val, visitor);
    }
  }
}

function containsIdentifier(node: unknown, taintedVars: Set<string>): string | null {
  let found: string | null = null;
  walkAst(node, (n) => {
    if (found) return;
    if (n.type === 'Identifier' && typeof n.name === 'string' && taintedVars.has(n.name)) {
      found = n.name;
    }
    if (
      n.type === 'MemberExpression' &&
      n.object &&
      typeof (n.object as Record<string, unknown>).name === 'string' &&
      ['req', 'request', 'ctx', 'params'].includes(String((n.object as Record<string, unknown>).name))
    ) {
      found = `${(n.object as Record<string, unknown>).name}.${(n.property as Record<string, unknown>)?.name || '*'}`;
    }
  });
  return found;
}

function analyzeJsTsAst(filename: string, language: string, content: string): SastIssue[] {
  const issues: SastIssue[] = [];
  const lines = content.split(/\r?\n/);

  let ast: acorn.Node | null = null;
  try {
    ast = acorn.parse(content, {
      ecmaVersion: 'latest',
      sourceType: 'module',
      locations: true,
    });
  } catch {
    try {
      ast = acorn.parse(stripTsAnnotationsForAcorn(content), {
        ecmaVersion: 'latest',
        sourceType: 'module',
        locations: true,
      });
    } catch {
      ast = null;
    }
  }

  if (!ast) return issues;

  // Track tainted variable identifiers assigned from request/user inputs
  const taintedVars = new Set<string>();

  walkAst(ast, (n) => {
    if (n.type === 'VariableDeclarator' && n.id && n.init) {
      const idObj = n.id as Record<string, unknown>;
      const initStr = content.slice((n.init as { start: number }).start, (n.init as { end: number }).end);
      if (/req\.(query|body|params|headers)|searchParams\.get|process\.argv/.test(initStr)) {
        if (idObj.type === 'Identifier' && typeof idObj.name === 'string') {
          taintedVars.add(idObj.name);
        } else if (idObj.type === 'ObjectPattern' && Array.isArray(idObj.properties)) {
          for (const prop of idObj.properties) {
            const p = prop as Record<string, unknown>;
            const val = p.value as Record<string, unknown> | undefined;
            if (val?.type === 'Identifier' && typeof val.name === 'string') {
              taintedVars.add(val.name);
            }
          }
        }
      }
    }
  });

  walkAst(ast, (n) => {
    const loc = n.loc as { start: { line: number }; end: { line: number } } | undefined;
    const startLine = loc?.start?.line ?? 1;
    const endLine = loc?.end?.line ?? startLine;

    // 1. CallExpression sinks (eval, exec, db.query, readFile, createHash)
    if (n.type === 'CallExpression') {
      const callee = n.callee as Record<string, unknown>;
      const calleeName =
        callee.type === 'Identifier'
          ? String(callee.name)
          : callee.type === 'MemberExpression'
          ? `${(callee.object as Record<string, unknown>)?.name || ''}.${(callee.property as Record<string, unknown>)?.name || ''}`
          : '';

      const args = Array.isArray(n.arguments) ? n.arguments : [];
      const firstArg = args[0];

      if (calleeName === 'eval' || calleeName === 'Function') {
        const taint = containsIdentifier(firstArg, taintedVars);
        issues.push({
          filename,
          language,
          startLine,
          endLine,
          title: taint
            ? `Dynamic Code Execution (${calleeName}) with Tainted Input "${taint}"`
            : `Unsafe Dynamic Code Execution (${calleeName})`,
          category: 'Code Injection',
          severity: taint ? 'critical' : 'high',
          confidence: taint ? 'confirmed' : 'firm',
          detectionMethod: 'Acorn AST CallExpression & Taint Analysis',
          snippet: getLineSnippet(lines, startLine, endLine),
          remediation: 'Eliminate eval()/Function() and replace with deterministic parsing or explicit dispatch tables.',
        });
      }

      if (/(exec|execSync|spawnSync|child_process\.exec)/.test(calleeName)) {
        const taint = containsIdentifier(firstArg, taintedVars);
        const hasTemplateOrConcat =
          firstArg &&
          ((firstArg as Record<string, unknown>).type === 'TemplateLiteral' ||
            (firstArg as Record<string, unknown>).type === 'BinaryExpression');
        if (taint || hasTemplateOrConcat) {
          issues.push({
            filename,
            language,
            startLine,
            endLine,
            title: `Command Injection Risk in ${calleeName}()${taint ? ` via "${taint}"` : ''}`,
            category: 'Command Injection',
            severity: 'critical',
            confidence: taint ? 'confirmed' : 'firm',
            detectionMethod: 'Acorn AST Sink + Taint Flow Analysis',
            snippet: getLineSnippet(lines, startLine, endLine),
            remediation: 'Use execFile/spawn with shell: false and pass validated arguments as an array.',
          });
        }
      }

      if (/(query|execute|prepare)/.test(calleeName) && firstArg) {
        const argType = (firstArg as Record<string, unknown>).type;
        const taint = containsIdentifier(firstArg, taintedVars);
        if ((argType === 'TemplateLiteral' || argType === 'BinaryExpression') && taint) {
          issues.push({
            filename,
            language,
            startLine,
            endLine,
            title: `SQL Injection Taint Flow into ${calleeName}() via "${taint}"`,
            category: 'SQL Injection',
            severity: 'critical',
            confidence: 'confirmed',
            detectionMethod: 'Acorn AST Taint Source-to-SQL-Sink Analysis',
            snippet: getLineSnippet(lines, startLine, endLine),
            remediation: 'Pass parameterized placeholders (?, $1) instead of string concatenation or template interpolation.',
          });
        }
      }

      if (/readFile|writeFile|createReadStream/.test(calleeName) && firstArg) {
        const taint = containsIdentifier(firstArg, taintedVars);
        if (taint) {
          issues.push({
            filename,
            language,
            startLine,
            endLine,
            title: `Path Traversal Taint Flow into ${calleeName}() via "${taint}"`,
            category: 'Path Traversal',
            severity: 'high',
            confidence: 'firm',
            detectionMethod: 'Acorn AST Filesystem Sink Taint Analysis',
            snippet: getLineSnippet(lines, startLine, endLine),
            remediation: 'Normalize with path.resolve() and verify resolvedPath.startsWith(baseDir + path.sep).',
          });
        }
      }

      if (/createHash/.test(calleeName) && firstArg) {
        const val = String((firstArg as Record<string, unknown>).value || '').toLowerCase();
        if (val === 'md5' || val === 'sha1') {
          issues.push({
            filename,
            language,
            startLine,
            endLine,
            title: `Weak Cryptographic Hash Algorithm (${val.toUpperCase()})`,
            category: 'Insecure Cryptography',
            severity: 'medium',
            confidence: 'confirmed',
            detectionMethod: 'Acorn AST Literal Argument Inspection',
            snippet: getLineSnippet(lines, startLine, endLine),
            remediation: 'Use SHA-256/SHA-3 for integrity or scrypt/Argon2 for password hashing.',
          });
        }
      }
    }

    // 2. DOM XSS Assignment (innerHTML = tainted)
    if (n.type === 'AssignmentExpression') {
      const left = n.left as Record<string, unknown>;
      const propName = (left?.property as Record<string, unknown>)?.name;
      if (propName === 'innerHTML' || propName === 'outerHTML') {
        const taint = containsIdentifier(n.right, taintedVars);
        issues.push({
          filename,
          language,
          startLine,
          endLine,
          title: `DOM XSS Sink (${String(propName)}) Assignment`,
          category: 'Cross-Site Scripting',
          severity: taint ? 'high' : 'medium',
          confidence: taint ? 'confirmed' : 'firm',
          detectionMethod: 'Acorn AST Assignment Sink Inspection',
          snippet: getLineSnippet(lines, startLine, endLine),
          remediation: 'Use textContent or safe framework bindings instead of raw HTML assignment.',
        });
      }
    }

    // 3. Hardcoded credential assignments (non-trivial assignment check, ignores test placeholders)
    if (n.type === 'VariableDeclarator' && n.id && n.init) {
      const varName = String((n.id as Record<string, unknown>).name || '');
      const initObj = n.init as Record<string, unknown>;
      if (
        initObj.type === 'Literal' &&
        typeof initObj.value === 'string' &&
        initObj.value.length >= 10 &&
        /(password|secret|api_?key|jwt_?secret|private_?key)/i.test(varName) &&
        !/example|placeholder|changeme|process\.env/i.test(initObj.value)
      ) {
        issues.push({
          filename,
          language,
          startLine,
          endLine,
          title: `Hardcoded Credential Assignment in "${varName}"`,
          category: 'Hardcoded Credentials',
          severity: 'high',
          confidence: 'firm',
          detectionMethod: 'Acorn AST VariableDeclarator Literal Check',
          snippet: `${startLine}: const ${varName} = "[REDACTED_IN_SAST_EVIDENCE]"`,
          remediation: 'Load sensitive credentials exclusively from environment variables or a secret manager.',
        });
      }
    }
  });

  return issues;
}

function analyzeMultiLanguageStructural(filename: string, language: string, content: string): SastIssue[] {
  const issues: SastIssue[] = [];
  const lines = content.split(/\r?\n/);

  const rules: Array<{
    languages: string[];
    regex: RegExp;
    requireContext?: RegExp;
    title: string;
    category: string;
    severity: Severity;
    confidence: Confidence;
    remediation: string;
  }> = [
    {
      languages: ['python'],
      regex: /(?:cursor|conn|db)\.execute\(\s*(?:f["']|["'].*%s|.*\+)/,
      title: 'Python SQL Query String Formatting/Concatenation in execute()',
      category: 'SQL Injection',
      severity: 'critical',
      confidence: 'firm',
      remediation: 'Pass SQL parameters as tuple/dict second argument to cursor.execute(sql, params).',
    },
    {
      languages: ['python'],
      regex: /subprocess\.(?:run|Popen|call)\(.*shell\s*=\s*True/,
      title: 'Python subprocess Invocation with shell=True',
      category: 'Command Injection',
      severity: 'high',
      confidence: 'confirmed',
      remediation: 'Set shell=False and pass command arguments as a list.',
    },
    {
      languages: ['python'],
      regex: /(?:pickle\.loads|yaml\.load\((?!.*Loader\s*=\s*yaml\.SafeLoader))/,
      title: 'Unsafe Python Deserialization (pickle.loads / yaml.load without SafeLoader)',
      category: 'Unsafe Deserialization',
      severity: 'critical',
      confidence: 'confirmed',
      remediation: 'Use json.loads() or yaml.safe_load() for untrusted inputs.',
    },
    {
      languages: ['php'],
      regex: /(?:mysqli_query|->query)\(\s*[^)]*\$_(?:GET|POST|REQUEST)/,
      title: 'PHP Direct Superglobal Interpolation into SQL Query',
      category: 'SQL Injection',
      severity: 'critical',
      confidence: 'confirmed',
      remediation: 'Use PDO prepared statements with bindParam/execute.',
    },
    {
      languages: ['php'],
      regex: /(?:exec|shell_exec|system|passthru)\(\s*[^)]*\$_(?:GET|POST|REQUEST)/,
      title: 'PHP Command Execution with User Superglobal',
      category: 'Command Injection',
      severity: 'critical',
      confidence: 'confirmed',
      remediation: 'Avoid shell execution on user input; use escapeshellarg() if strictly required.',
    },
    {
      languages: ['java'],
      regex: /Statement\s+\w+.*executeQuery\(\s*["'].*\+/,
      title: 'Java JDBC String Concatenation in Statement.executeQuery()',
      category: 'SQL Injection',
      severity: 'critical',
      confidence: 'firm',
      remediation: 'Use PreparedStatement with bound parameters.',
    },
    {
      languages: ['java'],
      regex: /new\s+ObjectInputStream\(/,
      title: 'Java ObjectInputStream Unsafe Deserialization Indicator',
      category: 'Unsafe Deserialization',
      severity: 'high',
      confidence: 'tentative',
      remediation: 'Use safe JSON/Protobuf serialization or ObjectInputFilter allowlists.',
    },
    {
      languages: ['go'],
      regex: /(?:db\.Query|db\.Exec)\(\s*(?:fmt\.Sprintf|["'].*\+)/,
      title: 'Go SQL Query Formatting/Concatenation in database/sql',
      category: 'SQL Injection',
      severity: 'critical',
      confidence: 'firm',
      remediation: 'Pass bound arguments to db.Query("SELECT ... WHERE id = $1", id).',
    },
    {
      languages: ['c_cpp'],
      regex: /\b(?:strcpy|strcat|sprintf|gets)\s*\(/,
      title: 'Unsafe C/C++ Unbounded Buffer Function',
      category: 'Memory Safety',
      severity: 'high',
      confidence: 'firm',
      remediation: 'Replace with bounded equivalents (strncpy, snprintf, fgets) and validate buffer lengths.',
    },
    {
      languages: ['javascript', 'typescript'],
      regex: /dangerouslySetInnerHTML\s*=\s*\{\s*\{\s*__html\s*:/,
      title: 'React dangerouslySetInnerHTML Usage',
      category: 'Cross-Site Scripting',
      severity: 'medium',
      confidence: 'firm',
      remediation: 'Render safe React JSX expressions or sanitize HTML strictly with DOMPurify.',
    },
  ];

  for (let i = 0; i < lines.length; i++) {
    const line = lines[i];
    // Skip comment-only lines so simple text inside comments never becomes a finding
    if (/^\s*(?:\/\/|#|\/\*|\*)/.test(line)) continue;

    for (const rule of rules) {
      if (!rule.languages.includes(language)) continue;
      if (rule.regex.test(line)) {
        issues.push({
          filename,
          language,
          startLine: i + 1,
          endLine: i + 1,
          title: rule.title,
          category: rule.category,
          severity: rule.severity,
          confidence: rule.confidence,
          detectionMethod: 'AWM Multi-Language Structural & Flow Rule',
          snippet: getLineSnippet(lines, i + 1, i + 1),
          remediation: rule.remediation,
        });
      }
    }
  }

  return issues;
}

export function runSastAnalysis(params: {
  files: SastSourceFile[];
  projectName?: string;
  assetId?: string | null;
  organizationId?: string | null;
  departmentId?: string | null;
  startedBy: string;
}): { scanId: string; filesScanned: number; issues: SastIssue[] } {
  if (!params.files || params.files.length === 0) {
    throw new Error('Provide at least one source file to analyze.');
  }
  if (params.files.length > 50) {
    throw new Error('SAST engine accepts at most 50 source files per scan.');
  }
  const totalBytes = params.files.reduce((acc, f) => acc + Buffer.byteLength(f.content || '', 'utf8'), 0);
  if (totalBytes > 2 * 1024 * 1024) {
    throw new Error('Total uploaded source content exceeds 2MB SAST analysis limit.');
  }

  const effOrgId = params.organizationId || 'org-default-enterprise';
  const effDeptId = params.departmentId ?? null;

  const scanId = createScanJob({
    assetId: params.assetId ?? null,
    organizationId: effOrgId,
    departmentId: effDeptId,
    engineId: 'sast',
    engineName: 'AWM SAST Studio',
    mode: 'static',
    targetSummary: params.projectName || `${params.files.length} source file(s)`,
    config: { filenames: params.files.map((f) => f.filename) },
    startedBy: params.startedBy,
  });

  try {
    const allIssues: SastIssue[] = [];
    const controller = registerScanAbortController(scanId);

    for (const f of params.files) {
      if (controller.signal.aborted || isScanCancelled(scanId)) {
        throw new Error('SAST analysis cancelled or timed out.');
      }
      const lang = detectLanguage(f.filename, f.language);
      if (lang === 'javascript' || lang === 'typescript') {
        allIssues.push(...analyzeJsTsAst(f.filename, lang, f.content));
      }
      allIssues.push(...analyzeMultiLanguageStructural(f.filename, lang, f.content));
    }

    for (const issue of allIssues) {
      const evId = recordEvidence({
        scanId,
        assetId: params.assetId ?? null,
        organizationId: effOrgId,
        departmentId: effDeptId,
        engineId: 'sast',
        evidenceType: 'sast_ast_slice',
        title: `${issue.filename}:${issue.startLine}-${issue.endLine} — ${issue.title}`,
        content: issue,
        rawExcerpt: `File: ${issue.filename} (Lines ${issue.startLine}-${issue.endLine})\nMethod: ${issue.detectionMethod}\n\n${issue.snippet}`,
      });

      recordFinding({
        scanId,
        assetId: params.assetId ?? null,
        organizationId: effOrgId,
        departmentId: effDeptId,
        engineId: 'sast',
        title: issue.title,
        category: issue.category,
        severity: issue.severity,
        confidence: issue.confidence,
        affectedComponent: `${issue.filename}:${issue.startLine}-${issue.endLine}`,
        detectionMethod: issue.detectionMethod,
        evidenceId: evId,
        verificationInstructions: `Inspect ${issue.filename} lines ${issue.startLine}-${issue.endLine} and trace data flow from input source to sink.`,
        remediationGuidance: issue.remediation,
      });
    }

    unregisterScanAbortController(scanId);
    completeScanJob(scanId);
    updateEngineHealth({
      engineId: 'sast',
      status: 'OPERATIONAL',
      lastTestStatus: `Analyzed ${params.files.length} file(s), ${allIssues.length} issues detected`,
    });

    return { scanId, filesScanned: params.files.length, issues: allIssues };
  } catch (err) {
    failScanJob(scanId, err instanceof Error ? err.message : 'SAST analysis failed');
    unregisterScanAbortController(scanId);
    throw err;
  }
}
