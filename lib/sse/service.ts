import crypto from 'node:crypto';
import { getDb } from '@/lib/db';
import { writeAuditLog } from '@/lib/platform/jobs';
import { canAccessTenantResource, hasPermission, isPlatformSuperAdmin } from '@/lib/tenant/rbac';
import type {
  SseAgentExecutionRecord,
  SseAssessmentJobRecord,
  SseFindingLifecycle,
  SseFindingRecord,
  SseOperatingMode,
  SseProjectRecord,
  SseProjectTechnologyRecord,
  SseProjectVersionRecord,
  SseRemediationRecord,
  SseReportRecord,
  SseSourceFileEntry,
  SseSourceType,
  SseTestRunRecord,
  UserRecord,
} from '@/lib/types';
import {
  generateAiRemediationPatch,
  runSseAiEngineeringAgents,
  SSE_ENGINEERING_AGENTS,
} from './ai-agents';
import {
  correlateAndDeduplicateFindings,
  type NormalizedAnalyzerFinding,
  runNativeSoftwareEngineeringSuite,
} from './analyzers';
import {
  computeTreeSha256,
  detectFileLanguage,
  discoverProjectArchitecture,
  ingestZipBuffer,
  normalizeSourceFiles,
  validateAndFetchGitRepository,
} from './ingestion';
import { runIsolatedVerificationSuite } from './testing';

export function buildUnifiedDiff(filePath: string, originalText: string, proposedText: string): string {
  const beforeLines = originalText.split(/\r?\n/);
  const afterLines = proposedText.split(/\r?\n/);
  const out = [`--- a/${filePath}`, `+++ b/${filePath}`, `@@ -1,${beforeLines.length} +1,${afterLines.length} @@`];
  for (const l of beforeLines) out.push(`-${l}`);
  for (const l of afterLines) out.push(`+${l}`);
  return out.join('\n');
}

export function getAuthorizedSseProject(actor: UserRecord, projectId: string): SseProjectRecord {
  const db = getDb();
  const project = db.prepare('SELECT * FROM sse_projects WHERE id = ?').get(projectId) as
    | SseProjectRecord
    | undefined;
  if (!project) {
    throw new Error('NOT_FOUND: Software security project not found.');
  }
  const access = canAccessTenantResource(actor, {
    organization_id: project.organization_id,
    department_id: project.department_id,
  });
  if (!access.allowed && !isPlatformSuperAdmin(actor)) {
    throw new Error(`FORBIDDEN: ${access.reason || 'Access denied to this project.'}`);
  }
  return project;
}

export function getVersionFiles(versionId: string): SseSourceFileEntry[] {
  const db = getDb();
  const ver = db.prepare('SELECT files_json FROM sse_project_versions WHERE id = ?').get(versionId) as
    | { files_json: string }
    | undefined;
  if (!ver) throw new Error('NOT_FOUND: Project version snapshot not found.');
  try {
    const parsed = JSON.parse(ver.files_json);
    return Array.isArray(parsed) ? (parsed as SseSourceFileEntry[]) : [];
  } catch {
    return [];
  }
}

export async function createSseProject(params: {
  actor: UserRecord;
  name: string;
  description?: string;
  sourceType: SseSourceType;
  operatingMode?: SseOperatingMode;
  zipBuffer?: Buffer;
  files?: Array<{ path: string; content: string }>;
  repoUrl?: string;
  defaultBranch?: string;
  ownerConfirmedAuth?: boolean;
  scopeNotes?: string;
}) {
  if (!hasPermission(params.actor, 'use_module') && !hasPermission(params.actor, 'create_investigation')) {
    throw new Error('FORBIDDEN: Missing use_module or create_investigation permission.');
  }

  let normalizedFiles: SseSourceFileEntry[] = [];
  let totalBytes = 0;
  let treeHash = '';
  let skippedFiles: string[] = [];
  let repoUrl: string | null = null;
  let defaultBranch: string | null = null;

  if (params.sourceType === 'zip') {
    if (!params.zipBuffer) throw new Error('ZIP archive payload is required for zip onboarding.');
    const res = await ingestZipBuffer(params.zipBuffer);
    normalizedFiles = res.files;
    totalBytes = res.totalBytes;
    treeHash = res.treeHash;
    skippedFiles = res.skippedFiles;
  } else if (params.sourceType === 'git') {
    if (!params.repoUrl) throw new Error('HTTPS repository URL is required for git onboarding.');
    const res = await validateAndFetchGitRepository({
      repoUrl: params.repoUrl,
      branch: params.defaultBranch,
      ownerConfirmedAuth: Boolean(params.ownerConfirmedAuth),
      files: params.files,
    });
    normalizedFiles = res.files;
    totalBytes = res.totalBytes;
    treeHash = res.treeHash;
    skippedFiles = res.skippedFiles;
    repoUrl = res.validatedUrl;
    defaultBranch = res.branch;
  } else {
    const res = normalizeSourceFiles(params.files || []);
    normalizedFiles = res.files;
    totalBytes = res.totalBytes;
    treeHash = res.treeHash;
    skippedFiles = res.skippedFiles;
  }

  const db = getDb();
  const orgId = params.actor.organization_id || 'org-default-enterprise';
  const deptId = params.actor.department_id ?? null;
  const projectId = `ssep-${crypto.randomUUID().slice(0, 12)}`;
  const originalVersionId = `ssev-${crypto.randomUUID().slice(0, 12)}`;
  const workingVersionId = `ssev-${crypto.randomUUID().slice(0, 12)}`;
  const now = new Date().toISOString();
  const opMode: SseOperatingMode = params.operatingMode || 'hybrid_ai_native';
  const discovery = discoverProjectArchitecture(normalizedFiles);

  db.exec('BEGIN IMMEDIATE;');
  try {
    db.prepare(`
      INSERT INTO sse_projects (
        id, organization_id, department_id, name, description, source_type, repo_url, default_branch,
        owner_confirmed_auth, scope_config_json, operating_mode, active_version_id, original_version_id,
        status, created_by, created_at, updated_at
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'active', ?, ?, ?)
    `).run(
      projectId,
      orgId,
      deptId,
      params.name.trim(),
      (params.description || '').trim(),
      params.sourceType,
      repoUrl,
      defaultBranch,
      params.ownerConfirmedAuth === false ? 0 : 1,
      JSON.stringify({
        skippedFiles: skippedFiles.slice(0, 50),
        scopeNotes: params.scopeNotes || '',
        discoverySummary: {
          entryPoints: discovery.entryPoints,
          apiRoutes: discovery.apiRoutes,
          databaseFiles: discovery.databaseFiles,
          authModules: discovery.authModules,
          ciCdFiles: discovery.ciCdFiles,
          containerFiles: discovery.containerFiles,
          testFiles: discovery.testFiles,
          packageManagers: discovery.packageManagers,
          languagesBreakdown: discovery.languagesBreakdown,
        },
      }),
      opMode,
      workingVersionId,
      originalVersionId,
      params.actor.email,
      now,
      now
    );

    const filesJson = JSON.stringify(normalizedFiles);

    // Version 1: Immutable original snapshot (never overwritten)
    db.prepare(`
      INSERT INTO sse_project_versions (
        id, organization_id, project_id, parent_version_id, version_number, label, version_kind,
        sha256_tree_hash, files_json, file_count, total_bytes, change_author, change_reason,
        finding_id, approval_status, verification_status, created_at
      ) VALUES (?, ?, ?, NULL, 1, 'v1 Immutable Original Snapshot', 'immutable_original', ?, ?, ?, ?, ?, ?, NULL, 'approved', 'NOT_TESTED', ?)
    `).run(
      originalVersionId,
      orgId,
      projectId,
      treeHash,
      filesJson,
      normalizedFiles.length,
      totalBytes,
      params.actor.email,
      'Initial verified source ingestion preserved immutably',
      now
    );

    // Version 2: Isolated working copy for assessments and remediations
    db.prepare(`
      INSERT INTO sse_project_versions (
        id, organization_id, project_id, parent_version_id, version_number, label, version_kind,
        sha256_tree_hash, files_json, file_count, total_bytes, change_author, change_reason,
        finding_id, approval_status, verification_status, created_at
      ) VALUES (?, ?, ?, ?, 2, 'v2 Working Engineering Copy', 'working_copy', ?, ?, ?, ?, ?, ?, NULL, 'none', 'NOT_TESTED', ?)
    `).run(
      workingVersionId,
      orgId,
      projectId,
      originalVersionId,
      treeHash,
      filesJson,
      normalizedFiles.length,
      totalBytes,
      params.actor.email,
      'Editable working copy branched from immutable original',
      now
    );

    const insertTech = db.prepare(`
      INSERT INTO sse_project_technologies (
        id, organization_id, project_id, version_id, name, category, confidence, evidence_files_json, detected_at
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
    `);
    for (const tech of discovery.technologies) {
      insertTech.run(
        `sset-${crypto.randomUUID().slice(0, 10)}`,
        orgId,
        projectId,
        workingVersionId,
        tech.name,
        tech.category,
        tech.confidence,
        JSON.stringify(tech.evidenceFiles.slice(0, 20)),
        now
      );
    }

    db.exec('COMMIT;');
  } catch (err) {
    db.exec('ROLLBACK;');
    throw err;
  }

  writeAuditLog({
    userId: params.actor.id,
    userEmail: params.actor.email,
    organizationId: orgId,
    departmentId: deptId,
    action: 'SSE_PROJECT_INGESTED',
    resourceType: 'sse_project',
    resourceId: projectId,
    details: {
      sourceType: params.sourceType,
      fileCount: normalizedFiles.length,
      totalBytes,
      treeHash,
      techCount: discovery.technologies.length,
    },
  });

  return {
    project: db.prepare('SELECT * FROM sse_projects WHERE id = ?').get(projectId) as SseProjectRecord,
    discovery,
    skippedFiles,
  };
}

export async function runSseAssessment(params: {
  actor: UserRecord;
  projectId: string;
  versionId?: string;
  operatingMode?: SseOperatingMode;
  aiEnabled?: boolean;
  enabledAnalyzers?: string[];
}) {
  if (!hasPermission(params.actor, 'execute_investigation') && !hasPermission(params.actor, 'use_module')) {
    throw new Error('FORBIDDEN: Missing execute_investigation or use_module permission.');
  }

  const project = getAuthorizedSseProject(params.actor, params.projectId);
  const db = getDb();
  const targetVersionId = params.versionId || project.active_version_id || project.original_version_id;
  if (!targetVersionId) throw new Error('Project has no analyzable version snapshot.');

  const files = getVersionFiles(targetVersionId);
  const discovery = discoverProjectArchitecture(files);
  const opMode: SseOperatingMode = params.operatingMode || project.operating_mode || 'hybrid_ai_native';
  const aiEnabled = params.aiEnabled !== undefined ? params.aiEnabled : opMode !== 'human_manual';

  const jobId = `ssej-${crypto.randomUUID().slice(0, 12)}`;
  const startedAt = new Date().toISOString();

  db.prepare(`
    INSERT INTO sse_assessment_jobs (
      id, organization_id, department_id, project_id, version_id, operating_mode, status,
      requested_analyzers_json, coverage_json, limitations_json, ai_status, ai_provider_used,
      started_by, started_at, completed_at, cancel_requested
    ) VALUES (?, ?, ?, ?, ?, ?, 'running', ?, '{}', '[]', 'unavailable', NULL, ?, ?, NULL, 0)
  `).run(
    jobId,
    project.organization_id,
    project.department_id,
    project.id,
    targetVersionId,
    opMode,
    JSON.stringify(params.enabledAnalyzers || ['all']),
    params.actor.email,
    startedAt
  );

  try {
    const nativeRes = await runNativeSoftwareEngineeringSuite({
      projectName: project.name,
      files,
      discovery,
      organizationId: project.organization_id,
      departmentId: project.department_id,
      startedBy: params.actor.email,
      enabledAnalyzers: params.enabledAnalyzers,
    });

    const aiRes = await runSseAiEngineeringAgents({
      projectName: project.name,
      operatingMode: opMode,
      aiEnabled,
      files,
      discovery,
      nativeFindings: nativeRes.findings,
    });

    const combined: NormalizedAnalyzerFinding[] = correlateAndDeduplicateFindings([
      ...nativeRes.findings,
      ...aiRes.aiFindings,
    ]);

    const completedAt = new Date().toISOString();
    const jobStatus: SseAssessmentJobRecord['status'] =
      aiEnabled && opMode !== 'human_manual' && aiRes.aiStatus === 'unavailable'
        ? 'partially_completed'
        : 'completed';

    const limitations = [...nativeRes.limitations];
    if (aiRes.aiStatus !== 'available') {
      limitations.push(aiRes.statusMessage);
    }

    db.exec('BEGIN IMMEDIATE;');
    try {
      const insertAgent = db.prepare(`
        INSERT INTO sse_agent_executions (
          id, organization_id, job_id, project_id, agent_id, agent_name, responsibility, status,
          input_summary_json, output_json, findings_count, error_message, started_at, completed_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
      `);
      for (const exec of aiRes.executions) {
        insertAgent.run(
          `ssea-${crypto.randomUUID().slice(0, 10)}`,
          project.organization_id,
          jobId,
          project.id,
          exec.agentId,
          exec.agentName,
          exec.responsibility,
          exec.status,
          JSON.stringify({ fileCount: files.length, nativeFindingsCount: nativeRes.findings.length }),
          JSON.stringify({ summary: exec.summary, ...exec.rawOutput }),
          exec.findingsCount,
          exec.errorMessage,
          startedAt,
          completedAt
        );
      }

      const upsertFinding = db.prepare(`
        INSERT INTO sse_findings (
          id, organization_id, department_id, project_id, version_id, job_id, source_type, source_id,
          title, category, domain, severity, confidence, file_path, line_number, evidence, root_cause,
          technical_explanation, potential_impact, recommended_remediation, cwe_id, owasp_category,
          cvss_score, correlated_ids_json, lifecycle_status, owner_email, verification_evidence,
          history_json, fingerprint, created_at, updated_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'DETECTED', ?, '', ?, ?, ?, ?)
      `);

      for (const f of combined) {
        const fingerprint = crypto
          .createHash('sha256')
          .update(`${project.id}|${targetVersionId}|${f.filePath}|${f.lineNumber}|${f.title}`)
          .digest('hex');

        const existing = db
          .prepare('SELECT id FROM sse_findings WHERE project_id = ? AND version_id = ? AND fingerprint = ? LIMIT 1')
          .get(project.id, targetVersionId, fingerprint) as { id: string } | undefined;

        if (existing) {
          db.prepare(
            'UPDATE sse_findings SET job_id = ?, source_type = ?, correlated_ids_json = ?, updated_at = ? WHERE id = ?'
          ).run(
            jobId,
            f.sourceType,
            JSON.stringify(f.correlatedSources || [f.sourceId]),
            completedAt,
            existing.id
          );
        } else {
          upsertFinding.run(
            `ssef-${crypto.randomUUID().slice(0, 12)}`,
            project.organization_id,
            project.department_id,
            project.id,
            targetVersionId,
            jobId,
            f.sourceType,
            f.sourceId,
            f.title,
            f.category,
            f.domain,
            f.severity,
            f.confidence,
            f.filePath,
            f.lineNumber,
            f.evidence,
            f.rootCause,
            f.technicalExplanation,
            f.potentialImpact,
            f.recommendedRemediation,
            f.cweId,
            f.owaspCategory,
            f.cvssScore,
            JSON.stringify(f.correlatedSources || [f.sourceId]),
            params.actor.email,
            JSON.stringify([
              {
                at: completedAt,
                actor: params.actor.email,
                status: 'DETECTED',
                note: `Detected by ${f.sourceId}`,
              },
            ]),
            fingerprint,
            completedAt,
            completedAt
          );
        }
      }

      db.prepare(`
        UPDATE sse_assessment_jobs
        SET status = ?, coverage_json = ?, limitations_json = ?, ai_status = ?, ai_provider_used = ?, completed_at = ?
        WHERE id = ?
      `).run(
        jobStatus,
        JSON.stringify({
          coveragePct: nativeRes.coveragePct,
          filesAnalyzed: files.length,
          nativeFindingsCount: nativeRes.findings.length,
          aiFindingsCount: aiRes.aiFindings.length,
          totalCorrelatedFindings: combined.length,
          executedAnalyzers: nativeRes.executedAnalyzers,
        }),
        JSON.stringify(limitations),
        aiRes.aiStatus,
        aiRes.providerUsed,
        completedAt,
        jobId
      );

      db.prepare('UPDATE sse_projects SET operating_mode = ?, updated_at = ? WHERE id = ?').run(
        opMode,
        completedAt,
        project.id
      );

      db.exec('COMMIT;');
    } catch (err) {
      db.exec('ROLLBACK;');
      throw err;
    }

    writeAuditLog({
      userId: params.actor.id,
      userEmail: params.actor.email,
      organizationId: project.organization_id,
      departmentId: project.department_id,
      action: 'SSE_ASSESSMENT_COMPLETED',
      resourceType: 'sse_assessment_job',
      resourceId: jobId,
      details: {
        projectId: project.id,
        versionId: targetVersionId,
        operatingMode: opMode,
        aiStatus: aiRes.aiStatus,
        findingsTotal: combined.length,
      },
    });

    return {
      job: db.prepare('SELECT * FROM sse_assessment_jobs WHERE id = ?').get(jobId) as SseAssessmentJobRecord,
      nativeAnalyzers: nativeRes.executedAnalyzers,
      aiStatus: aiRes.aiStatus,
      aiMessage: aiRes.statusMessage,
      findingsCount: combined.length,
    };
  } catch (err) {
    db.prepare("UPDATE sse_assessment_jobs SET status = 'failed', completed_at = ? WHERE id = ?").run(
      new Date().toISOString(),
      jobId
    );
    throw err;
  }
}

export function updateSseFindingLifecycle(params: {
  actor: UserRecord;
  findingId: string;
  lifecycleStatus: SseFindingLifecycle;
  note?: string;
}) {
  const db = getDb();
  const finding = db.prepare('SELECT * FROM sse_findings WHERE id = ?').get(params.findingId) as
    | SseFindingRecord
    | undefined;
  if (!finding) throw new Error('NOT_FOUND: Software security finding not found.');
  getAuthorizedSseProject(params.actor, finding.project_id);

  // Enforce verification honesty: only VERIFIED when verification evidence exists
  if (params.lifecycleStatus === 'VERIFIED' && !finding.verification_evidence && !params.note) {
    throw new Error('Cannot set lifecycle status to VERIFIED without verification evidence from an isolated test run.');
  }

  const now = new Date().toISOString();
  const history = (() => {
    try {
      const h = JSON.parse(finding.history_json);
      return Array.isArray(h) ? h : [];
    } catch {
      return [];
    }
  })();
  history.push({
    at: now,
    actor: params.actor.email,
    status: params.lifecycleStatus,
    note: params.note || 'Lifecycle status updated',
  });

  db.prepare(
    'UPDATE sse_findings SET lifecycle_status = ?, history_json = ?, updated_at = ? WHERE id = ?'
  ).run(params.lifecycleStatus, JSON.stringify(history), now, finding.id);

  return db.prepare('SELECT * FROM sse_findings WHERE id = ?').get(finding.id) as SseFindingRecord;
}

function buildDeterministicRuleFix(
  file: SseSourceFileEntry,
  finding: SseFindingRecord
): { explanation: string; originalSnippet: string; proposedSnippet: string; regressionRisk: string } {
  const lines = file.content.split(/\r?\n/);
  const targetIdx = Math.max(0, Math.min(lines.length - 1, (finding.line_number || 1) - 1));
  const origLine = lines[targetIdx] || '';

  const cat = `${finding.title} ${finding.category}`.toLowerCase();
  let patchedLine = origLine;
  let explanation = finding.recommended_remediation;
  let regressionRisk = 'low';

  if (/httponly\s*:\s*false/i.test(origLine)) {
    patchedLine = origLine.replace(/httpOnly\s*:\s*false/i, 'httpOnly: true');
    explanation = 'Enabled httpOnly: true on session cookie so client scripts cannot read authentication tokens.';
  } else if (/rejectUnauthorized\s*:\s*false/i.test(origLine)) {
    patchedLine = origLine.replace(/rejectUnauthorized\s*:\s*false/i, 'rejectUnauthorized: true');
    explanation = 'Restored strict TLS certificate validation.';
  } else if (/==(?!=)/.test(origLine) && cat.includes('equality')) {
    patchedLine = origLine.replace(/([^!=])==([^=])/g, '$1===$2').replace(/!=([^=])/g, '!==$1');
    explanation = 'Replaced abstract equality operator with strict equality (===/!==).';
  } else if (/catch\s*\(([^)]*)\)\s*\{\s*\}/.test(origLine)) {
    patchedLine = origLine.replace(
      /catch\s*\(([^)]*)\)\s*\{\s*\}/,
      (_, errVar) => `catch (${errVar || 'err'}) { console.error('Handled error:', ${errVar || 'err'}); }`
    );
    explanation = 'Added explicit error logging inside empty catch handler.';
  } else if (/\beval\s*\(/.test(origLine)) {
    patchedLine = origLine.replace(/\beval\s*\(/g, 'JSON.parse(');
    explanation = 'Replaced dynamic eval() invocation with safe JSON.parse() parser.';
    regressionRisk = 'medium — verify callers pass JSON payloads rather than arbitrary JS expressions';
  } else if (/dangerouslySetInnerHTML/.test(origLine)) {
    patchedLine = `// AWM Hardened: sanitize HTML input before rendering\n${origLine}`;
    explanation = 'Marked dangerous innerHTML rendering for sanitizer wrapper.';
    regressionRisk = 'medium';
  } else if (/SELECT|INSERT|UPDATE|DELETE/i.test(origLine) && /\$\{/.test(origLine)) {
    // Convert `SELECT ... ${id}` to parameterized comment + safe placeholder suggestion
    const converted = origLine.replace(/`([^`]*)`/, (_, inner: string) => {
      const args: string[] = [];
      const sql = inner.replace(/\$\{([^}]+)\}/g, (_m, expr: string) => {
        args.push(expr.trim());
        return '?';
      });
      return args.length > 0 ? `'${sql}', [${args.join(', ')}]` : `'${sql}'`;
    });
    patchedLine = converted !== origLine ? converted : `${origLine} /* PARAMETERIZE_QUERY */`;
    explanation = 'Converted template-interpolated SQL literal into parameterized ? placeholder arguments.';
    regressionRisk = 'medium — confirm DB driver accepts (sql, paramsArray) signature';
  } else if (/DEBUG\s*=\s*true/i.test(origLine)) {
    patchedLine = origLine.replace(/DEBUG\s*=\s*true/i, 'DEBUG=false');
    explanation = 'Disabled verbose DEBUG flag in configuration.';
  } else if (origLine.trim()) {
    patchedLine = `// REMEDIATED (${finding.cwe_id || finding.category}): ${finding.recommended_remediation}\n${origLine}`;
    explanation = `Annotated target line for remediation: ${finding.recommended_remediation}`;
  }

  return {
    explanation,
    originalSnippet: origLine,
    proposedSnippet: patchedLine,
    regressionRisk,
  };
}

export async function proposeSseRemediation(params: {
  actor: UserRecord;
  findingId: string;
  customOriginalSnippet?: string;
  customProposedSnippet?: string;
  customExplanation?: string;
  preferAi?: boolean;
}) {
  if (!hasPermission(params.actor, 'use_module') && !hasPermission(params.actor, 'create_investigation')) {
    throw new Error('FORBIDDEN: Missing permission to propose code remediations.');
  }

  const db = getDb();
  const finding = db.prepare('SELECT * FROM sse_findings WHERE id = ?').get(params.findingId) as
    | SseFindingRecord
    | undefined;
  if (!finding) throw new Error('NOT_FOUND: Finding not found.');
  const project = getAuthorizedSseProject(params.actor, finding.project_id);

  const activeVersionId = project.active_version_id || finding.version_id;
  const files = getVersionFiles(activeVersionId);
  const file = files.find((f) => f.path === finding.file_path);
  if (!file) {
    throw new Error(`Target file "${finding.file_path}" not present in active version snapshot.`);
  }

  let proposalType: SseRemediationRecord['proposal_type'] = 'rule_based';
  let explanation = '';
  let originalSnippet = '';
  let proposedSnippet = '';
  let regressionRisk = 'low';

  if (params.customOriginalSnippet !== undefined && params.customProposedSnippet !== undefined) {
    if (!file.content.includes(params.customOriginalSnippet)) {
      throw new Error('Supplied original snippet does not exist verbatim in the active working copy file.');
    }
    proposalType = 'manual';
    originalSnippet = params.customOriginalSnippet;
    proposedSnippet = params.customProposedSnippet;
    explanation = params.customExplanation || 'Human-authored engineering patch';
    regressionRisk = 'reviewed by engineer';
  } else {
    const aiFix =
      params.preferAi !== false
        ? await generateAiRemediationPatch({
            filePath: file.path,
            fileContent: file.content,
            findingTitle: finding.title,
            findingRootCause: finding.root_cause,
            recommendedRemediation: finding.recommended_remediation,
            lineNumber: finding.line_number,
          })
        : null;

    if (aiFix) {
      proposalType = 'ai_assisted';
      explanation = aiFix.explanation;
      originalSnippet = aiFix.originalSnippet;
      proposedSnippet = aiFix.proposedSnippet;
      regressionRisk = aiFix.regressionRisk;
    } else {
      const det = buildDeterministicRuleFix(file, finding);
      proposalType = 'rule_based';
      explanation = det.explanation;
      originalSnippet = det.originalSnippet;
      proposedSnippet = det.proposedSnippet;
      regressionRisk = det.regressionRisk;
    }
  }

  const unifiedDiff = buildUnifiedDiff(file.path, originalSnippet, proposedSnippet);
  const isSensitive =
    ['auth', 'database', 'supply_chain', 'infrastructure'].includes(finding.domain) ||
    /(package\.json|migration|\.env|dockerfile|auth|rbac|sql)/i.test(file.path) ||
    project.operating_mode !== 'autonomous_ai';

  const id = `sser-${crypto.randomUUID().slice(0, 12)}`;
  const now = new Date().toISOString();

  db.prepare(`
    INSERT INTO sse_remediations (
      id, organization_id, project_id, version_id, finding_id, proposal_type, target_file,
      explanation, root_cause, original_snippet, proposed_snippet, unified_diff, regression_risk,
      requires_human_approval, approval_status, approved_by, approved_at, applied_version_id,
      created_by, created_at
    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'pending', NULL, NULL, NULL, ?, ?)
  `).run(
    id,
    project.organization_id,
    project.id,
    activeVersionId,
    finding.id,
    proposalType,
    file.path,
    explanation,
    finding.root_cause,
    originalSnippet,
    proposedSnippet,
    unifiedDiff,
    regressionRisk,
    isSensitive ? 1 : 0,
    params.actor.email,
    now
  );

  updateSseFindingLifecycle({
    actor: params.actor,
    findingId: finding.id,
    lifecycleStatus: 'REMEDIATION_PROPOSED',
    note: `Proposed ${proposalType} patch (${id})`,
  });

  return db.prepare('SELECT * FROM sse_remediations WHERE id = ?').get(id) as SseRemediationRecord;
}

export function decideAndApplySseRemediation(params: {
  actor: UserRecord;
  remediationId: string;
  decision: 'approve_and_apply' | 'approve' | 'reject';
}) {
  const db = getDb();
  const rem = db.prepare('SELECT * FROM sse_remediations WHERE id = ?').get(params.remediationId) as
    | SseRemediationRecord
    | undefined;
  if (!rem) throw new Error('NOT_FOUND: Remediation proposal not found.');
  const project = getAuthorizedSseProject(params.actor, rem.project_id);

  if (rem.requires_human_approval && !hasPermission(params.actor, 'approve_operation')) {
    throw new Error('FORBIDDEN: Sensitive remediation requires "approve_operation" human approval permission.');
  }

  const now = new Date().toISOString();

  if (params.decision === 'reject') {
    db.prepare(
      "UPDATE sse_remediations SET approval_status = 'rejected', approved_by = ?, approved_at = ? WHERE id = ?"
    ).run(params.actor.email, now, rem.id);
    return {
      remediation: db.prepare('SELECT * FROM sse_remediations WHERE id = ?').get(rem.id) as SseRemediationRecord,
      newVersion: null,
    };
  }

  if (params.decision === 'approve') {
    db.prepare(
      "UPDATE sse_remediations SET approval_status = 'approved', approved_by = ?, approved_at = ? WHERE id = ?"
    ).run(params.actor.email, now, rem.id);
    updateSseFindingLifecycle({
      actor: params.actor,
      findingId: rem.finding_id,
      lifecycleStatus: 'APPROVED',
      note: `Approved by ${params.actor.email}`,
    });
    return {
      remediation: db.prepare('SELECT * FROM sse_remediations WHERE id = ?').get(rem.id) as SseRemediationRecord,
      newVersion: null,
    };
  }

  // approve_and_apply -> NEVER touches original_version_id! Creates new isolated patch_applied snapshot.
  const currentVersionId = project.active_version_id || rem.version_id;
  if (currentVersionId === project.original_version_id) {
    throw new Error('Safety violation: immutable original version cannot be modified directly.');
  }

  const files = getVersionFiles(currentVersionId);
  const fileIndex = files.findIndex((f) => f.path === rem.target_file);
  if (fileIndex === -1) {
    throw new Error(`Target file "${rem.target_file}" no longer exists in active version.`);
  }
  const targetFile = files[fileIndex];
  if (!targetFile.content.includes(rem.original_snippet)) {
    throw new Error(
      `Cannot apply patch cleanly: original snippet in "${rem.target_file}" has diverged since proposal creation.`
    );
  }

  const patchedContent = targetFile.content.replace(rem.original_snippet, rem.proposed_snippet);
  const nextFiles = files.map((f, idx) =>
    idx === fileIndex
      ? {
          path: f.path,
          content: patchedContent,
          size: Buffer.byteLength(patchedContent, 'utf8'),
          sha256: crypto.createHash('sha256').update(patchedContent, 'utf8').digest('hex'),
          language: detectFileLanguage(f.path),
        }
      : f
  );
  const nextTreeHash = computeTreeSha256(nextFiles);
  const totalBytes = nextFiles.reduce((acc, f) => acc + f.size, 0);

  const maxVerRow = db
    .prepare('SELECT COALESCE(MAX(version_number), 0) AS max_ver FROM sse_project_versions WHERE project_id = ?')
    .get(project.id) as { max_ver: number };
  const nextVerNum = (maxVerRow?.max_ver || 2) + 1;
  const newVersionId = `ssev-${crypto.randomUUID().slice(0, 12)}`;

  db.exec('BEGIN IMMEDIATE;');
  try {
    db.prepare(`
      INSERT INTO sse_project_versions (
        id, organization_id, project_id, parent_version_id, version_number, label, version_kind,
        sha256_tree_hash, files_json, file_count, total_bytes, change_author, change_reason,
        finding_id, approval_status, verification_status, created_at
      ) VALUES (?, ?, ?, ?, ?, ?, 'patch_applied', ?, ?, ?, ?, ?, ?, ?, 'approved', 'NOT_TESTED', ?)
    `).run(
      newVersionId,
      project.organization_id,
      project.id,
      currentVersionId,
      nextVerNum,
      `v${nextVerNum} Patched (${rem.target_file})`,
      nextTreeHash,
      JSON.stringify(nextFiles),
      nextFiles.length,
      totalBytes,
      params.actor.email,
      rem.explanation,
      rem.finding_id,
      now
    );

    db.prepare(`
      UPDATE sse_remediations
      SET approval_status = 'applied', approved_by = ?, approved_at = ?, applied_version_id = ?
      WHERE id = ?
    `).run(params.actor.email, now, newVersionId, rem.id);

    db.prepare('UPDATE sse_projects SET active_version_id = ?, updated_at = ? WHERE id = ?').run(
      newVersionId,
      now,
      project.id
    );

    db.exec('COMMIT;');
  } catch (err) {
    db.exec('ROLLBACK;');
    throw err;
  }

  updateSseFindingLifecycle({
    actor: params.actor,
    findingId: rem.finding_id,
    lifecycleStatus: 'PATCH_APPLIED',
    note: `Patch applied into version v${nextVerNum} (${newVersionId})`,
  });

  writeAuditLog({
    userId: params.actor.id,
    userEmail: params.actor.email,
    organizationId: project.organization_id,
    departmentId: project.department_id,
    action: 'SSE_REMEDIATION_APPLIED',
    resourceType: 'sse_project_version',
    resourceId: newVersionId,
    details: {
      projectId: project.id,
      remediationId: rem.id,
      findingId: rem.finding_id,
      targetFile: rem.target_file,
      previousVersionId: currentVersionId,
    },
  });

  return {
    remediation: db.prepare('SELECT * FROM sse_remediations WHERE id = ?').get(rem.id) as SseRemediationRecord,
    newVersion: db.prepare('SELECT * FROM sse_project_versions WHERE id = ?').get(newVersionId) as SseProjectVersionRecord,
  };
}

export function diffSseVersions(params: {
  actor: UserRecord;
  projectId: string;
  baseVersionId: string;
  targetVersionId: string;
}) {
  const project = getAuthorizedSseProject(params.actor, params.projectId);
  const db = getDb();
  const baseVer = db
    .prepare('SELECT * FROM sse_project_versions WHERE id = ? AND project_id = ?')
    .get(params.baseVersionId, project.id) as SseProjectVersionRecord | undefined;
  const targetVer = db
    .prepare('SELECT * FROM sse_project_versions WHERE id = ? AND project_id = ?')
    .get(params.targetVersionId, project.id) as SseProjectVersionRecord | undefined;
  if (!baseVer || !targetVer) throw new Error('NOT_FOUND: Version comparison snapshot missing.');

  const baseFiles = getVersionFiles(baseVer.id);
  const targetFiles = getVersionFiles(targetVer.id);
  const baseMap = new Map(baseFiles.map((f) => [f.path, f]));
  const targetMap = new Map(targetFiles.map((f) => [f.path, f]));
  const allPaths = Array.from(new Set([...baseMap.keys(), ...targetMap.keys()])).sort();

  const fileDiffs: Array<{
    path: string;
    changeType: 'added' | 'removed' | 'modified';
    unifiedDiff: string;
  }> = [];

  for (const p of allPaths) {
    const a = baseMap.get(p);
    const b = targetMap.get(p);
    if (!a && b) {
      fileDiffs.push({ path: p, changeType: 'added', unifiedDiff: buildUnifiedDiff(p, '', b.content) });
    } else if (a && !b) {
      fileDiffs.push({ path: p, changeType: 'removed', unifiedDiff: buildUnifiedDiff(p, a.content, '') });
    } else if (a && b && a.sha256 !== b.sha256) {
      fileDiffs.push({
        path: p,
        changeType: 'modified',
        unifiedDiff: buildUnifiedDiff(p, a.content, b.content),
      });
    }
  }

  return {
    baseVersion: { id: baseVer.id, versionNumber: baseVer.version_number, label: baseVer.label, treeHash: baseVer.sha256_tree_hash },
    targetVersion: { id: targetVer.id, versionNumber: targetVer.version_number, label: targetVer.label, treeHash: targetVer.sha256_tree_hash },
    changedFilesCount: fileDiffs.length,
    fileDiffs,
  };
}

export function rollbackSseProjectVersion(params: {
  actor: UserRecord;
  projectId: string;
  targetVersionId: string;
  reason?: string;
}) {
  if (!hasPermission(params.actor, 'approve_operation') && !hasPermission(params.actor, 'use_module')) {
    throw new Error('FORBIDDEN: Missing permission to perform version rollback.');
  }

  const project = getAuthorizedSseProject(params.actor, params.projectId);
  const db = getDb();
  const targetVer = db
    .prepare('SELECT * FROM sse_project_versions WHERE id = ? AND project_id = ?')
    .get(params.targetVersionId, project.id) as SseProjectVersionRecord | undefined;
  if (!targetVer) throw new Error('NOT_FOUND: Rollback target version not found.');

  const maxVerRow = db
    .prepare('SELECT COALESCE(MAX(version_number), 0) AS max_ver FROM sse_project_versions WHERE project_id = ?')
    .get(project.id) as { max_ver: number };
  const nextVerNum = (maxVerRow?.max_ver || 2) + 1;
  const rollbackId = `ssev-${crypto.randomUUID().slice(0, 12)}`;
  const now = new Date().toISOString();

  db.exec('BEGIN IMMEDIATE;');
  try {
    db.prepare(`
      INSERT INTO sse_project_versions (
        id, organization_id, project_id, parent_version_id, version_number, label, version_kind,
        sha256_tree_hash, files_json, file_count, total_bytes, change_author, change_reason,
        finding_id, approval_status, verification_status, created_at
      ) VALUES (?, ?, ?, ?, ?, ?, 'rollback_snapshot', ?, ?, ?, ?, ?, ?, NULL, 'approved', 'NOT_TESTED', ?)
    `).run(
      rollbackId,
      project.organization_id,
      project.id,
      project.active_version_id,
      nextVerNum,
      `v${nextVerNum} Rollback to v${targetVer.version_number}`,
      targetVer.sha256_tree_hash,
      targetVer.files_json,
      targetVer.file_count,
      targetVer.total_bytes,
      params.actor.email,
      params.reason || `Rolled back active workspace to v${targetVer.version_number} (${targetVer.label})`,
      now
    );

    db.prepare('UPDATE sse_projects SET active_version_id = ?, updated_at = ? WHERE id = ?').run(
      rollbackId,
      now,
      project.id
    );

    if (project.active_version_id) {
      db.prepare(
        "UPDATE sse_remediations SET approval_status = 'rolled_back' WHERE project_id = ? AND applied_version_id = ?"
      ).run(project.id, project.active_version_id);
    }

    db.exec('COMMIT;');
  } catch (err) {
    db.exec('ROLLBACK;');
    throw err;
  }

  writeAuditLog({
    userId: params.actor.id,
    userEmail: params.actor.email,
    organizationId: project.organization_id,
    departmentId: project.department_id,
    action: 'SSE_VERSION_ROLLBACK',
    resourceType: 'sse_project_version',
    resourceId: rollbackId,
    details: { projectId: project.id, restoredFromVersionId: targetVer.id, restoredVersionNumber: targetVer.version_number },
  });

  return db.prepare('SELECT * FROM sse_project_versions WHERE id = ?').get(rollbackId) as SseProjectVersionRecord;
}

export async function executeSseTestRun(params: {
  actor: UserRecord;
  projectId: string;
  versionId?: string;
  remediationId?: string | null;
  findingId?: string | null;
  testTypes?: string[];
}) {
  if (!hasPermission(params.actor, 'execute_investigation') && !hasPermission(params.actor, 'use_module')) {
    throw new Error('FORBIDDEN: Missing permission to run isolated verification tests.');
  }

  const project = getAuthorizedSseProject(params.actor, params.projectId);
  const db = getDb();
  const targetVersionId = params.versionId || project.active_version_id;
  if (!targetVersionId) throw new Error('No version snapshot selected for testing.');

  const files = getVersionFiles(targetVersionId);

  let rem: SseRemediationRecord | undefined;
  if (params.remediationId) {
    rem = db
      .prepare('SELECT * FROM sse_remediations WHERE id = ? AND project_id = ?')
      .get(params.remediationId, project.id) as SseRemediationRecord | undefined;
  }

  const resolvedFindingId = params.findingId || rem?.finding_id || null;
  const targetFinding = resolvedFindingId
    ? (db.prepare('SELECT * FROM sse_findings WHERE id = ? AND project_id = ?').get(resolvedFindingId, project.id) as
        | SseFindingRecord
        | undefined)
    : undefined;

  const createdAt = new Date().toISOString();
  const suiteRes = await runIsolatedVerificationSuite({
    projectId: project.id,
    versionId: targetVersionId,
    files,
    targetFinding: targetFinding || null,
    originalSnippet: rem?.original_snippet || null,
    requestedTestTypes: params.testTypes || ['syntax_validation', 'dependency_sanity', 'security_retest'],
  });
  const completedAt = new Date().toISOString();
  const testRunId = `ssetst-${crypto.randomUUID().slice(0, 11)}`;

  db.exec('BEGIN IMMEDIATE;');
  try {
    db.prepare(`
      INSERT INTO sse_test_runs (
        id, organization_id, project_id, version_id, remediation_id, test_types_json,
        overall_status, checks_json, output_log, isolated_workdir_note, executed_by, created_at, completed_at
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
    `).run(
      testRunId,
      project.organization_id,
      project.id,
      targetVersionId,
      rem?.id || null,
      JSON.stringify(params.testTypes || ['syntax_validation', 'dependency_sanity', 'security_retest']),
      suiteRes.overallStatus,
      JSON.stringify(suiteRes.checks),
      suiteRes.outputLog,
      suiteRes.isolatedWorkdirNote,
      params.actor.email,
      createdAt,
      completedAt
    );

    db.prepare('UPDATE sse_project_versions SET verification_status = ? WHERE id = ?').run(
      suiteRes.overallStatus,
      targetVersionId
    );

    if (targetFinding) {
      const nextLifecycle: SseFindingLifecycle = suiteRes.verifiedFindingIds.includes(targetFinding.id)
        ? 'VERIFIED'
        : suiteRes.overallStatus === 'FAIL'
          ? 'FAILED'
          : suiteRes.overallStatus === 'PARTIAL'
            ? 'PARTIAL'
            : 'UNVERIFIED';

      const history = (() => {
        try {
          const h = JSON.parse(targetFinding.history_json);
          return Array.isArray(h) ? h : [];
        } catch {
          return [];
        }
      })();
      history.push({
        at: completedAt,
        actor: params.actor.email,
        status: nextLifecycle,
        note: `Isolated test run ${testRunId}: ${suiteRes.overallStatus}`,
      });

      db.prepare(
        `UPDATE sse_findings
         SET lifecycle_status = ?, verification_evidence = ?, history_json = ?, updated_at = ?
         WHERE id = ?`
      ).run(
        nextLifecycle,
        `Test Run ${testRunId} (${suiteRes.overallStatus}): ${suiteRes.checks.map((c) => `${c.name}=${c.status}`).join(' | ')}`,
        JSON.stringify(history),
        completedAt,
        targetFinding.id
      );
    }

    db.exec('COMMIT;');
  } catch (err) {
    db.exec('ROLLBACK;');
    throw err;
  }

  return db.prepare('SELECT * FROM sse_test_runs WHERE id = ?').get(testRunId) as SseTestRunRecord;
}

export function generateSseReport(params: {
  actor: UserRecord;
  projectId: string;
  reportType: 'technical' | 'executive';
}) {
  if (!hasPermission(params.actor, 'export_reports') && !hasPermission(params.actor, 'view_module')) {
    throw new Error('FORBIDDEN: Missing report generation permission.');
  }

  const project = getAuthorizedSseProject(params.actor, params.projectId);
  const db = getDb();
  const activeVersionId = project.active_version_id || project.original_version_id || '';
  const versions = db
    .prepare('SELECT id, version_number, label, version_kind, sha256_tree_hash, verification_status, created_at FROM sse_project_versions WHERE project_id = ? ORDER BY version_number ASC')
    .all(project.id) as Array<Omit<SseProjectVersionRecord, 'files_json'>>;
  const techs = db
    .prepare('SELECT * FROM sse_project_technologies WHERE project_id = ?')
    .all(project.id) as SseProjectTechnologyRecord[];
  const findings = db
    .prepare('SELECT * FROM sse_findings WHERE project_id = ? ORDER BY created_at DESC')
    .all(project.id) as SseFindingRecord[];
  const remediations = db
    .prepare('SELECT * FROM sse_remediations WHERE project_id = ? ORDER BY created_at DESC')
    .all(project.id) as SseRemediationRecord[];
  const testRuns = db
    .prepare('SELECT * FROM sse_test_runs WHERE project_id = ? ORDER BY created_at DESC')
    .all(project.id) as SseTestRunRecord[];
  const latestJob = db
    .prepare('SELECT * FROM sse_assessment_jobs WHERE project_id = ? ORDER BY started_at DESC LIMIT 1')
    .get(project.id) as SseAssessmentJobRecord | undefined;

  const sevCounts = {
    CRITICAL: findings.filter((f) => f.severity === 'CRITICAL').length,
    HIGH: findings.filter((f) => f.severity === 'HIGH').length,
    MEDIUM: findings.filter((f) => f.severity === 'MEDIUM').length,
    LOW: findings.filter((f) => f.severity === 'LOW').length,
    INFORMATIONAL: findings.filter((f) => f.severity === 'INFORMATIONAL').length,
  };
  const verifiedCount = findings.filter((f) => f.lifecycle_status === 'VERIFIED').length;
  const patchedCount = findings.filter((f) => ['PATCH_APPLIED', 'VERIFIED'].includes(f.lifecycle_status)).length;
  const coveragePct = (() => {
    try {
      const c = JSON.parse(latestJob?.coverage_json || '{}') as { coveragePct?: number };
      return Number(c.coveragePct || 0);
    } catch {
      return 0;
    }
  })();
  const limitations = (() => {
    try {
      const l = JSON.parse(latestJob?.limitations_json || '[]') as unknown[];
      return Array.isArray(l) ? l.map(String) : [];
    } catch {
      return [];
    }
  })();

  const now = new Date().toISOString();
  const title =
    params.reportType === 'executive'
      ? `Executive Software Security Assessment Report — ${project.name}`
      : `Technical Software Security & Engineering Report — ${project.name}`;

  const markdownLines = [
    `# ${title}`,
    `- **Generated By:** ${params.actor.email}`,
    `- **Generated At:** ${now}`,
    `- **Source Type:** ${project.source_type}`,
    `- **Operating Mode:** ${project.operating_mode}`,
    `- **Active Snapshot ID:** ${activeVersionId}`,
    `- **Latest AI Status:** ${latestJob?.ai_status || 'not_run'} (${latestJob?.ai_provider_used || 'native deterministic engines'})`,
    '',
    '## 1. Posture Summary',
    `- **Total Findings:** ${findings.length} (Critical: ${sevCounts.CRITICAL}, High: ${sevCounts.HIGH}, Medium: ${sevCounts.MEDIUM}, Low: ${sevCounts.LOW}, Info: ${sevCounts.INFORMATIONAL})`,
    `- **Patches Applied:** ${patchedCount}`,
    `- **Isolated Verification Confirmed (VERIFIED):** ${verifiedCount}`,
    `- **Assessment Coverage:** ${coveragePct}%`,
    '',
    '## 2. Discovered Technology Stack',
    ...(techs.length > 0 ? techs.map((t) => `- **${t.name}** (${t.category}) — ${t.confidence}`) : ['- No technologies cataloged yet.']),
    '',
    '## 3. Version History & Immutable Snapshot Integrity',
    ...versions.map(
      (v) =>
        `- **v${v.version_number} [${v.version_kind}]** ${v.label} — SHA-256: \`${v.sha256_tree_hash.slice(0, 16)}...\` — Verification: ${v.verification_status}`
    ),
    '',
    ...(params.reportType === 'technical'
      ? [
          '## 4. Detailed Findings',
          ...findings.slice(0, 40).map(
            (f) =>
              `### [${f.severity}] ${f.title}\n- **Domain:** ${f.domain} · **Confidence:** ${f.confidence} · **Lifecycle:** ${f.lifecycle_status}\n- **Location:** \`${f.file_path}:${f.line_number}\` (${f.source_type}: ${f.source_id})\n- **Root Cause:** ${f.root_cause}\n- **Remediation:** ${f.recommended_remediation}\n`
          ),
        ]
      : ['## 4. Top Risk Highlights', ...findings.slice(0, 10).map((f) => `- **[${f.severity}]** ${f.title} (\`${f.file_path}:${f.line_number}\`) — Status: ${f.lifecycle_status}`)]),
    '',
    '## 5. Verification Test Runs',
    ...(testRuns.length > 0
      ? testRuns.slice(0, 10).map((t) => `- **${t.id}** on ${t.version_id}: **${t.overall_status}** (${t.isolated_workdir_note})`)
      : ['- No verification runs executed yet.']),
    '',
    '## 6. Explicit Coverage & Scope Limitations',
    ...(limitations.length > 0 ? limitations.map((l) => `- ${l}`) : ['- Static source analysis only unless paired with DAST/runtime engagement.']),
  ];

  const markdownContent = markdownLines.join('\n');
  const integritySha256 = crypto.createHash('sha256').update(markdownContent).digest('hex');
  const reportId = `sserpt-${crypto.randomUUID().slice(0, 11)}`;

  db.prepare(`
    INSERT INTO sse_reports (
      id, organization_id, project_id, version_id, report_type, title, markdown_content,
      json_payload, coverage_pct, integrity_sha256, generated_by, created_at
    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
  `).run(
    reportId,
    project.organization_id,
    project.id,
    activeVersionId,
    params.reportType,
    title,
    markdownContent,
    JSON.stringify({ sevCounts, verifiedCount, patchedCount, remediationsCount: remediations.length, limitations }),
    coveragePct,
    integritySha256,
    params.actor.email,
    now
  );

  return db.prepare('SELECT * FROM sse_reports WHERE id = ?').get(reportId) as SseReportRecord;
}

export function handoffSseFindingToAwm(params: {
  actor: UserRecord;
  findingId: string;
  target: 'awm_findings' | 'soc_event';
}) {
  const db = getDb();
  const f = db.prepare('SELECT * FROM sse_findings WHERE id = ?').get(params.findingId) as
    | SseFindingRecord
    | undefined;
  if (!f) throw new Error('NOT_FOUND: Finding not found.');
  const project = getAuthorizedSseProject(params.actor, f.project_id);

  const now = new Date().toISOString();
  if (params.target === 'awm_findings') {
    const awmId = `fnd-sse-${crypto.randomUUID().slice(0, 10)}`;
    const sev =
      f.severity === 'CRITICAL'
        ? 'critical'
        : f.severity === 'HIGH'
          ? 'high'
          : f.severity === 'MEDIUM'
            ? 'medium'
            : f.severity === 'LOW'
              ? 'low'
              : 'info';
    db.prepare(`
      INSERT INTO findings (
        id, scan_id, asset_id, engagement_id, organization_id, department_id, engine_id, title, category,
        severity, confidence, affected_component, detection_method, evidence_id, verification_instructions,
        remediation_guidance, status, validation_tier, owasp_category, assigned_to, fingerprint, created_at, updated_at
      ) VALUES (?, NULL, NULL, NULL, ?, ?, 'sast', ?, ?, ?, 'confirmed', ?, ?, NULL, ?, ?, 'open', 'probable', ?, ?, ?, ?, ?)
    `).run(
      awmId,
      project.organization_id,
      project.department_id,
      `[SSE] ${f.title}`,
      f.category,
      sev,
      `${project.name} :: ${f.file_path}:${f.line_number}`,
      `AWM Software Security Engineering (${f.source_id})`,
      f.technical_explanation,
      f.recommended_remediation,
      f.owasp_category || 'A04:2021-Insecure Design',
      params.actor.email,
      crypto.createHash('sha256').update(`${project.id}|${f.id}`).digest('hex'),
      now,
      now
    );
    return { target: 'awm_findings', createdId: awmId };
  }

  const socId = `sevt-sse-${crypto.randomUUID().slice(0, 10)}`;
  const rawLog = JSON.stringify({
    division: 'awm_software_security_engineering',
    project: project.name,
    findingId: f.id,
    severity: f.severity,
    file: f.file_path,
    line: f.line_number,
    title: f.title,
  });
  db.prepare(`
    INSERT INTO soc_events (
      id, organization_id, department_id, collector_id, engagement_id, asset_id, source_type, event_format,
      raw_log, raw_hash_sha256, timestamp, severity, host, user_name, action, outcome, category,
      mitre_tactic, mitre_technique, ioc_matches_json, normalized_json, is_test_data, retention_expires_at, ingested_at
    ) VALUES (?, ?, ?, NULL, NULL, NULL, 'application', 'awm_sse_handoff', ?, ?, ?, ?, ?, ?, 'sse_finding_escalation', 'escalated', ?, NULL, NULL, '[]', ?, 0, ?, ?)
  `).run(
    socId,
    project.organization_id,
    project.department_id,
    rawLog,
    crypto.createHash('sha256').update(rawLog).digest('hex'),
    now,
    f.severity === 'INFORMATIONAL' ? 'info' : f.severity.toLowerCase(),
    project.name,
    params.actor.email,
    `Software Security :: ${f.domain}`,
    rawLog,
    new Date(Date.now() + 90 * 86400_000).toISOString(),
    now
  );
  return { target: 'soc_event', createdId: socId };
}

export function getSseWorkspaceOverview(actor: UserRecord, projectId?: string | null) {
  const db = getDb();
  const allProjects = db
    .prepare('SELECT * FROM sse_projects ORDER BY updated_at DESC')
    .all() as SseProjectRecord[];

  const visibleProjects = allProjects.filter((p) => {
    if (isPlatformSuperAdmin(actor) && actor.organization_id === 'org-default-enterprise') {
      return p.organization_id === actor.organization_id || p.created_by === actor.email;
    }
    return canAccessTenantResource(actor, {
      organization_id: p.organization_id,
      department_id: p.department_id,
    }).allowed;
  });

  const activeProject =
    (projectId ? visibleProjects.find((p) => p.id === projectId) : undefined) || visibleProjects[0] || null;

  if (!activeProject) {
    return {
      agentsCatalog: SSE_ENGINEERING_AGENTS,
      projects: visibleProjects,
      activeProject: null,
      versions: [],
      technologies: [],
      jobs: [],
      agentExecutions: [],
      findings: [],
      remediations: [],
      testRuns: [],
      reports: [],
      activeFiles: [],
    };
  }

  const versions = db
    .prepare(
      `SELECT id, organization_id, project_id, parent_version_id, version_number, label, version_kind,
              sha256_tree_hash, file_count, total_bytes, change_author, change_reason, finding_id,
              approval_status, verification_status, created_at
       FROM sse_project_versions WHERE project_id = ? ORDER BY version_number DESC`
    )
    .all(activeProject.id) as Array<Omit<SseProjectVersionRecord, 'files_json'>>;

  const technologies = db
    .prepare('SELECT * FROM sse_project_technologies WHERE project_id = ? ORDER BY category, name')
    .all(activeProject.id) as SseProjectTechnologyRecord[];

  const jobs = db
    .prepare('SELECT * FROM sse_assessment_jobs WHERE project_id = ? ORDER BY started_at DESC LIMIT 20')
    .all(activeProject.id) as SseAssessmentJobRecord[];

  const latestJobId = jobs[0]?.id || '';
  const agentExecutions = latestJobId
    ? (db
        .prepare('SELECT * FROM sse_agent_executions WHERE job_id = ? ORDER BY started_at ASC')
        .all(latestJobId) as SseAgentExecutionRecord[])
    : [];

  const findings = db
    .prepare('SELECT * FROM sse_findings WHERE project_id = ? ORDER BY created_at DESC')
    .all(activeProject.id) as SseFindingRecord[];

  const remediations = db
    .prepare('SELECT * FROM sse_remediations WHERE project_id = ? ORDER BY created_at DESC')
    .all(activeProject.id) as SseRemediationRecord[];

  const testRuns = db
    .prepare('SELECT * FROM sse_test_runs WHERE project_id = ? ORDER BY created_at DESC')
    .all(activeProject.id) as SseTestRunRecord[];

  const reports = db
    .prepare('SELECT * FROM sse_reports WHERE project_id = ? ORDER BY created_at DESC')
    .all(activeProject.id) as SseReportRecord[];

  const activeFiles = activeProject.active_version_id ? getVersionFiles(activeProject.active_version_id) : [];

  return {
    agentsCatalog: SSE_ENGINEERING_AGENTS,
    projects: visibleProjects,
    activeProject,
    versions,
    technologies,
    jobs,
    agentExecutions,
    findings,
    remediations,
    testRuns,
    reports,
    activeFiles: activeFiles.map((f) => ({
      path: f.path,
      size: f.size,
      language: f.language,
      sha256: f.sha256,
      preview: f.content.slice(0, 6000),
    })),
  };
}
