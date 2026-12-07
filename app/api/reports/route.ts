import { NextRequest, NextResponse } from 'next/server';
import { requirePermission } from '@/lib/auth';
import { getDb } from '@/lib/db';
import { redactSensitiveData, redactSensitiveText } from '@/lib/security/redaction';
import { filterTenantRows, getTenantScope } from '@/lib/tenant/rbac';
import type {
  AiAgentTaskRecord,
  AiAnalysisRecord,
  AiAssessmentRecord,
  ApprovalRecord,
  AssetRecord,
  DiscoveredAssetRecord,
  FindingRecord,
  RemediationProposalRecord,
  ScanJobRecord,
  SocAlertRecord,
  SocIncidentRecord,
} from '@/lib/types';

function escapeHtml(raw: string): string {
  return String(raw || '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

function escapeMarkdown(raw: unknown): string {
  return redactSensitiveText(String(raw ?? ''), { includePersonalData: true })
    .replace(/[\r\n]+/g, ' ')
    .replace(/([\\`*_{}\[\]()#+.!|>~-])/g, '\\$1');
}

export async function GET(req: NextRequest) {
  const auth = requirePermission(req, 'export_reports', 'viewer');
  if (auth.errorResponse) return auth.errorResponse;

  const { searchParams } = new URL(req.url);
  const format = searchParams.get('format') || 'json';
  const includeAi = searchParams.get('include_ai') === 'true';
  const noStoreHeaders = { 'Cache-Control': 'no-store, private', 'X-Content-Type-Options': 'nosniff' };
  if (!['json', 'markdown', 'html'].includes(format)) {
    return NextResponse.json({ error: 'Unsupported report format.' }, { status: 400, headers: noStoreHeaders });
  }

  const db = getDb();
  const { organizationId } = getTenantScope(auth.ctx.user);

  let assets = filterTenantRows(
    auth.ctx.user,
    db.prepare('SELECT * FROM assets WHERE organization_id = ? ORDER BY created_at DESC').all(organizationId) as Array<
      AssetRecord & { organization_id?: string | null; department_id?: string | null }
    >
  );
  let discoveredAssets = filterTenantRows(
    auth.ctx.user,
    db
      .prepare('SELECT * FROM discovered_assets WHERE organization_id = ? ORDER BY created_at DESC LIMIT 120')
      .all(organizationId) as Array<DiscoveredAssetRecord & { organization_id?: string | null; department_id?: string | null }>
  ).slice(0, 80);
  let scans = filterTenantRows(
    auth.ctx.user,
    db.prepare('SELECT * FROM scan_jobs WHERE organization_id = ? ORDER BY created_at DESC LIMIT 100').all(organizationId) as Array<
      ScanJobRecord & { organization_id?: string | null; department_id?: string | null }
    >
  ).slice(0, 60);
  let findings = filterTenantRows(
    auth.ctx.user,
    db
      .prepare(
        `SELECT f.*, e.raw_excerpt as evidence_excerpt
         FROM findings f
         LEFT JOIN evidence e ON e.id = f.evidence_id
           AND e.organization_id = f.organization_id
           AND (e.department_id = f.department_id OR (e.department_id IS NULL AND f.department_id IS NULL))
         WHERE f.organization_id = ? AND f.status != 'false_positive'
         ORDER BY CASE f.severity WHEN 'critical' THEN 1 WHEN 'high' THEN 2 WHEN 'medium' THEN 3 WHEN 'low' THEN 4 ELSE 5 END, f.created_at DESC`
      )
      .all(organizationId) as Array<
      FindingRecord & { evidence_excerpt?: string; organization_id?: string | null; department_id?: string | null }
    >
  );

  let remediations = filterTenantRows(
    auth.ctx.user,
    db
      .prepare(
        `SELECT rp.*, f.title as finding_title
         FROM remediation_proposals rp
         LEFT JOIN findings f ON f.id = rp.finding_id
           AND f.organization_id = rp.organization_id
           AND (f.department_id = rp.department_id OR (f.department_id IS NULL AND rp.department_id IS NULL))
         WHERE rp.organization_id = ?
         ORDER BY rp.created_at DESC LIMIT 80`
      )
      .all(organizationId) as Array<
      RemediationProposalRecord & { finding_title?: string; organization_id?: string | null; department_id?: string | null }
    >
  ).slice(0, 50);

  let assessments = filterTenantRows(
    auth.ctx.user,
    db
      .prepare('SELECT * FROM ai_assessments WHERE organization_id = ? ORDER BY created_at DESC LIMIT 20')
      .all(organizationId) as Array<AiAssessmentRecord & { organization_id?: string | null; department_id?: string | null }>
  ).slice(0, 10);

  let aiAgentTasks = filterTenantRows(
    auth.ctx.user,
    db
      .prepare('SELECT * FROM ai_agent_tasks WHERE organization_id = ? ORDER BY created_at DESC LIMIT 100')
      .all(organizationId) as Array<AiAgentTaskRecord & { organization_id?: string | null; department_id?: string | null }>
  ).slice(0, 60);

  let approvals = filterTenantRows(
    auth.ctx.user,
    db.prepare('SELECT * FROM approvals WHERE organization_id = ? ORDER BY created_at DESC LIMIT 80').all(organizationId) as Array<
      ApprovalRecord & { organization_id?: string | null; department_id?: string | null }
    >
  ).slice(0, 40);

  let aiSummaries = includeAi
    ? filterTenantRows(
        auth.ctx.user,
        db
          .prepare('SELECT * FROM ai_analyses WHERE organization_id = ? ORDER BY created_at DESC LIMIT 20')
          .all(organizationId) as Array<AiAnalysisRecord & { organization_id?: string | null; department_id?: string | null }>
      ).slice(0, 10)
    : [];

  let socIncidents = filterTenantRows(
    auth.ctx.user,
    db
      .prepare('SELECT * FROM soc_incidents WHERE organization_id = ? ORDER BY updated_at DESC LIMIT 40')
      .all(organizationId) as Array<SocIncidentRecord & { organization_id?: string | null; department_id?: string | null }>
  ).slice(0, 25);
  let socAlerts = filterTenantRows(
    auth.ctx.user,
    db
      .prepare('SELECT * FROM soc_alerts WHERE organization_id = ? ORDER BY created_at DESC LIMIT 60')
      .all(organizationId) as Array<SocAlertRecord & { organization_id?: string | null; department_id?: string | null }>
  ).slice(0, 40);

  const redactionPolicy = { includePersonalData: true };
  assets = redactSensitiveData(assets, redactionPolicy);
  discoveredAssets = redactSensitiveData(discoveredAssets, redactionPolicy);
  scans = redactSensitiveData(scans, redactionPolicy);
  findings = redactSensitiveData(findings, redactionPolicy);
  remediations = redactSensitiveData(remediations, redactionPolicy);
  assessments = redactSensitiveData(assessments, redactionPolicy);
  aiAgentTasks = redactSensitiveData(aiAgentTasks, redactionPolicy);
  approvals = redactSensitiveData(approvals, redactionPolicy);
  aiSummaries = redactSensitiveData(aiSummaries, redactionPolicy);
  socIncidents = redactSensitiveData(socIncidents, redactionPolicy);
  socAlerts = redactSensitiveData(socAlerts, redactionPolicy);

  const limitationsSet = new Set<string>();
  for (const a of assessments) {
    try {
      const list = JSON.parse(a.limitations_json || '[]') as string[];
      for (const l of list) limitationsSet.add(l);
    } catch {
      // ignore
    }
  }
  const limitations = Array.from(limitationsSet);
  const generatedAt = new Date().toISOString();

  if (format === 'markdown') {
    const lines: string[] = [
      '# AWM AI CYBER SECURITY PLATFORM — AWM AI BUG HUNTER SECURITY ASSESSMENT REPORT',
      `Generated: ${generatedAt}`,
      `Prepared By: ${escapeMarkdown(auth.ctx.user.name)} (${escapeMarkdown(auth.ctx.user.email)})`,
      'Brand Statement: Built by AWM. Engineered by Eng. Abdulkadir Mohamud.',
      '',
      '## 1. Executive & Assessment Summary (System A — Native Security Engines)',
      `- Registered Target Assets: ${assets.length}`,
      `- Attack Surface Discovered Items: ${discoveredAssets.length}`,
      `- Recorded Scan Executions: ${scans.length}`,
      `- Active Confirmed/Open Findings: ${findings.length}`,
      `- Remediation Proposals: ${remediations.length}`,
      `- Autonomous Assessment Runs: ${assessments.length}`,
      '',
      '## 2. Verified Technical Findings, Validation Tiers & Evidence',
    ];

    if (findings.length === 0) {
      lines.push('No active non-false-positive findings recorded in the database.');
    } else {
      for (const f of findings) {
        lines.push(`### [${escapeMarkdown(f.severity.toUpperCase())}] ${escapeMarkdown(f.title)}`);
        lines.push(`- Finding ID: ${escapeMarkdown(f.id)}`);
        lines.push(
          `- Engine: ${escapeMarkdown(f.engine_id)} | Confidence: ${escapeMarkdown(f.confidence)} | Validation Tier: ${escapeMarkdown(f.validation_tier || 'not_verified')} | Status: ${escapeMarkdown(f.status)}`
        );
        lines.push(`- Affected Component: ${escapeMarkdown(f.affected_component)}`);
        lines.push(`- Detection Method: ${escapeMarkdown(f.detection_method)}`);
        lines.push(`- Verification: ${escapeMarkdown(f.verification_instructions)}`);
        lines.push(`- Remediation: ${escapeMarkdown(f.remediation_guidance)}`);
        if (f.evidence_excerpt) {
          lines.push(`- Evidence excerpt: ${escapeMarkdown(f.evidence_excerpt.slice(0, 800))}`);
        }
        lines.push('');
      }
    }

    lines.push('## 3. Remediation Proposals & Retest Verification Results');
    if (remediations.length === 0) {
      lines.push('No remediation proposals recorded yet.');
    } else {
      for (const rp of remediations) {
        lines.push(
          `- **${escapeMarkdown(rp.title)}** (${escapeMarkdown(rp.finding_title || rp.finding_id)}) | Approval: \`${escapeMarkdown(rp.status)}\` | Retest Outcome: \`${escapeMarkdown(rp.retest_status)}\``
        );
        if (rp.retest_notes) lines.push(`  - Retest Notes: ${escapeMarkdown(rp.retest_notes)}`);
      }
    }
    lines.push('');

    lines.push('## 4. Testing Scope & Runtime Limitations');
    if (limitations.length === 0) {
      lines.push('- Standard runtime scope constraints applied (userspace TCP connect; non-destructive probes only).');
    } else {
      for (const lim of limitations) lines.push(`- ${escapeMarkdown(lim)}`);
    }
    lines.push('');

    lines.push('## 5. AI Agent Activity History & Human Approval Audit');
    lines.push(`- Total Logged Agent Tasks: ${aiAgentTasks.length}`);
    for (const t of aiAgentTasks.slice(0, 20)) {
      lines.push(`  - [${escapeMarkdown(t.status)}] ${escapeMarkdown(t.agent_name)}: ${escapeMarkdown(t.task_title)}`);
    }
    lines.push(`- Total Human Approvals: ${approvals.length}`);
    for (const ap of approvals.slice(0, 15)) {
      lines.push(
        `  - [${escapeMarkdown(ap.status)}] engine=${escapeMarkdown(ap.engine_id)} requested_by=${escapeMarkdown(ap.requested_by)} decided_by=${escapeMarkdown(ap.approved_by || 'pending')}`
      );
    }

    if (includeAi && aiSummaries.length > 0) {
      lines.push('');
      lines.push('## 6. System B — AI Security Intelligence Notes (Hypotheses Requiring Human Verification)');
      for (const ai of aiSummaries) {
        lines.push(`### ${escapeMarkdown(ai.analysis_type)} (${escapeMarkdown(ai.model_id)} · ${escapeMarkdown(ai.created_at)})`);
        lines.push('> Note: AI-Generated Hypothesis — Derived from System A findings.');
        lines.push(`> ${escapeMarkdown(ai.response_markdown)}`);
        lines.push('');
      }
    }

    lines.push('');
    lines.push('## 7. Native SOC Operations & Threat Detection Summary (Distinct Telemetry Domain)');
    lines.push(`- Recorded SOC Incidents: ${socIncidents.length}`);
    lines.push(`- Recorded SOC Alerts: ${socAlerts.length}`);
    if (socIncidents.length === 0 && socAlerts.length === 0) {
      lines.push('No SOC telemetry incidents or alerts recorded.');
    } else {
      for (const inc of socIncidents.slice(0, 15)) {
        lines.push(
          `- **Incident [${escapeMarkdown(inc.severity.toUpperCase())} · ${escapeMarkdown(inc.status)}]**: ${escapeMarkdown(inc.title)} (ID: \`${escapeMarkdown(inc.id)}\`)`
        );
      }
      for (const al of socAlerts.slice(0, 15)) {
        lines.push(
          `- **Alert [${escapeMarkdown(al.severity.toUpperCase())} · ${escapeMarkdown(al.verification_tier)}]**: ${escapeMarkdown(al.title)} (MITRE: ${escapeMarkdown(al.mitre_technique || 'n/a')})`
        );
      }
    }

    return new NextResponse(lines.join('\n'), {
      status: 200,
      headers: {
        'Content-Type': 'text/markdown; charset=utf-8',
        'Content-Disposition': 'attachment; filename="awm-security-report.md"',
        ...noStoreHeaders,
      },
    });
  }

  if (format === 'html') {
    const html = `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8" />
<title>AWM AI BUG HUNTER — Assessment Report</title>
<style>
  body { font-family: system-ui, -apple-system, sans-serif; color: #0f172a; margin: 32px; line-height: 1.5; }
  h1, h2, h3 { color: #0f172a; margin-top: 24px; }
  .banner { border-bottom: 2px solid #0284c7; padding-bottom: 12px; margin-bottom: 20px; }
  .meta { color: #475569; font-size: 13px; }
  .kpi-grid { display: grid; grid-template-columns: repeat(4, 1fr); gap: 12px; margin: 16px 0; }
  .kpi { border: 1px solid #cbd5e1; border-radius: 6px; padding: 10px 14px; background: #f8fafc; }
  .card { border: 1px solid #cbd5e1; border-radius: 6px; padding: 14px; margin-bottom: 12px; page-break-inside: avoid; }
  .badge { display: inline-block; padding: 2px 8px; border-radius: 4px; font-size: 11px; font-weight: 700; text-transform: uppercase; background: #e2e8f0; }
  pre { background: #0f172a; color: #e2e8f0; padding: 10px; border-radius: 6px; font-size: 12px; overflow-x: auto; white-space: pre-wrap; }
  table { width: 100%; border-collapse: collapse; font-size: 13px; margin-top: 8px; }
  th, td { border: 1px solid #cbd5e1; padding: 6px 8px; text-align: left; }
  th { background: #f1f5f9; }
</style>
</head>
<body>
  <div class="banner">
    <h1>AWM AI BUG HUNTER — SECURITY ASSESSMENT REPORT</h1>
    <div class="meta">Built by AWM. Engineered by Eng. Abdulkadir Mohamud. | Generated: ${escapeHtml(generatedAt)} | Analyst: ${escapeHtml(auth.ctx.user.name)} (${escapeHtml(auth.ctx.user.email)})</div>
  </div>
  <div class="kpi-grid">
    <div class="kpi"><strong>Registered Assets</strong><div>${assets.length}</div></div>
    <div class="kpi"><strong>Discovered Surface</strong><div>${discoveredAssets.length}</div></div>
    <div class="kpi"><strong>Active Findings</strong><div>${findings.length}</div></div>
    <div class="kpi"><strong>Retested Remediations</strong><div>${remediations.filter((r) => r.retest_status !== 'pending').length}/${remediations.length}</div></div>
  </div>

  <h2>1. Verified Findings &amp; Technical Evidence</h2>
  ${
    findings.length === 0
      ? '<p>No active non-false-positive findings recorded.</p>'
      : findings
          .map(
            (f) => `<div class="card">
      <div><span class="badge">${escapeHtml(f.severity)}</span> <strong>${escapeHtml(f.title)}</strong></div>
      <div class="meta">Engine: ${escapeHtml(f.engine_id)} | Validation Tier: ${escapeHtml(f.validation_tier || 'not_verified')} | Status: ${escapeHtml(f.status)} | Component: ${escapeHtml(f.affected_component)}</div>
      <p><strong>Verification:</strong> ${escapeHtml(f.verification_instructions)}</p>
      <p><strong>Remediation:</strong> ${escapeHtml(f.remediation_guidance)}</p>
      ${f.evidence_excerpt ? `<pre>${escapeHtml(f.evidence_excerpt.slice(0, 800))}</pre>` : ''}
    </div>`
          )
          .join('')
  }

  <h2>2. Remediation Proposals &amp; Retesting Outcomes</h2>
  <table>
    <thead><tr><th>Proposal</th><th>Finding</th><th>Approval Status</th><th>Retest Outcome</th><th>Notes</th></tr></thead>
    <tbody>
      ${
        remediations.length === 0
          ? '<tr><td colspan="5">No remediation proposals recorded.</td></tr>'
          : remediations
              .map(
                (r) =>
                  `<tr><td>${escapeHtml(r.title)}</td><td>${escapeHtml(r.finding_title || r.finding_id)}</td><td>${escapeHtml(r.status)}</td><td>${escapeHtml(r.retest_status)}</td><td>${escapeHtml(r.retest_notes || 'Pending')}</td></tr>`
              )
              .join('')
      }
    </tbody>
  </table>

  <h2>3. Testing Limitations &amp; Scope Boundaries</h2>
  <ul>${(limitations.length ? limitations : ['Userspace TCP connect only; destructive exploitation disabled.'])
    .map((l) => `<li>${escapeHtml(l)}</li>`)
    .join('')}</ul>

  <h2>4. AI Agent Activity &amp; Human Approval History</h2>
  <table>
    <thead><tr><th>Agent</th><th>Task</th><th>Stage</th><th>Status</th></tr></thead>
    <tbody>
      ${aiAgentTasks
        .slice(0, 25)
        .map(
          (t) =>
            `<tr><td>${escapeHtml(t.agent_name)}</td><td>${escapeHtml(t.task_title)}</td><td>${escapeHtml(t.stage)}</td><td>${escapeHtml(t.status)}</td></tr>`
        )
        .join('')}
    </tbody>
  </table>
  <p class="meta">Recorded Human Approvals: ${approvals.length}</p>

  <h2>5. Native SOC Operations &amp; Incidents (Separate Telemetry Domain)</h2>
  <p class="meta">SOC Incidents: ${socIncidents.length} | SOC Alerts: ${socAlerts.length}</p>
  ${
    socIncidents.length === 0
      ? '<p>No SOC security incidents recorded.</p>'
      : `<table><thead><tr><th>Severity</th><th>Title</th><th>Status</th><th>Priority</th></tr></thead><tbody>${socIncidents
          .slice(0, 15)
          .map(
            (inc) =>
              `<tr><td>${escapeHtml(inc.severity)}</td><td>${escapeHtml(inc.title)}</td><td>${escapeHtml(inc.status)}</td><td>${escapeHtml(inc.priority)}</td></tr>`
          )
          .join('')}</tbody></table>`
  }
</body>
</html>`;

    return new NextResponse(html, {
      status: 200,
      headers: {
        'Content-Type': 'text/html; charset=utf-8',
        'Content-Disposition': 'inline; filename="awm-security-report.html"',
        ...noStoreHeaders,
      },
    });
  }

  return NextResponse.json(redactSensitiveData({
    reportTitle: 'AWM AI BUG HUNTER — Assessment Report',
    brandStatement: 'Built by AWM. Engineered by Eng. Abdulkadir Mohamud.',
    generatedAt,
    generatedBy: auth.ctx.user.email,
    systemA_assets: assets,
    systemA_discoveredAssets: discoveredAssets,
    systemA_scans: scans,
    systemA_findings: findings,
    systemA_remediations: remediations,
    systemA_assessments: assessments,
    systemA_aiAgentTasks: aiAgentTasks,
    systemA_approvals: approvals,
    testingLimitations: limitations,
    systemB_aiHypotheses: aiSummaries,
    soc_incidents: socIncidents,
    soc_alerts: socAlerts,
  }, redactionPolicy), { headers: noStoreHeaders });
}
