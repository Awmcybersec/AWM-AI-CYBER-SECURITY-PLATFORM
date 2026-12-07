import crypto from 'node:crypto';
import { getDb } from '@/lib/db';
import type {
  AttackPathEdge,
  AttackPathNode,
  AttackPathRecord,
  DiscoveredAssetRecord,
  EngagementRecord,
  EvidenceRecord,
  FindingRecord,
} from '@/lib/types';

export function getEngagementById(engagementId?: string | null, organizationId?: string | null): EngagementRecord | null {
  const db = getDb();
  if (!engagementId && organizationId) {
    const orgEng = db
      .prepare("SELECT * FROM engagements WHERE organization_id = ? AND status = 'active' ORDER BY updated_at DESC LIMIT 1")
      .get(organizationId) as EngagementRecord | undefined;
    if (orgEng) return orgEng;
  }
  const id = engagementId || 'engagement-local-lab';
  const row = db.prepare('SELECT * FROM engagements WHERE id = ?').get(id) as
    | (EngagementRecord & { organization_id?: string | null })
    | undefined;
  if (!row) return null;
  if (organizationId && (row.organization_id || 'org-legacy-unassigned') !== organizationId) {
    return null;
  }
  return row;
}

export function validateEngagementTarget(
  engagementId: string,
  target: string,
  organizationId?: string | null
): { allowed: boolean; reason?: string; engagement?: EngagementRecord } {
  const db = getDb();
  const rawEng = db.prepare('SELECT * FROM engagements WHERE id = ?').get(engagementId) as
    | (EngagementRecord & { organization_id?: string | null })
    | undefined;
  if (!rawEng) {
    return { allowed: false, reason: `Engagement "${engagementId}" not found.` };
  }
  if (organizationId && (rawEng.organization_id || 'org-legacy-unassigned') !== organizationId) {
    return { allowed: false, reason: 'Cross-organization tenant isolation blocks access to another tenant engagement.' };
  }
  const eng = rawEng;
  if (eng.status !== 'active') {
    return { allowed: false, reason: `Engagement "${eng.name}" is "${eng.status}". Only active engagements permit execution.` };
  }

  const normalized = target.trim().toLowerCase();
  const exclusions = eng.exclusions
    .split(/[\n,]/)
    .map((s) => s.trim().toLowerCase())
    .filter(Boolean);

  for (const ex of exclusions) {
    if (normalized.includes(ex)) {
      return { allowed: false, reason: `Target "${target}" matches engagement exclusion rule "${ex}".`, engagement: eng };
    }
  }

  return { allowed: true, engagement: eng };
}

export function recordDiscoveredAsset(params: {
  engagementId?: string | null;
  organizationId?: string | null;
  departmentId?: string | null;
  scanId?: string | null;
  assetType: DiscoveredAssetRecord['asset_type'];
  value: string;
  parentValue?: string | null;
  metadata?: Record<string, unknown>;
  sourceEngine: string;
}): string {
  const db = getDb();
  const engagementId = params.engagementId || 'engagement-local-lab';
  let orgId = params.organizationId || null;
  let deptId = params.departmentId ?? null;
  if (!orgId) {
    const eng = db.prepare('SELECT organization_id, department_id FROM engagements WHERE id = ?').get(engagementId) as
      | { organization_id?: string | null; department_id?: string | null }
      | undefined;
    orgId = eng?.organization_id || 'org-default-enterprise';
    deptId = deptId ?? eng?.department_id ?? null;
  }

  const cleanVal = params.value.trim().slice(0, 500);
  const existing = db
    .prepare(
      `SELECT id FROM discovered_assets
       WHERE engagement_id = ? AND organization_id = ? AND asset_type = ? AND value = ? LIMIT 1`
    )
    .get(engagementId, orgId, params.assetType, cleanVal) as { id: string } | undefined;

  if (existing) {
    db.prepare(
      `UPDATE discovered_assets
       SET scan_id = COALESCE(?, scan_id),
           metadata_json = ?,
           source_engine = ?
       WHERE id = ?`
    ).run(params.scanId ?? null, JSON.stringify(params.metadata || {}), params.sourceEngine, existing.id);
    return existing.id;
  }

  const id = crypto.randomUUID();
  db.prepare(`
    INSERT INTO discovered_assets (
      id, engagement_id, organization_id, department_id, scan_id, asset_type, value, parent_value, metadata_json, source_engine, created_at
    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
  `).run(
    id,
    engagementId,
    orgId,
    deptId,
    params.scanId ?? null,
    params.assetType,
    cleanVal,
    params.parentValue ?? null,
    JSON.stringify(params.metadata || {}),
    params.sourceEngine,
    new Date().toISOString()
  );
  return id;
}

export function buildAndPersistAttackPaths(
  engagementId: string,
  createdBy: string,
  organizationId?: string | null,
  departmentId?: string | null
): AttackPathRecord[] {
  const db = getDb();
  let orgId = organizationId || null;
  let deptId = departmentId ?? null;
  if (!orgId) {
    const eng = db.prepare('SELECT organization_id, department_id FROM engagements WHERE id = ?').get(engagementId) as
      | { organization_id?: string | null; department_id?: string | null }
      | undefined;
    orgId = eng?.organization_id || 'org-default-enterprise';
    deptId = deptId ?? eng?.department_id ?? null;
  }

  const assets = db
    .prepare('SELECT * FROM discovered_assets WHERE engagement_id = ? AND organization_id = ? ORDER BY created_at DESC LIMIT 200')
    .all(engagementId, orgId) as DiscoveredAssetRecord[];

  const findings = db
    .prepare(
      `SELECT * FROM findings
       WHERE organization_id = ? AND (engagement_id = ? OR ? = 'engagement-local-lab') AND status != 'false_positive'
       ORDER BY CASE severity WHEN 'critical' THEN 1 WHEN 'high' THEN 2 WHEN 'medium' THEN 3 WHEN 'low' THEN 4 ELSE 5 END, created_at DESC LIMIT 100`
    )
    .all(orgId, engagementId, engagementId) as FindingRecord[];

  const evidenceList = db
    .prepare(
      `SELECT * FROM evidence
       WHERE organization_id = ? AND (engagement_id = ? OR ? = 'engagement-local-lab')
       ORDER BY created_at DESC LIMIT 200`
    )
    .all(orgId, engagementId, engagementId) as EvidenceRecord[];

  const evidenceById = new Map(evidenceList.map((e) => [e.id, e]));
  const paths: AttackPathRecord[] = [];
  const now = new Date().toISOString();

  db.prepare('DELETE FROM attack_paths WHERE engagement_id = ? AND organization_id = ?').run(engagementId, orgId);

  const insertPath = db.prepare(`
    INSERT INTO attack_paths (
      id, engagement_id, organization_id, department_id, title, confidence_tier, nodes_json, edges_json,
      evidence_ids_json, impact, validation_steps, created_by, created_at
    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
  `);

  // 1. High/Critical Confirmed Findings -> Direct Verified Attack Paths
  const criticalOrHigh = findings.filter((f) => f.severity === 'critical' || f.severity === 'high');
  for (const f of criticalOrHigh.slice(0, 8)) {
    const hasEvidence = Boolean(f.evidence_id && evidenceById.has(f.evidence_id));
    const tier: AttackPathRecord['confidence_tier'] =
      f.confidence === 'confirmed' && hasEvidence ? 'CONFIRMED' : 'POTENTIAL';

    const assetNode: AttackPathNode = {
      id: `asset-${f.id}`,
      kind: 'asset',
      label: f.affected_component,
      detail: `Observed via ${f.engine_id}`,
    };
    const findingNode: AttackPathNode = {
      id: `finding-${f.id}`,
      kind: 'finding',
      label: f.title,
      detail: f.detection_method,
      severity: f.severity,
    };
    const impactNode: AttackPathNode = {
      id: `impact-${f.id}`,
      kind: 'impact',
      label: `${f.category} Impact`,
      detail: f.remediation_guidance,
      severity: f.severity,
    };

    const nodes: AttackPathNode[] = [assetNode, findingNode, impactNode];
    const edges: AttackPathEdge[] = [
      { from: assetNode.id, to: findingNode.id, relation: 'exposes_vulnerability' },
      { from: findingNode.id, to: impactNode.id, relation: 'enables_impact' },
    ];

    const record: AttackPathRecord = {
      id: crypto.randomUUID(),
      engagement_id: engagementId,
      title: `${f.category}: ${f.title}`,
      confidence_tier: tier,
      nodes_json: JSON.stringify(nodes),
      edges_json: JSON.stringify(edges),
      evidence_ids_json: JSON.stringify(f.evidence_id ? [f.evidence_id] : []),
      impact: `${f.severity.toUpperCase()} exposure on ${f.affected_component} verified by ${f.detection_method}.`,
      validation_steps: f.verification_instructions,
      created_by: createdBy,
      created_at: now,
    };

    insertPath.run(
      record.id,
      record.engagement_id,
      orgId,
      deptId,
      record.title,
      record.confidence_tier,
      record.nodes_json,
      record.edges_json,
      record.evidence_ids_json,
      record.impact,
      record.validation_steps,
      record.created_by,
      record.created_at
    );
    paths.push(record);
  }

  // 2. Correlate Multi-Signal Chains
  const webFindings = findings.filter((f) => ['web_studio', 'dast', 'api_security', 'auth_access', 'jwt', 'sqli'].includes(f.engine_id));
  if (webFindings.length >= 2) {
    const first = webFindings[0];
    const second = webFindings[1];
    const evIds = [first.evidence_id, second.evidence_id].filter((x): x is string => Boolean(x));
    const nodes: AttackPathNode[] = [
      { id: 'chain-entry', kind: 'asset', label: first.affected_component, detail: 'Reachable Web/API Surface' },
      { id: 'chain-f1', kind: 'finding', label: first.title, detail: first.detection_method, severity: first.severity },
      { id: 'chain-f2', kind: 'identity_misconfig', label: second.title, detail: second.detection_method, severity: second.severity },
      { id: 'chain-impact', kind: 'impact', label: 'Chained Web / Session Exposure', detail: 'Combined weakness increases exploitability' },
    ];
    const edges: AttackPathEdge[] = [
      { from: 'chain-entry', to: 'chain-f1', relation: 'initial_exposure' },
      { from: 'chain-f1', to: 'chain-f2', relation: 'amplifies_weakness' },
      { from: 'chain-f2', to: 'chain-impact', relation: 'potential_compromise' },
    ];
    const tier: AttackPathRecord['confidence_tier'] = evIds.length >= 2 ? 'POTENTIAL' : 'UNVERIFIED_HYPOTHESIS';
    const record: AttackPathRecord = {
      id: crypto.randomUUID(),
      engagement_id: engagementId,
      title: `Chained Application Risk: ${first.category} -> ${second.category}`,
      confidence_tier: tier,
      nodes_json: JSON.stringify(nodes),
      edges_json: JSON.stringify(edges),
      evidence_ids_json: JSON.stringify(evIds),
      impact: `Multiple web/API findings coexist on ${first.affected_component}, increasing session or data exposure likelihood.`,
      validation_steps: `1) ${first.verification_instructions}\n2) ${second.verification_instructions}`,
      created_by: createdBy,
      created_at: now,
    };
    insertPath.run(
      record.id,
      record.engagement_id,
      orgId,
      deptId,
      record.title,
      record.confidence_tier,
      record.nodes_json,
      record.edges_json,
      record.evidence_ids_json,
      record.impact,
      record.validation_steps,
      record.created_by,
      record.created_at
    );
    paths.push(record);
  }

  // 3. Discovered open ports / services
  const portAssets = assets.filter((a) => a.asset_type === 'port');
  for (const p of portAssets.slice(0, 4)) {
    const relatedFinding = findings.find((f) => f.affected_component.includes(p.value));
    if (relatedFinding) continue;
    const nodes: AttackPathNode[] = [
      { id: `host-${p.id}`, kind: 'asset', label: p.parent_value || 'Discovered Host', detail: `Engine: ${p.source_engine}` },
      { id: `port-${p.id}`, kind: 'port_service', label: `Open Port ${p.value}`, detail: p.metadata_json },
      { id: `hyp-${p.id}`, kind: 'impact', label: 'Service Surface Review Needed', detail: 'No confirmed exploit yet; requires targeted verification' },
    ];
    const edges: AttackPathEdge[] = [
      { from: `host-${p.id}`, to: `port-${p.id}`, relation: 'exposes_port' },
      { from: `port-${p.id}`, to: `hyp-${p.id}`, relation: 'requires_validation' },
    ];
    const record: AttackPathRecord = {
      id: crypto.randomUUID(),
      engagement_id: engagementId,
      title: `Exposed Service Surface on ${p.parent_value || 'Target'}:${p.value}`,
      confidence_tier: 'UNVERIFIED_HYPOTHESIS',
      nodes_json: JSON.stringify(nodes),
      edges_json: JSON.stringify(edges),
      evidence_ids_json: '[]',
      impact: `Open network port ${p.value} was observed during discovery, but exploitability has not been validated.`,
      validation_steps: `Run DNS/TLS inspection, template checks, or Exploitation Validation Studio safe check against ${p.parent_value || 'host'}:${p.value}.`,
      created_by: createdBy,
      created_at: now,
    };
    insertPath.run(
      record.id,
      record.engagement_id,
      orgId,
      deptId,
      record.title,
      record.confidence_tier,
      record.nodes_json,
      record.edges_json,
      record.evidence_ids_json,
      record.impact,
      record.validation_steps,
      record.created_by,
      record.created_at
    );
    paths.push(record);
  }

  return paths;
}
